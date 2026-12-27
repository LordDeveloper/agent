from __future__ import annotations

"""Mullvad WireGuard exit tunnels for region nodes.

Existing host interfaces (de, usa, sw, …) are adopted when their live peer
matches a Mullvad relay. Fallback only rewrites Endpoint/PublicKey so the
iface name — and panel exit_interface — stay unchanged.
"""

import asyncio
import fcntl
import ipaddress
import json
import re
import shutil
import socket
import time
import uuid
from pathlib import Path
from typing import Any, Callable

import httpx

from agent.db import Store
from agent.errors import AgentError
from agent.logutil import get_logger
from agent.support.aiofs import atomic_write_sync
from agent.support.node_probe import _curl_probe, curl_speed_mbps
from agent.support.peer_egress import normalize_exit_interface
from agent.asyncutil import bounded_gather, gather_independent, maybe_await
from agent.support.interface_lifecycle import (
    InterfaceLockRegistry,
    lifecycle_limits,
    run_interface_operations,
)
from agent.support.process import execute

log = get_logger("mullvad")

Runner = Callable[..., Any]
FetchRelays = Callable[[], list[dict[str, Any]]]
TcpProbe = Callable[[str, int], tuple[bool, int | None]]

RELAYS_URL = "https://api.mullvad.net/www/relays/wireguard"
WG_PORT = 51820
HANDSHAKE_MAX_AGE = 180
TCP_TIMEOUT = 1.5
CACHE_TTL = 3600.0
_PING_TIME_RE = re.compile(r"time[=<]\s*([\d.]+)\s*ms", re.I)
KIND_SETTINGS = "settings"
KIND_LOCATION = "location"
KIND_DISABLED_TUNNEL = "disabled-tunnel"
KIND_CATALOG = "catalog"
KIND_FALLBACK_EVENT = "fallback-event"
FALLBACK_EVENT_LIMIT = 128
CATALOG_ID = "relays"
CATALOG_AT_KEY = "catalog_at"
CORE = "mullvad"
SETTINGS_ID = "account"
ACCOUNT_REGISTRY_ID = "account-registry"
RELAY_METRIC_PING = "ping"
RELAY_METRIC_SPEED = "speed"
RELAY_METRICS = {RELAY_METRIC_PING, RELAY_METRIC_SPEED}
RELAY_MODE_AUTO = "auto"
RELAY_MODE_FIXED = "fixed"
RELAY_MODES = {RELAY_MODE_AUTO, RELAY_MODE_FIXED}
PERSIST_UNIT_TEMPLATE = "agent-mullvad-wg@.service"
PERSIST_HOLD_SCRIPT = Path("/var/lib/agent/mullvad-wg-hold.sh")
PERSIST_UNIT_PATH = Path("/etc/systemd/system") / PERSIST_UNIT_TEMPLATE
_WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$")

# Host iface names already in use on this deployment (not always ISO).
IFACE_FOR_COUNTRY: dict[str, str] = {
    "us": "usa",
    "gb": "uk",
    "se": "sw",
    "mx": "mx",
}
COUNTRY_FOR_IFACE: dict[str, str] = {iface: code for code, iface in IFACE_FOR_COUNTRY.items()}


def canonical_country_code(value: str) -> str:
    """ISO country for a Mullvad code or a legacy iface alias (sw → se)."""
    code = str(value or "").strip().lower()
    if not code:
        return ""
    return COUNTRY_FOR_IFACE.get(code, code)


def require_country_code(value: str) -> str:
    code = canonical_country_code(value)
    if not re.fullmatch(r"[a-z]{2}", code or ""):
        raise AgentError("VALIDATION_ERROR", "country_code must be ISO 3166-1 alpha-2", 422)
    return code


def preferred_iface(country_code: str) -> str:
    code = canonical_country_code(country_code)
    return IFACE_FOR_COUNTRY.get(code, code)


def country_for_iface_name(iface: str) -> str | None:
    name = str(iface or "").strip().lower()
    if not name:
        return None
    if name in COUNTRY_FOR_IFACE:
        return COUNTRY_FOR_IFACE[name]
    if re.fullmatch(r"[a-z]{2}", name):
        return name
    return None


def mask_key(value: str) -> str:
    text = str(value or "").strip()
    if len(text) < 12:
        return "********" if text else ""
    return f"{text[:4]}…{text[-4:]}"


def parse_wg_conf(text: str) -> dict[str, Any]:
    interface: dict[str, str] = {}
    peers: list[dict[str, str]] = []
    section = ""
    current: dict[str, str] | None = None
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            if section == "peer":
                current = {}
                peers.append(current)
            else:
                current = None
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if section == "interface":
            interface[key] = value
        elif section == "peer" and current is not None:
            current[key] = value
    return {"interface": interface, "peers": peers}


def dump_wg_conf(parsed: dict[str, Any]) -> str:
    interface = dict(parsed.get("interface") or {})
    peers = [dict(peer) for peer in (parsed.get("peers") or []) if isinstance(peer, dict)]
    iface_order = ("PrivateKey", "Address", "DNS", "Table", "ListenPort", "FwMark", "MTU")
    peer_order = ("PublicKey", "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive")

    lines = ["[Interface]"]
    seen: set[str] = set()
    for key in iface_order:
        if key in interface:
            lines.append(f"{key} = {interface[key]}")
            seen.add(key)
    for key, value in interface.items():
        if key not in seen:
            lines.append(f"{key} = {value}")
    for peer in peers:
        lines.append("")
        lines.append("[Peer]")
        seen_peer: set[str] = set()
        for key in peer_order:
            if key in peer:
                lines.append(f"{key} = {peer[key]}")
                seen_peer.add(key)
        for key, value in peer.items():
            if key not in seen_peer:
                lines.append(f"{key} = {value}")
    lines.append("")
    return "\n".join(lines)


def _relays_cache() -> dict[str, Any]:
    return {"at": 0.0, "rows": []}


_CACHE = _relays_cache()


async def fetch_relays(*, timeout: float = 20.0, force: bool = False) -> list[dict[str, Any]]:
    now = time.time()
    if not force and _CACHE["rows"] and (now - float(_CACHE["at"])) < CACHE_TTL:
        return list(_CACHE["rows"])

    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.get(RELAYS_URL)
            response.raise_for_status()
            payload = response.json()
    except Exception as exc:
        if _CACHE["rows"]:
            log.warning("mullvad catalog refresh failed; using cache: %s", exc)
            return list(_CACHE["rows"])
        raise AgentError("UPSTREAM_ERROR", f"Failed to fetch Mullvad relays: {exc}", 502) from exc

    if not isinstance(payload, list):
        raise AgentError("UPSTREAM_ERROR", "Mullvad relays response is not a list", 502)

    rows = [row for row in payload if isinstance(row, dict)]
    _CACHE["at"] = now
    _CACHE["rows"] = rows
    return list(rows)


def active_relays(relays: list[dict[str, Any]], country_code: str) -> list[dict[str, Any]]:
    code = str(country_code or "").strip().lower()
    out: list[dict[str, Any]] = []
    for row in relays:
        if str(row.get("country_code") or "").strip().lower() != code:
            continue
        if row.get("active") is False:
            continue
        if str(row.get("type") or "wireguard").strip().lower() not in {"", "wireguard"}:
            continue
        pubkey = str(row.get("pubkey") or "").strip()
        ipv4 = str(row.get("ipv4_addr_in") or "").strip()
        if not pubkey or not ipv4:
            continue
        out.append(row)
    return out


def group_locations(relays: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for row in relays:
        if row.get("active") is False:
            continue
        code = str(row.get("country_code") or "").strip().lower()
        if not code:
            continue
        bucket = grouped.setdefault(
            code,
            {
                "country_code": code,
                "country_name": str(row.get("country_name") or code).strip(),
                "iface": preferred_iface(code),
                "relay_count": 0,
                "cities": [],
            },
        )
        if not bucket.get("country_name"):
            bucket["country_name"] = str(row.get("country_name") or code).strip()
        bucket["relay_count"] = int(bucket["relay_count"]) + 1
        city_code = str(row.get("city_code") or "").strip().lower()
        city_name = str(row.get("city_name") or "").strip()
        cities: list[dict[str, str]] = bucket["cities"]
        if city_code and not any(item.get("code") == city_code for item in cities):
            cities.append({"code": city_code, "name": city_name or city_code})
    return sorted(grouped.values(), key=lambda item: str(item.get("country_name") or ""))


def match_relay(
    relays: list[dict[str, Any]],
    *,
    pubkey: str = "",
    endpoint_host: str = "",
) -> dict[str, Any] | None:
    pub = str(pubkey or "").strip()
    host = str(endpoint_host or "").strip()
    if host and ":" in host and not host.startswith("["):
        host = host.rsplit(":", 1)[0]
    for row in relays:
        if pub and str(row.get("pubkey") or "").strip() == pub:
            return row
        ipv4 = str(row.get("ipv4_addr_in") or "").strip()
        if host and ipv4 and host == ipv4:
            return row
    return None


def parse_ping_ms(output: str) -> int | None:
    match = _PING_TIME_RE.search(str(output or ""))
    if not match:
        return None
    try:
        return max(1, int(round(float(match.group(1)))))
    except ValueError:
        return None


async def icmp_ping(host: str, *, runner: Runner | None = None, timeout: float = 2.5) -> tuple[bool, int | None]:
    ip = str(host or "").strip()
    if not ip:
        return False, None
    result = await execute(
        runner,
        ["ping", "-4", "-n", "-c", "1", "-W", "1", ip],
        check=False,
        timeout=timeout,
    )
    body = f"{getattr(result, 'stdout', '') or ''}\n{getattr(result, 'stderr', '') or ''}"
    latency = parse_ping_ms(body)
    if getattr(result, "returncode", 1) == 0 and latency:
        return True, latency
    if latency:
        return True, latency
    return False, None


async def ping_relay_ip(
    host: str,
    *,
    runner: Runner | None = None,
    tcp: TcpProbe | None = None,
) -> tuple[bool, int | None]:
    ok, latency = await icmp_ping(host, runner=runner)
    if ok:
        return True, latency
    checker = tcp or tcp_probe
    return await maybe_await(checker(host, WG_PORT))


async def tcp_probe(host: str, port: int = WG_PORT, *, timeout: float = TCP_TIMEOUT) -> tuple[bool, int | None]:
    host = str(host or "").strip()
    if not host or port <= 0:
        return False, None
    started = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        await writer.wait_closed()
        latency_ms = max(1, int(round((time.perf_counter() - started) * 1000)))
        return True, latency_ms
    except (OSError, asyncio.TimeoutError):
        return False, None


def sample_relays(relays: list[dict[str, Any]], limit: int = 6) -> list[dict[str, Any]]:
    owned = [row for row in relays if row.get("owned")]
    rest = [row for row in relays if not row.get("owned")]
    return (owned + rest)[: max(1, limit)]


def configured_tunnel_ips(address_field: str) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """IP addresses listed in a WireGuard Address field. Prefix length is ignored."""
    found: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
    for raw in str(address_field or "").split(","):
        cidr = raw.strip()
        if not cidr:
            continue
        try:
            found.add(ipaddress.ip_interface(cidr if "/" in cidr else f"{cidr}/32").ip)
        except ValueError:
            continue
    return found


def stale_tunnel_cidrs(address_field: str, addr_info: list[Any]) -> list[str]:
    """Global addresses on the iface that are not in Address.

    Link-local addresses are left alone. An empty or unreadable Address field
    deletes nothing, so a failed conf read cannot strip the tunnel.
    """
    keep = configured_tunnel_ips(address_field)
    if not keep:
        return []
    stale: list[str] = []
    for row in addr_info:
        if not isinstance(row, dict):
            continue
        if str(row.get("scope") or "global").lower() == "link":
            continue
        local = str(row.get("local") or "").strip()
        if not local:
            continue
        try:
            parsed = ipaddress.ip_address(local)
        except ValueError:
            continue
        if parsed in keep:
            continue
        try:
            prefix = int(row.get("prefixlen"))
        except (TypeError, ValueError):
            prefix = 128 if ":" in local else 32
        stale.append(f"{local}/{prefix}")
    return stale


def normalize_tunnel_address(value: Any) -> str:
    """Validate and normalize Address (supports comma-separated IPv4+IPv6)."""
    text = str(value or "").strip()
    if not text:
        return ""
    parts: list[str] = []
    for raw in text.split(","):
        cidr = raw.strip()
        if not cidr:
            continue
        try:
            iface = ipaddress.ip_interface(cidr if "/" in cidr else f"{cidr}/32")
        except ValueError as exc:
            raise AgentError("VALIDATION_ERROR", "Invalid Mullvad tunnel address", 422) from exc
        parts.append(str(iface))
    return ",".join(parts)


def normalize_relay_metric(value: Any) -> str:
    text = str(value or "").strip().lower()
    if text in {"speed", "bandwidth", "port_speed", "network_port_speed", "throughput"}:
        return RELAY_METRIC_SPEED
    return RELAY_METRIC_PING


def normalize_relay_mode(value: Any) -> str:
    text = str(value or "").strip().lower()
    if text in {"fixed", "pin", "pinned", "manual", "static"}:
        return RELAY_MODE_FIXED
    return RELAY_MODE_AUTO


def relay_network_speed_mbps(row: dict[str, Any]) -> int:
    for key in ("network_port_speed", "network_port_speed_mbps", "speed"):
        raw = row.get(key)
        if raw is None or raw == "":
            continue
        try:
            return max(0, int(round(float(raw))))
        except (TypeError, ValueError):
            continue
    return 0


async def score_relays(
    relays: list[dict[str, Any]],
    *,
    exclude_hostname: str = "",
    exclude_hostnames: list[str] | set[str] | None = None,
    probe: TcpProbe | None = None,
    workers: int = 16,
    require_reachable: bool = False,
    prefer_measured: bool = True,
    metric: str = RELAY_METRIC_PING,
    on_scored: Callable[[dict[str, Any], int | None, bool], Any] | None = None,
) -> list[tuple[int, dict[str, Any]]]:
    """Rank relays for fallback/ensure.

    metric=ping  → lower measured latency wins
    metric=speed → same ping shortlist (real Mbps is measured later via curl --interface)
    """
    # Catalog port Mbps is not used for ranking; throughput is measured per-iface with curl.
    _ = normalize_relay_metric(metric)
    checker = probe or tcp_probe
    skip = {str(exclude_hostname or "").strip().lower()}
    skip.update(str(name or "").strip().lower() for name in (exclude_hostnames or []))
    skip.discard("")

    async def _one(row: dict[str, Any]) -> tuple[int, dict[str, Any], bool] | None:
        hostname = str(row.get("hostname") or "").strip().lower()
        if hostname and hostname in skip:
            return None
        ipv4 = str(row.get("ipv4_addr_in") or "").strip()
        ok, latency = (False, None)
        if ipv4:
            try:
                ok, latency = await maybe_await(checker(ipv4, WG_PORT))
            except (OSError, asyncio.TimeoutError, AgentError):
                pass
        measured = bool(ok and latency is not None)
        if require_reachable and not measured:
            return None
        if measured:
            outcome = (int(latency or 0), row, True)
        else:
            # WireGuard is UDP; TCP/ICMP to :51820 often fails even when the relay is usable.
            outcome = ((40_000 if row.get("owned") else 50_000), row, False)
        if on_scored is not None:
            reported = int(latency) if measured and latency is not None else None
            await maybe_await(on_scored(row, reported, measured))
        return outcome

    if not relays:
        return []
    limit = min(max(1, workers), max(1, len(relays)))
    raw = await bounded_gather([lambda row=row: _one(row) for row in relays], limit=limit)
    scored = [item for item in raw if isinstance(item, tuple)]

    measured = [item for item in scored if item[2]]
    pool = measured if (prefer_measured and measured) else scored

    ranked = [(score, row) for score, row, _measured in pool]
    ranked.sort(
        key=lambda item: (
            item[0],
            0 if item[1].get("owned") else 1,
            str(item[1].get("hostname") or ""),
        )
    )
    return ranked


async def pick_best_relay(
    relays: list[dict[str, Any]],
    *,
    exclude_hostname: str = "",
    exclude_hostnames: list[str] | set[str] | None = None,
    probe: TcpProbe | None = None,
    require_reachable: bool = False,
    prefer_measured: bool = True,
    metric: str = RELAY_METRIC_PING,
) -> dict[str, Any] | None:
    scored = await score_relays(
        relays,
        exclude_hostname=exclude_hostname,
        exclude_hostnames=exclude_hostnames,
        probe=probe,
        require_reachable=require_reachable,
        prefer_measured=prefer_measured,
        metric=metric,
    )
    return scored[0][1] if scored else None


def present_relay_row(
    row: dict[str, Any],
    *,
    ping_ms: int | None = None,
    measured: bool = False,
    current: bool = False,
    fixed: bool = False,
    speed_mbps: float | int | None = None,
) -> dict[str, Any]:
    port_speed = relay_network_speed_mbps(row)
    measured_speed = None
    if speed_mbps is not None:
        try:
            measured_speed = round(float(speed_mbps), 2)
        except (TypeError, ValueError):
            measured_speed = None
    return {
        "hostname": str(row.get("hostname") or "").strip(),
        "country_code": str(row.get("country_code") or "").strip().lower(),
        "country_name": str(row.get("country_name") or "").strip(),
        "city_code": str(row.get("city_code") or "").strip().lower(),
        "city_name": str(row.get("city_name") or "").strip(),
        "ipv4": str(row.get("ipv4_addr_in") or "").strip(),
        "pubkey": str(row.get("pubkey") or "").strip(),
        "owned": bool(row.get("owned")),
        "port_mbps": port_speed if port_speed > 0 else None,
        "speed_mbps": measured_speed if measured_speed is not None else (port_speed if port_speed > 0 else None),
        "ping_ms": ping_ms,
        "measured": bool(measured and ping_ms is not None),
        "current": bool(current),
        "fixed": bool(fixed),
    }


def conf_path(config_dir: str | Path, iface: str) -> Path:
    return Path(config_dir) / f"{iface}.conf"


def _endpoint_host(endpoint: str) -> str:
    text = str(endpoint or "").strip()
    if not text:
        return ""
    if text.startswith("["):
        end = text.find("]")
        return text[1:end] if end > 1 else ""
    if text.count(":") == 1:
        return text.split(":", 1)[0].strip()
    return text


def render_persist_hold_script(config_dir: str | Path) -> str:
    root = str(Path(config_dir)).replace("'", "'\"'\"'")
    return f"""#!/bin/sh
set -eu
IFACE=${{1:-}}
CONF='{root}'/"$IFACE".conf
case "$IFACE" in
  ''|*[!A-Za-z0-9_.-]*) echo "invalid iface" >&2; exit 1 ;;
esac
if [ ! -f "$CONF" ]; then
  echo "missing $CONF" >&2
  exit 1
fi

bring_up() {{
  ip link add name "$IFACE" type wireguard 2>/dev/null || true
  tmp=$(mktemp)
  if ! wg-quick strip "$CONF" > "$tmp" 2>/dev/null; then
    rm -f "$tmp"
    return 1
  fi
  if ! wg setconf "$IFACE" "$tmp" 2>/dev/null; then
    wg syncconf "$IFACE" "$tmp" || {{ rm -f "$tmp"; return 1; }}
  fi
  rm -f "$tmp"
  ip link set dev "$IFACE" up
  addrs=$(awk -F= 'BEGIN {{ IGNORECASE=1 }} $1 ~ /^[[:space:]]*Address[[:space:]]*$/ {{ print $2 }}' "$CONF" | tr -d ' ')
  old_ifs=$IFS
  IFS=,
  for cidr in $addrs; do
    [ -n "$cidr" ] || continue
    case "$cidr" in
      *:*) ip -6 addr add "$cidr" dev "$IFACE" 2>/dev/null || true ;;
      *) ip -4 addr add "$cidr" dev "$IFACE" 2>/dev/null || true ;;
    esac
  done
  IFS=$old_ifs
}}

while true; do
  if [ ! -d "/sys/class/net/$IFACE" ]; then
    bring_up || true
  else
    ip link set dev "$IFACE" up 2>/dev/null || true
  fi
  sleep 8
done
"""


def render_persist_unit(script_path: str | Path) -> str:
    script = str(script_path)
    return "\n".join(
        [
            "[Unit]",
            "Description=Netinja Mullvad WireGuard exit %i",
            "After=network-online.target",
            "Wants=network-online.target",
            "Conflicts=wg-quick@%i.service",
            "",
            "[Service]",
            "Type=simple",
            "Restart=always",
            "RestartSec=5",
            f"ExecStart={script} %i",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ]
    )


def read_conf(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        return parse_wg_conf(path.read_text(encoding="utf-8"))
    except OSError:
        return None


class MullvadService:
    def __init__(
        self,
        store: Store,
        *,
        config_dir: str | Path = "/etc/wireguard",
        runner: Runner | None = None,
        fetch: FetchRelays | None = None,
        probe: TcpProbe | None = None,
        egress_probe: Callable[..., tuple[bool, str, int | None]] | None = None,
        persist_script: str | Path | None = None,
        persist_unit_path: str | Path | None = None,
        lifecycle_concurrency: int | None = None,
        lifecycle_timeout: float | None = None,
    ) -> None:
        self.store = store
        self.config_dir = Path(config_dir)
        self.runner = runner
        self.fetch = fetch or fetch_relays
        self.probe = probe or (lambda host, _port: ping_relay_ip(host, runner=self.runner))
        self.egress_probe = egress_probe or _curl_probe
        self.handshake_wait = 2.0
        self.persist_script = Path(persist_script) if persist_script else PERSIST_HOLD_SCRIPT
        self.persist_unit_path = Path(persist_unit_path) if persist_unit_path else PERSIST_UNIT_PATH
        self._persist_lock = asyncio.Lock()
        self._restore_checks: dict[str, tuple[tuple[int, int, int], float]] = {}
        self._account_lock = asyncio.Lock()
        self._tunnel_locks = InterfaceLockRegistry()
        limit, timeout = lifecycle_limits(self)
        if lifecycle_concurrency is not None:
            limit = max(1, int(lifecycle_concurrency))
        if lifecycle_timeout is not None:
            timeout = max(1.0, float(lifecycle_timeout))
        self.lifecycle_concurrency = limit
        self.lifecycle_timeout = timeout

    async def _exec(self, args: list[str], **kwargs):
        return await execute(self.runner, args, **kwargs)

    async def settings(self) -> dict[str, Any]:
        row = await self.store.get_doc(CORE, KIND_SETTINGS, SETTINGS_ID) or {}
        private_key = str(row.get("private_key") or "").strip()
        address = str(row.get("address") or "").strip()
        registry = await self._account_registry()
        metric = normalize_relay_metric(row.get("relay_metric"))
        mode = normalize_relay_mode(row.get("relay_mode") or row.get("selection_mode"))
        auto_fallback = self._coerce_auto_fallback(row.get("auto_fallback"), default=True)
        return {
            "private_key": private_key,
            "address": address,
            "has_private_key": bool(private_key),
            "key_preview": mask_key(private_key),
            "legacy_label": row.get("label"),
            "accounts": [
                {"id": account_id, "label": account["label"], "address": account["address"],
                 "key_preview": mask_key(account["private_key"])}
                for account_id, account in registry["accounts"].items()
            ],
            "default_account_id": registry["default"],
            "tunnel_accounts": registry["tunnels"],
            "relay_metric": metric,
            "relay_metric_label": "real speed (curl)" if metric == RELAY_METRIC_SPEED else "ping",
            "relay_mode": mode,
            "selection_mode": mode,
            "relay_mode_label": "fixed relay" if mode == RELAY_MODE_FIXED else "automatic",
            "auto_fallback": auto_fallback,
            "auto_fallback_label": "on" if auto_fallback else "off",
        }

    async def _account_registry(self) -> dict[str, Any]:
        row = await self.store.get_doc(CORE, KIND_SETTINGS, ACCOUNT_REGISTRY_ID) or {}
        return {"accounts": row.get("accounts", {}), "default": row.get("default"), "tunnels": row.get("tunnels", {})}

    async def _effective_account(self, iface: str) -> dict[str, Any]:
        registry = await self._account_registry()
        account_id = registry["tunnels"].get(iface) or registry["default"]
        if account_id:
            return registry["accounts"][account_id]
        return await self.store.get_doc(CORE, KIND_SETTINGS, SETTINGS_ID) or {}

    async def manage_account(self, operation: dict[str, Any]) -> dict[str, Any]:
        async with self._account_lock:
            registry = await self._account_registry()
            action = operation.get("action")
            account_id = operation.get("account_id") or None
            if account_id is not None and (not isinstance(account_id, str) or account_id not in registry["accounts"]):
                raise AgentError("VALIDATION_ERROR", "Unknown Mullvad account", 422)
            targets = None
            propagate = True
            if action in {"add", "edit"}:
                label = str(operation.get("label") or "").strip()
                key = str(operation.get("private_key") or "").strip()
                address = normalize_tunnel_address(operation.get("address"))
                if not label or len(label) > 80 or not _WG_KEY_RE.fullmatch(key) or not address:
                    raise AgentError("VALIDATION_ERROR", "Label, WireGuard key and tunnel address are required", 422)
                account = {"label": label, "private_key": key, "address": address}
                accounts = registry["accounts"]
                if action == "add":
                    new_id = uuid.uuid4().hex
                    accounts[new_id] = account
                    legacy = await self.store.get_doc(CORE, KIND_SETTINGS, SETTINGS_ID) or {}
                    if len(accounts) == 1 and not (legacy.get("private_key") and legacy.get("address")):
                        registry["default"] = new_id
                    else:
                        propagate = False
                else:
                    if account_id is None:
                        legacy = await self.store.get_doc(CORE, KIND_SETTINGS, SETTINGS_ID) or {}
                        if not legacy.get("private_key"):
                            raise AgentError("NOT_FOUND", "Mullvad account not found", 404)
                        await self.store.put_doc(CORE, KIND_SETTINGS, SETTINGS_ID, {**legacy, **account})
                    else:
                        accounts[account_id] = account
                    targets = set()
                    for binding in await self.bindings():
                        iface = normalize_exit_interface(binding.get("iface"))
                        if iface and (registry["tunnels"].get(iface) or registry["default"]) == account_id:
                            targets.add(iface)
            elif action == "default":
                if account_id is None:
                    legacy = await self.store.get_doc(CORE, KIND_SETTINGS, SETTINGS_ID) or {}
                    if not legacy.get("private_key") or not legacy.get("address"):
                        raise AgentError("VALIDATION_ERROR", "The legacy account is incomplete", 422)
                registry["default"] = account_id
            elif action == "assign":
                iface = normalize_exit_interface(str(operation.get("iface") or ""))
                if not iface or await self._binding_for_iface(iface) is None:
                    raise AgentError("NOT_FOUND", "Mullvad tunnel not found", 404)
                if account_id:
                    registry["tunnels"][iface] = account_id
                else:
                    account = registry["accounts"].get(registry["default"])
                    if account is None:
                        account = await self.store.get_doc(CORE, KIND_SETTINGS, SETTINGS_ID) or {}
                    if not account.get("private_key") or not account.get("address"):
                        raise AgentError("VALIDATION_ERROR", "The default Mullvad account is incomplete", 422)
                    registry["tunnels"].pop(iface, None)
                targets = {iface}
            else:
                raise AgentError("VALIDATION_ERROR", "Unknown Mullvad account action", 422)

            await self.store.put_doc(CORE, KIND_SETTINGS, ACCOUNT_REGISTRY_ID, registry)
            result = await self.settings()
            if propagate:
                result["propagated"] = await self.propagate_account(targets=targets, effective=True)
            return result

    async def relay_metric(self) -> str:
        settings = await self.settings()
        return normalize_relay_metric(settings.get("relay_metric"))

    async def relay_mode(self) -> str:
        settings = await self.settings()
        return normalize_relay_mode(settings.get("relay_mode"))

    async def auto_fallback_enabled(self) -> bool:
        settings = await self.settings()
        return bool(settings.get("auto_fallback", True))

    @staticmethod
    def _coerce_auto_fallback(value: Any, *, default: bool = True) -> bool:
        if value is None:
            return bool(default)
        if isinstance(value, bool):
            return value
        text = str(value).strip().lower()
        if text in {"1", "true", "yes", "on", "enable", "enabled"}:
            return True
        if text in {"0", "false", "no", "off", "disable", "disabled"}:
            return False
        return bool(default)

    async def save_settings(
        self,
        *,
        private_key: str | None = None,
        address: str | None = None,
        relay_metric: str | None = None,
        relay_mode: str | None = None,
        selection_mode: str | None = None,
        auto_fallback: bool | None = None,
    ) -> dict[str, Any]:
        async with self._account_lock:
            return await self._save_settings(
                private_key=private_key,
                address=address,
                relay_metric=relay_metric,
                relay_mode=relay_mode if relay_mode is not None else selection_mode,
                auto_fallback=auto_fallback,
            )

    async def _save_settings(
        self,
        *,
        private_key: str | None,
        address: str | None,
        relay_metric: str | None,
        relay_mode: str | None,
        auto_fallback: bool | None,
    ) -> dict[str, Any]:
        current = await self.store.get_doc(CORE, KIND_SETTINGS, SETTINGS_ID) or {}
        key = str(private_key if private_key is not None else current.get("private_key") or "").strip()
        if private_key is not None and not _WG_KEY_RE.match(key):
            raise AgentError("VALIDATION_ERROR", "Invalid WireGuard private key", 422)
        mode_input = relay_mode
        if (
            private_key is None
            and address is None
            and relay_metric is None
            and mode_input is None
            and auto_fallback is None
        ):
            raise AgentError("VALIDATION_ERROR", "No Mullvad settings provided", 422)
        if private_key is None and not key and address is None and auto_fallback is None and relay_metric is None and mode_input is None:
            raise AgentError("VALIDATION_ERROR", "Mullvad private key is not set", 422)

        metric = normalize_relay_metric(
            relay_metric if relay_metric is not None else current.get("relay_metric")
        )
        mode = normalize_relay_mode(
            mode_input if mode_input is not None else (current.get("relay_mode") or current.get("selection_mode"))
        )
        auto = (
            bool(auto_fallback)
            if auto_fallback is not None
            else self._coerce_auto_fallback(current.get("auto_fallback"), default=True)
        )

        # Lightweight updates (metric / mode / auto_fallback) must not re-validate Address.
        if (
            (relay_metric is not None or mode_input is not None or auto_fallback is not None)
            and private_key is None
            and address is None
        ):
            payload = {
                **current,
                "private_key": key,
                "address": str(current.get("address") or "").strip(),
                "relay_metric": metric,
                "relay_mode": mode,
                "selection_mode": mode,
                "auto_fallback": auto,
            }
            await self.store.put_doc(CORE, KIND_SETTINGS, SETTINGS_ID, payload)
            return await self.settings()

        addr = str(address if address is not None else current.get("address") or "").strip()
        if address is not None or (private_key is not None and not addr):
            if not addr:
                addr = await self._discover_address()
        if addr:
            addr = normalize_tunnel_address(addr)

        payload = {
            **current,
            "private_key": key,
            "address": addr,
            "relay_metric": metric,
            "relay_mode": mode,
            "selection_mode": mode,
            "auto_fallback": auto,
        }
        await self.store.put_doc(CORE, KIND_SETTINGS, SETTINGS_ID, payload)
        result = await self.settings()
        # Changing account key/IP must rewrite every bound exit conf + live iface.
        # Previously only the store doc changed, so poland/pl/sw kept the old PrivateKey.
        if private_key is not None or address is not None:
            result["propagated"] = await self.propagate_account(
                private_key=key if private_key is not None else None,
                address=addr if address is not None else None,
            )
        return result

    async def propagate_account(
        self,
        *,
        private_key: str | None = None,
        address: str | None = None,
        targets: set[str] | None = None,
        effective: bool = False,
    ) -> dict[str, Any]:
        """Rewrite account fields on bound exit confs.

        Only fields explicitly passed are written. Address-only updates must never
        pull settings.private_key and stomp working conf keys (that killed handshakes).
        """
        explicit_key = private_key is not None
        explicit_addr = address is not None
        key = str(private_key or "").strip() if explicit_key else ""
        addr = str(address or "").strip() if explicit_addr else ""
        if addr:
            addr = normalize_tunnel_address(addr) or addr
        if explicit_key and not key:
            raise AgentError("VALIDATION_ERROR", "Mullvad private key is not set", 422)
        if not effective and not explicit_key and not explicit_addr:
            return {
                "updated": [],
                "failed": [],
                "skipped": [],
                "updated_count": 0,
                "failed_count": 0,
            }

        registry = await self._account_registry()
        candidates = dict.fromkeys(
            iface
            for bind in await self.bindings()
            if (iface := normalize_exit_interface(str(bind.get("iface") or "")))
            and (targets is None or iface in targets)
            and not (targets is None and (iface in registry["tunnels"] or (not effective and registry["default"])))
        )
        legacy = await self.store.get_doc(CORE, KIND_SETTINGS, SETTINGS_ID) if effective else None

        async def apply_one(iface: str) -> str:
            async with self._tunnel_locks.lock(iface):
                path = conf_path(self.config_dir, iface)
                if not path.is_file():
                    return "skipped"
                account_id = registry["tunnels"].get(iface) or registry["default"]
                account = (registry["accounts"].get(account_id) if account_id else legacy) or {}
                next_key = account.get("private_key") if effective else (key if explicit_key else None)
                next_address = account.get("address") if effective else (addr if explicit_addr else None)
                if effective and (not next_key or not next_address):
                    raise AgentError("VALIDATION_ERROR", "Mullvad account is incomplete", 422)
                parsed = read_conf(path) or {"interface": {}, "peers": []}
                interface = dict(parsed.get("interface") or {})
                if next_key:
                    interface["PrivateKey"] = next_key
                if next_address:
                    interface["Address"] = next_address
                interface.setdefault("Table", "off")
                changed = interface != parsed["interface"]
                if changed:
                    atomic_write_sync(path, dump_wg_conf({**parsed, "interface": interface}), mode=0o600)
                was_up = self._iface_up(iface)
                if (was_up or not effective) and not await self._tunnel_disabled(iface):
                    await maybe_await(self._sync_iface(iface, path))
                    if not was_up:
                        await maybe_await(self._ensure_persist_unit(iface))
                return "updated"

        async def apply_timed(iface: str) -> str:
            try:
                return await asyncio.wait_for(apply_one(iface), timeout=self.lifecycle_timeout)
            except asyncio.TimeoutError:
                raise RuntimeError(f"Account update timed out after {self.lifecycle_timeout:g}s") from None

        results = await bounded_gather(
            [lambda iface=iface: apply_timed(iface) for iface in candidates],
            limit=self.lifecycle_concurrency,
            return_exceptions=True,
        )
        updated: list[str] = []
        failed: list[dict[str, str]] = []
        skipped: list[str] = []
        for iface, result in zip(candidates, results):
            if isinstance(result, BaseException):
                log.warning("mullvad propagate account failed iface=%s: %s", iface, result)
                failed.append({"iface": iface, "error": str(result)})
            elif result == "updated":
                updated.append(iface)
            else:
                skipped.append(iface)
        return {
            "updated": updated,
            "failed": failed,
            "skipped": skipped,
            "updated_count": len(updated),
            "failed_count": len(failed),
        }

    async def bindings(self) -> list[dict[str, Any]]:
        rows = []
        for row in await self.store.list_docs(CORE, KIND_LOCATION):
            if isinstance(row, dict) and str(row.get("country_code") or "").strip():
                rows.append(row)
        return rows

    async def binding_for(self, country_code: str) -> dict[str, Any] | None:
        code = canonical_country_code(country_code)
        if not code:
            return None
        row = await self.store.get_doc(CORE, KIND_LOCATION, code)
        preferred = preferred_iface(code)
        legacy: dict[str, Any] | None = None
        for alias, iso in COUNTRY_FOR_IFACE.items():
            if iso != code or alias == code:
                continue
            found = await self.store.get_doc(CORE, KIND_LOCATION, alias)
            if isinstance(found, dict):
                legacy = found
                break
        if isinstance(legacy, dict) and (
            not isinstance(row, dict)
            or (
                str(legacy.get("iface") or "").strip() == preferred
                and str(row.get("iface") or "").strip() != preferred
            )
        ):
            return {**legacy, "country_code": code}
        return row if isinstance(row, dict) else None

    async def load_catalog(self) -> tuple[list[dict[str, Any]], bool]:
        """Relays last saved by the worker. Never calls the Mullvad API."""
        saved_at = await self.store.get_meta(CORE, CATALOG_AT_KEY, None)
        try:
            saved_at_f = float(saved_at) if saved_at is not None else 0.0
        except (TypeError, ValueError):
            saved_at_f = 0.0
        if _CACHE["rows"] and float(_CACHE["at"] or 0) == saved_at_f and saved_at_f > 0:
            fresh = (time.time() - saved_at_f) < CACHE_TTL
            return list(_CACHE["rows"]), fresh
        raw = await self.store.get_doc(CORE, KIND_CATALOG, CATALOG_ID)
        rows: list[dict[str, Any]] = []
        at = saved_at_f
        if isinstance(raw, dict) and isinstance(raw.get("rows"), list):
            rows = [row for row in raw["rows"] if isinstance(row, dict)]
            try:
                at = float(raw.get("at") or saved_at_f or 0)
            except (TypeError, ValueError):
                at = saved_at_f
        _CACHE["rows"] = rows
        _CACHE["at"] = at
        fresh = bool(rows) and at > 0 and (time.time() - at) < CACHE_TTL
        return list(rows), fresh

    async def persist_catalog(self, relays: list[dict[str, Any]]) -> None:
        rows = [row for row in relays if isinstance(row, dict)]
        fetched_at = float(_CACHE["at"]) if self.fetch is fetch_relays and rows == _CACHE["rows"] else time.time()
        if await self.store.get_meta(CORE, CATALOG_AT_KEY, None) == fetched_at:
            return
        _CACHE["at"] = fetched_at
        _CACHE["rows"] = rows
        await self.store.put_doc(CORE, KIND_CATALOG, CATALOG_ID, {"at": fetched_at, "rows": rows})
        await self.store.set_meta(CORE, CATALOG_AT_KEY, fetched_at)

    async def refresh_catalog(self) -> int:
        """Fetch relays, store them, and adopt interfaces. Worker only."""
        relays = await maybe_await(self.fetch())
        await self.persist_catalog(relays)
        await self.refresh_bindings(relays)
        return len(relays)

    async def locations(self, *, force: bool = False, ping: bool = False, cached: bool = False) -> dict[str, Any]:
        stale = False
        if cached:
            relays, fresh = await self.load_catalog()
            stale = not fresh
        else:
            relays = await maybe_await(fetch_relays(force=True) if force and self.fetch is fetch_relays else self.fetch())
            await self.persist_catalog(relays)
            await self.refresh_bindings(relays)
        bound: dict[str, dict[str, Any]] = {}
        for row in await self.bindings():
            code = canonical_country_code(str(row.get("country_code") or ""))
            if not code:
                continue
            current = bound.get(code)
            preferred = preferred_iface(code)
            row_iface = str(row.get("iface") or "").strip()
            if current is not None and not (
                row_iface == preferred and str(current.get("iface") or "").strip() != preferred
            ):
                continue
            bound[code] = {**row, "country_code": code}
        locations = []
        for item in group_locations(relays):
            code = item["country_code"]
            bind = bound.get(code)
            locations.append(
                {
                    **item,
                    "iface": str((bind or {}).get("iface") or item["iface"]),
                    "bound": bind is not None,
                    "adopted": bool((bind or {}).get("adopted")),
                    "hostname": str((bind or {}).get("hostname") or "") or None,
                    "endpoint": str((bind or {}).get("endpoint") or "") or None,
                    "fixed": bool((bind or {}).get("fixed") or (bind or {}).get("pinned")),
                    "pinned": bool((bind or {}).get("fixed") or (bind or {}).get("pinned")),
                    "ping_ms": None,
                    "ping_ip": None,
                    "reachable": None,
                    "ping_via": None,
                }
            )
        seen = {str(item.get("country_code") or "") for item in locations}
        for code, bind in bound.items():
            if code in seen:
                continue
            locations.append(
                {
                    "country_code": code,
                    "country_name": str(bind.get("country_name") or code.upper()),
                    "iface": str(bind.get("iface") or preferred_iface(code)),
                    "relay_count": 0,
                    "cities": [],
                    "bound": True,
                    "adopted": bool(bind.get("adopted")),
                    "hostname": str(bind.get("hostname") or "") or None,
                    "endpoint": str(bind.get("endpoint") or "") or None,
                    "fixed": bool(bind.get("fixed") or bind.get("pinned")),
                    "pinned": bool(bind.get("fixed") or bind.get("pinned")),
                    "ping_ms": None,
                    "ping_ip": None,
                    "reachable": None,
                    "ping_via": None,
                }
            )
            if cached:
                stale = True
        if ping:
            locations = await self._attach_pings(locations, relays)
        settings = await self.settings()
        payload = {
            "settings": {k: v for k, v in settings.items() if k != "private_key"},
            "locations": locations,
        }
        if stale:
            payload["stale"] = True
        return payload

    @staticmethod
    def _note_location_ping(
        locations: list[dict[str, Any]],
        country_code: str,
        latency: int,
        ip: str,
        *,
        via: str,
    ) -> bool:
        code = str(country_code or "")
        for item in locations:
            if str(item.get("country_code") or "") != code:
                continue
            current = item.get("ping_ms")
            if isinstance(current, int) and current <= latency and item.get("ping_via") == via:
                return False
            item["ping_ms"] = latency
            item["ping_ip"] = ip or None
            item["reachable"] = True
            item["ping_via"] = via
            return True
        return False

    async def _attach_pings(
        self,
        locations: list[dict[str, Any]],
        relays: list[dict[str, Any]],
        *,
        on_progress: Callable[[], Any] | None = None,
    ) -> list[dict[str, Any]]:
        jobs: list[tuple[str, str]] = []
        for item in locations:
            iface = str(item.get("iface") or "")
            has_tunnel = bool(item.get("bound") and iface and self._iface_up(iface))
            if has_tunnel:
                continue
            code = str(item.get("country_code") or "")
            candidates = active_relays(relays, code)
            for row in sample_relays(candidates, 12):
                ipv4 = str(row.get("ipv4_addr_in") or "").strip()
                if ipv4:
                    jobs.append((code, ipv4))

        best: dict[str, tuple[int, str]] = {}

        async def _probe(code: str, ip: str) -> tuple[bool, int | None]:
            result = await ping_relay_ip(ip, runner=self.runner, tcp=self.probe)
            ok, latency = result if isinstance(result, tuple) else (False, None)
            if ok and latency is not None:
                applied = self._note_location_ping(locations, code, int(latency), ip, via="relay")
                if applied and on_progress is not None:
                    await maybe_await(on_progress())
            return bool(ok), latency if isinstance(latency, int) else None

        if jobs:
            pinged = await bounded_gather(
                [lambda code=code, ip=ip: _probe(code, ip) for code, ip in jobs],
                limit=min(32, max(1, len(jobs))),
            )
            for (code, ip), result in zip(jobs, pinged):
                if not isinstance(result, tuple):
                    continue
                ok, latency = result
                if not ok or latency is None:
                    continue
                previous = best.get(code)
                if previous is None or latency < previous[0]:
                    best[code] = (latency, ip)

        tunnel_ifaces = [
            str(item.get("iface") or "")
            for item in locations
            if item.get("bound") and str(item.get("iface") or "") and self._iface_up(str(item.get("iface") or ""))
        ]
        tunnel_pings: dict[str, int] = {}
        if tunnel_ifaces:
            async def _probe_tunnel(iface: str) -> tuple[bool, str, int | None]:
                result = await maybe_await(self.egress_probe(interface=iface, runner=self.runner))
                if isinstance(result, tuple):
                    tunnel_ok, _message, tunnel_ms = result
                    if tunnel_ok and tunnel_ms:
                        for item in locations:
                            if str(item.get("iface") or "") != iface:
                                continue
                            item["ping_ms"] = int(tunnel_ms)
                            item["ping_ip"] = None
                            item["reachable"] = True
                            item["ping_via"] = "tunnel"
                            break
                        if on_progress is not None:
                            await maybe_await(on_progress())
                    return bool(tunnel_ok), str(_message or ""), int(tunnel_ms) if tunnel_ms else None
                return False, "", None

            probed = await gather_independent(*(_probe_tunnel(iface) for iface in tunnel_ifaces))
            for iface, result in zip(tunnel_ifaces, probed):
                if not isinstance(result, tuple):
                    continue
                tunnel_ok, _message, tunnel_ms = result
                if tunnel_ok and tunnel_ms:
                    tunnel_pings[iface] = int(tunnel_ms)

        for item in locations:
            code = str(item.get("country_code") or "")
            iface = str(item.get("iface") or "")
            has_tunnel = bool(item.get("bound") and iface and self._iface_up(iface))
            if has_tunnel:
                tunnel_ms = tunnel_pings.get(iface)
                if tunnel_ms:
                    item["ping_ms"] = tunnel_ms
                    item["ping_ip"] = None
                    item["reachable"] = True
                    item["ping_via"] = "tunnel"
                    continue
            catalog = best.get(code)
            if catalog:
                item["ping_ms"] = catalog[0]
                item["ping_ip"] = catalog[1]
                item["reachable"] = True
                item["ping_via"] = "relay"
            else:
                item["ping_ms"] = None
                item["ping_ip"] = None
                item["reachable"] = False
                item["ping_via"] = None
        return locations

    async def _canonicalize_stored_bindings(self) -> None:
        """Move location docs keyed by a legacy iface (sw) onto the ISO code (se)."""
        for row in await self.bindings():
            stored = str(row.get("country_code") or "").strip().lower()
            canonical = canonical_country_code(stored)
            if not canonical or canonical == stored:
                continue
            payload = {**row, "country_code": canonical}
            existing = await self.store.get_doc(CORE, KIND_LOCATION, canonical)
            alias_iface = str(row.get("iface") or "").strip()
            if isinstance(existing, dict):
                existing_iface = str(existing.get("iface") or "").strip()
                if existing_iface and alias_iface and existing_iface != alias_iface:
                    log.warning(
                        "mullvad binding alias %s left in place; %s already uses iface %s",
                        stored,
                        canonical,
                        existing_iface,
                    )
                    continue
            await self.store.put_doc(CORE, KIND_LOCATION, canonical, payload)
            await self.store.delete_doc(CORE, KIND_LOCATION, stored)

    async def refresh_bindings(self, relays: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        await self._canonicalize_stored_bindings()
        catalog = relays if relays is not None else await maybe_await(self.fetch())
        bindings = await self.bindings()
        claimed_ifaces = {
            str(row.get("iface") or "").strip()
            for row in bindings
            if str(row.get("iface") or "").strip()
        }
        claimed_countries = {
            canonical_country_code(str(row.get("country_code") or ""))
            for row in bindings
            if canonical_country_code(str(row.get("country_code") or ""))
        }

        for iface, parsed, live in await self._scan_interfaces():
            if iface in claimed_ifaces:
                await self._seed_settings_from_conf(parsed)
                continue
            pubkey = ""
            endpoint = ""
            if live:
                pubkey = str(live.get("public_key") or "").strip()
                endpoint = str(live.get("endpoint") or "").strip()
            if not pubkey:
                peers = parsed.get("peers") or []
                if peers:
                    pubkey = str(peers[0].get("PublicKey") or "").strip()
                    endpoint = str(peers[0].get("Endpoint") or "").strip()
            relay = match_relay(catalog, pubkey=pubkey, endpoint_host=endpoint)
            if relay is None:
                continue
            code = str(relay.get("country_code") or "").strip().lower()
            if not code or code in claimed_countries:
                continue
            await self._put_binding(
                country_code=code,
                iface=iface,
                relay=relay,
                adopted=True,
            )
            claimed_ifaces.add(iface)
            claimed_countries.add(code)
            await self._seed_settings_from_conf(parsed)

        return await self.bindings()

    async def ensure(self, country_code: str) -> dict[str, Any]:
        code = require_country_code(country_code)

        relays = await maybe_await(self.fetch())
        await self.refresh_bindings(relays)
        candidates = active_relays(relays, code)
        if not candidates:
            raise AgentError("NOT_FOUND", f"No active Mullvad relays for {code}", 404)

        bind = await self.binding_for(code)
        iface = str((bind or {}).get("iface") or "").strip() or await self._allocate_iface(code)
        normalized = normalize_exit_interface(iface)
        if not normalized:
            raise AgentError("VALIDATION_ERROR", f"Invalid interface name [{iface}]", 422)
        iface = normalized

        current_host = str((bind or {}).get("hostname") or "")
        healthy = False
        if bind and self._iface_up(iface):
            healthy = await maybe_await(self._iface_healthy(iface))

        relay = None
        if healthy and bind:
            relay = next((row for row in candidates if str(row.get("hostname") or "") == current_host), None)
        if relay is None:
            exclude = current_host if not healthy else ""
            relay = await pick_best_relay(
                candidates,
                exclude_hostname=exclude,
                probe=self.probe,
                metric=RELAY_METRIC_PING,
            )
        if relay is None:
            relay = candidates[0]

        await self._apply_relay(iface, relay)
        await self._put_binding(country_code=code, iface=iface, relay=relay, adopted=bool((bind or {}).get("adopted")))
        return self._present_binding(await self.binding_for(code) or {})

    async def fallback_iface(self, iface: str, *, relays: list[dict[str, Any]] | None = None, probe_failed: bool = False) -> dict[str, Any] | None:
        name = str(iface or "").strip()
        if not name:
            return None
        if relays is None:
            relays = await maybe_await(self.fetch())
            await self.refresh_bindings(relays)
        for bind in await self.bindings():
            if str(bind.get("iface") or "").strip() == name:
                return await self._fallback_one(bind, relays, probe_failed=probe_failed, automatic=probe_failed)
        code = country_for_iface_name(name)
        if not code:
            log.warning("mullvad fallback skipped iface=%s: no country binding", name)
            return None
        bind = await self.binding_for(code) or {}
        live = await self._live_peer(name) or {}
        match = match_relay(
            relays,
            pubkey=str(live.get("public_key") or ""),
            endpoint_host=str(live.get("endpoint") or ""),
        )
        if match is None or canonical_country_code(str(match.get("country_code") or "")) != code:
            log.debug("mullvad fallback skipped iface=%s: no verified Mullvad peer", name)
            return None
        hostname = str(match.get("hostname") or "")
        synthesized = {
            **bind,
            "country_code": code,
            "iface": name,
            "hostname": hostname,
            "adopted": bool(bind.get("adopted", True)),
        }
        log.info("mullvad fallback iface=%s country=%s hostname=%s", name, code, hostname or "-")
        return await self._fallback_one(synthesized, relays, probe_failed=probe_failed, automatic=probe_failed)

    async def fallback(self, country_code: str | None = None, *, optimize: bool = False, refresh: bool = True, automatic: bool = False) -> dict[str, Any]:
        relays = await maybe_await(self.fetch())
        if refresh:
            await self.refresh_bindings(relays)
        targets = await self.bindings()
        if country_code:
            code = require_country_code(country_code)
            targets = [
                row
                for row in targets
                if canonical_country_code(str(row.get("country_code") or "")) == code
            ]
            if not targets:
                raise AgentError("NOT_FOUND", f"No Mullvad binding for {code}", 404)

        changed: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        failed: list[dict[str, Any]] = []
        async def check(bind: dict[str, Any]) -> dict[str, Any]:
            try:
                return await self._fallback_one(bind, relays, optimize=optimize, automatic=automatic)
            except Exception as exc:
                log.warning("mullvad fallback failed iface=%s: %s", bind.get("iface"), exc)
                return {**self._present_binding(bind), "status": "failed", "message": str(exc)}

        results = await bounded_gather(
            [lambda bind=bind: check(bind) for bind in targets],
            limit=self.lifecycle_concurrency,
        )
        for result in results:
            if not isinstance(result, dict):
                continue
            status = result.get("status")
            if status == "changed":
                changed.append(result)
            elif status == "failed":
                failed.append(result)
            else:
                skipped.append(result)
        return {"changed": changed, "skipped": skipped, "failed": failed, "optimize": bool(optimize)}

    async def catalog_relays(self) -> list[dict[str, Any]]:
        """Relays last saved by the worker. Live Mullvad is only a cold-cache fallback."""
        rows, _fresh = await self.load_catalog()
        if rows:
            return rows
        fetched = await maybe_await(self.fetch())
        rows = [row for row in (fetched or []) if isinstance(row, dict)]
        if rows:
            await self.persist_catalog(rows)
        return rows

    async def country_relays(
        self,
        country_code: str,
        *,
        ping: bool = True,
        on_row: Callable[[dict[str, Any]], Any] | None = None,
    ) -> dict[str, Any]:
        code = require_country_code(country_code)

        relays = await self.catalog_relays()
        candidates = active_relays(relays, code)
        if not candidates:
            raise AgentError("NOT_FOUND", f"No active Mullvad relays for {code}", 404)

        bind = await self.binding_for(code) or {}
        current_host = str(bind.get("hostname") or "").strip().lower()
        current_fixed = bool(bind.get("fixed") or bind.get("pinned"))
        metric = await self.relay_metric()
        mode = await self.relay_mode()

        def present(row: dict[str, Any], ping_ms: int | None) -> dict[str, Any]:
            host = str(row.get("hostname") or "").strip().lower()
            is_current = host == current_host
            return present_relay_row(
                row,
                ping_ms=ping_ms,
                measured=ping_ms is not None,
                current=is_current,
                fixed=bool(is_current and current_fixed),
            )

        rows: list[dict[str, Any]] = []
        if not ping:
            rows = [present(row, None) for row in candidates]
            rows.sort(key=lambda item: (0 if item.get("current") else 1, str(item.get("hostname") or "")))
        else:
            ping_by_host: dict[str, int | None] = {}

            async def emit(row: dict[str, Any], latency: int | None, measured: bool) -> None:
                ping_ms = int(latency) if measured and latency is not None and int(latency) < 40_000 else None
                host = str(row.get("hostname") or "").strip().lower()
                ping_by_host[host] = ping_ms
                if on_row is not None:
                    await maybe_await(on_row(present(row, ping_ms)))

            scored = await score_relays(
                candidates,
                probe=self.probe,
                prefer_measured=False,
                metric=metric,
                on_scored=emit,
            )
            for _score, row in scored:
                host = str(row.get("hostname") or "").strip().lower()
                rows.append(present(row, ping_by_host.get(host)))

        return {
            "country_code": code,
            "iface": str(bind.get("iface") or preferred_iface(code) or ""),
            "bound": bool(bind),
            "current_hostname": str(bind.get("hostname") or "") or None,
            "current_fixed": current_fixed,
            "relay_metric": metric,
            "relay_mode": mode,
            "ping_via": "agent",
            "relays": rows,
        }

    async def switch_relay(
        self,
        country_code: str,
        hostname: str,
        *,
        fixed: bool = False,
        pin: bool | None = None,
    ) -> dict[str, Any]:
        code = require_country_code(country_code)
        host = str(hostname or "").strip()
        if not host:
            raise AgentError("VALIDATION_ERROR", "hostname is required", 422)

        pin_fixed = bool(fixed if pin is None else pin)

        relays = await maybe_await(self.fetch())
        await self.refresh_bindings(relays)
        candidates = active_relays(relays, code)
        relay = next(
            (row for row in candidates if str(row.get("hostname") or "").strip().lower() == host.lower()),
            None,
        )
        if relay is None:
            raise AgentError("NOT_FOUND", f"Relay [{host}] not found for {code}", 404)

        bind = await self.binding_for(code)
        if not bind:
            raise AgentError("NOT_FOUND", f"No Mullvad binding for {code}; ensure the location first", 404)

        iface = str(bind.get("iface") or "").strip()
        if not iface:
            raise AgentError("VALIDATION_ERROR", f"Missing interface for {code}", 422)

        previous = str(bind.get("hostname") or "").strip()
        await self._apply_relay(iface, relay)
        await self._put_binding(
            country_code=code,
            iface=iface,
            relay=relay,
            adopted=bool(bind.get("adopted")),
            extra={
                "last_fallback_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "last_error": "",
                "manual_switch": True,
                "fixed": pin_fixed,
                "pinned": pin_fixed,
            },
        )
        presented = self._present_binding(await self.binding_for(code) or bind)
        return {
            **presented,
            "status": "changed" if previous.lower() != host.lower() else "ok",
            "previous_hostname": previous or None,
            "fixed": pin_fixed,
            "message": (
                f"pinned to {host}"
                if pin_fixed and previous.lower() != host.lower()
                else (
                    f"switched to {host}"
                    if previous.lower() != host.lower()
                    else (f"already pinned on {host}" if pin_fixed else f"already on {host}")
                )
            ),
        }

    async def set_relay_fixed(self, country_code: str, fixed: bool) -> dict[str, Any]:
        """Pin/unpin current relay for one country without changing the peer."""
        code = require_country_code(country_code)

        bind = await self.binding_for(code)
        if not bind:
            raise AgentError("NOT_FOUND", f"No Mullvad binding for {code}; ensure the location first", 404)

        hostname = str(bind.get("hostname") or "").strip()
        if bool(fixed) and not hostname:
            raise AgentError("VALIDATION_ERROR", f"No current relay to pin for {code}", 422)

        iface = str(bind.get("iface") or "").strip()
        pin_fixed = bool(fixed)
        await self._put_binding(
            country_code=code,
            iface=iface,
            relay=None,
            adopted=bool(bind.get("adopted")),
            extra={
                "hostname": hostname,
                "fixed": pin_fixed,
                "pinned": pin_fixed,
                "last_error": "",
            },
        )
        presented = self._present_binding(await self.binding_for(code) or bind)
        return {
            **presented,
            "status": "ok",
            "fixed": pin_fixed,
            "message": f"relay fixed on {hostname}" if pin_fixed else f"relay unfixed for {code}",
        }

    async def status(self, *, probe: bool = False, refresh: bool = True) -> dict[str, Any]:
        """Service snapshot for the panel.

        Default is lightweight (link + handshake + unit) — full curl egress on every
        tunnel made panel calls hit 504 during auto-update / busy Agent.
        Pass probe=True only when an explicit health check is requested.
        """
        if refresh:
            await self.refresh_bindings()

        async def _row(bind: dict[str, Any]) -> dict[str, Any]:
            iface = str(bind.get("iface") or "")
            up = bool(iface and self._iface_up(iface) and not await self._tunnel_disabled(iface))
            handshake = await maybe_await(self._latest_handshake(iface)) if up else None
            has_handshake = bool(handshake and int(handshake) > 0)
            ok = False
            message = "interface down"
            latency = None
            unit = {
                "unit": None,
                "active": False,
                "enabled": False,
                "state": "missing",
            }
            if up and probe:
                (ok, message, latency), unit = await gather_independent(
                    maybe_await(self.egress_probe(interface=iface, runner=self.runner)),
                    self._unit_status(iface),
                )
            elif up:
                ok = has_handshake
                message = "handshake ok" if has_handshake else "waiting for handshake"
                unit = await self._unit_status(iface) if iface else unit
            elif iface:
                unit = await self._unit_status(iface)
            return {
                **self._present_binding(bind),
                "up": up,
                "healthy": ok,
                "handshake": has_handshake,
                "handshake_at": handshake,
                "message": message if up else (unit.get("state") or message),
                "latency_ms": latency,
                "unit": unit.get("unit"),
                "unit_active": bool(unit.get("active")),
                "unit_enabled": bool(unit.get("enabled")),
                "service_state": unit.get("state") or ("running" if up else "stopped"),
            }

        rows = [
            row
            for row in await gather_independent(*(_row(bind) for bind in await self.bindings()))
            if isinstance(row, dict)
        ]
        settings = await self.settings()
        settings.pop("private_key", None)
        return {"settings": settings, "tunnels": rows, "probed": bool(probe)}

    async def control_tunnel(self, iface: str, action: str) -> dict[str, Any]:
        """Start / stop / restart one Mullvad exit (systemd unit + live WireGuard iface)."""
        name = normalize_exit_interface(str(iface or ""))
        if not name:
            raise AgentError("VALIDATION_ERROR", "Invalid Mullvad interface", 422)
        verb = str(action or "").strip().lower()
        if verb not in {"start", "stop", "restart"}:
            raise AgentError("VALIDATION_ERROR", "action must be start, stop, or restart", 422)
        report = await self._run_tunnel_lifecycle(verb, [(name, name)])
        row = dict((report.get("results") or [{}])[0])
        if not row.get("ok"):
            raise AgentError(
                str(row.get("code") or "EXEC_ERROR"),
                str(row.get("error") or row.get("message") or f"failed to {verb} {name}"),
                int(row.get("status") or 500),
            )
        bind = await self._binding_for_iface(name)
        row["binding"] = self._present_binding(bind) if bind else {"iface": name}
        return row

    async def control_tunnels(self, action: str, *, ifaces: list[str] | None = None) -> dict[str, Any]:
        verb = str(action or "").strip().lower()
        if verb not in {"start", "stop", "restart"}:
            raise AgentError("VALIDATION_ERROR", "action must be start, stop, or restart", 422)
        wanted = None if ifaces is None else {normalize_exit_interface(str(name or "")) for name in ifaces}
        if wanted is not None and (not wanted or None in wanted):
            raise AgentError("VALIDATION_ERROR", "Provide valid Mullvad interface names", 422)
        targets: list[tuple[str, str]] = []
        bindings = {}
        for bind in await self.bindings():
            iface = normalize_exit_interface(str(bind.get("iface") or ""))
            if not iface or iface in bindings:
                continue
            if wanted is not None and iface not in wanted:
                continue
            bindings[iface] = bind
            interface_id = str(bind.get("country_code") or iface)
            targets.append((interface_id, iface))
        if not targets and wanted:
            raise AgentError("NOT_FOUND", "No matching Mullvad tunnels", 404)
        report = await self._run_tunnel_lifecycle(verb, targets)
        for row in report.get("results", []):
            iface = row["interface_name"]
            if iface in bindings:
                row["binding"] = self._present_binding(bindings[iface])
        return report

    async def _run_tunnel_lifecycle(self, verb: str, targets: list[tuple[str, str]]) -> dict[str, Any]:
        return await run_interface_operations(
            targets,
            verb,
            self._apply_tunnel_action,
            locks=self._tunnel_locks,
            limit=self.lifecycle_concurrency,
            timeout=self.lifecycle_timeout,
            logger=log,
        )

    async def _tunnel_disabled(self, iface: str) -> bool:
        return bool(await self.store.get_doc(CORE, KIND_DISABLED_TUNNEL, iface))

    async def _apply_tunnel_action(self, _interface_id: str, iface: str, action: str) -> dict[str, Any]:
        """One start or stop. Restart's stop-then-start order is owned by the scheduler."""
        name = normalize_exit_interface(str(iface or ""))
        if not name:
            return {
                "ok": False,
                "code": "VALIDATION_ERROR",
                "status": 422,
                "error": "Invalid Mullvad interface",
            }
        verb = str(action or "").strip().lower()
        try:
            if verb == "stop":
                await self.store.put_doc(CORE, KIND_DISABLED_TUNNEL, name, {"disabled": True})
                result = await self._stop_tunnel(name)
                if not result.get("ok"):
                    await self.store.delete_doc(CORE, KIND_DISABLED_TUNNEL, name)
                return result
            if verb == "start":
                was_disabled = await self._tunnel_disabled(name)
                await self.store.delete_doc(CORE, KIND_DISABLED_TUNNEL, name)
                try:
                    result = await self._start_tunnel(name)
                    if result.get("ok"):
                        return result
                except BaseException:
                    if was_disabled:
                        await self.store.put_doc(CORE, KIND_DISABLED_TUNNEL, name, {"disabled": True})
                    raise
                if was_disabled:
                    await self.store.put_doc(CORE, KIND_DISABLED_TUNNEL, name, {"disabled": True})
                return result
        except AgentError as exc:
            return {"ok": False, "code": exc.code, "status": exc.status, "error": exc.message, "iface": name}
        return {
            "ok": False,
            "code": "VALIDATION_ERROR",
            "status": 422,
            "error": "action must be start, stop, or restart",
            "iface": name,
        }

    async def _binding_for_iface(self, name: str) -> dict[str, Any] | None:
        return next(
            (
                row
                for row in await self.bindings()
                if normalize_exit_interface(str(row.get("iface") or "")) == name
            ),
            None,
        )

    def _tunnel_state(
        self,
        name: str,
        verb: str,
        unit: dict[str, Any],
        *,
        ok: bool,
        message: str,
    ) -> dict[str, Any]:
        return {
            "ok": ok,
            "iface": name,
            "action": verb,
            "up": not (verb == "stop" and ok) and self._iface_up(name),
            "unit": unit.get("unit"),
            "unit_active": bool(unit.get("active")),
            "service_state": unit.get("state"),
            "message": message,
            "binding": {"iface": name},
        }

    async def _stop_tunnel(self, name: str) -> dict[str, Any]:
        instance = f"agent-mullvad-wg@{name}.service"
        stop = await self._exec(["systemctl", "disable", "--now", instance], check=False, timeout=30)
        link = await self._exec(["ip", "link", "set", "dev", name, "down"], check=False, timeout=10)
        stop_rc = int(getattr(stop, "returncode", 1) or 0)
        link_rc = int(getattr(link, "returncode", 1) or 0)
        stop_err = self._proc_err(stop, "")
        link_err = self._proc_err(link, "")
        stop_ok = stop_rc in {0, 5} or "not loaded" in stop_err.lower() or "not found" in stop_err.lower()
        link_ok = link_rc == 0 or any(
            needle in link_err.lower()
            for needle in ("cannot find device", "does not exist", "not found")
        )
        unit = await self._unit_status(name)
        if not (stop_ok and link_ok):
            detail = stop_err or link_err or f"failed to stop {instance}"
            return self._tunnel_state(name, "stop", unit, ok=False, message=detail) | {
                "error": detail,
                "code": "EXEC_ERROR",
                "status": 500,
            }
        return self._tunnel_state(name, "stop", unit, ok=True, message=f"stopped {name}")

    async def _start_tunnel(self, name: str) -> dict[str, Any]:
        path = conf_path(self.config_dir, name)
        instance = f"agent-mullvad-wg@{name}.service"
        if not path.is_file():
            raise AgentError("NOT_FOUND", f"Mullvad conf missing for {name}", 404)
        # Never rewrite PrivateKey here — conf on disk is source of truth for start/restart.
        # Explicit key rotation goes through save_settings → propagate_account only.
        await self._ensure_persist_unit(name, activate=False)
        await maybe_await(self._sync_iface(name, path))
        start = await self._exec(["systemctl", "start", instance], check=False, timeout=30)
        unit = await self._unit_status(name)
        started = bool(unit.get("active")) or self._iface_up(name)
        if not started and int(getattr(start, "returncode", 1) or 0) != 0:
            detail = self._proc_err(start, f"failed to start {instance}")
            return self._tunnel_state(name, "start", unit, ok=False, message=detail) | {
                "error": detail,
                "code": "EXEC_ERROR",
                "status": 500,
            }
        return self._tunnel_state(name, "start", unit, ok=True, message=f"started {name}")

    async def _unit_status(self, iface: str) -> dict[str, Any]:
        name = normalize_exit_interface(str(iface or ""))
        instance = f"agent-mullvad-wg@{name}.service" if name else None
        if not name or shutil.which("systemctl") is None:
            return {
                "unit": instance,
                "active": False,
                "enabled": False,
                "state": "unavailable",
            }
        active, enabled = await gather_independent(
            self._exec(["systemctl", "is-active", instance], check=False, timeout=10),
            self._exec(["systemctl", "is-enabled", instance], check=False, timeout=10),
        )
        active_out = (getattr(active, "stdout", "") or "").strip().lower()
        enabled_out = (getattr(enabled, "stdout", "") or "").strip().lower()
        is_active = getattr(active, "returncode", 1) == 0 or active_out == "active"
        is_enabled = getattr(enabled, "returncode", 1) == 0 or enabled_out in {
            "enabled",
            "enabled-runtime",
            "static",
            "alias",
            "indirect",
        }
        state = active_out or ("running" if is_active else "stopped")
        return {
            "unit": instance,
            "active": is_active,
            "enabled": is_enabled,
            "state": state,
        }

    async def fallback_events(self) -> list[dict[str, Any]]:
        rows = await self.store.list_docs(CORE, KIND_FALLBACK_EVENT)
        return sorted(rows, key=lambda row: (row["created_at"], row["id"]))[-FALLBACK_EVENT_LIMIT:]

    async def _record_fallback_event(self, iface: str, previous: str, result: dict[str, Any]) -> None:
        hostname = str(result.get("hostname") or "")
        if not hostname or hostname.lower() == previous.lower():
            return

        event_id = uuid.uuid4().hex
        await self.store.put_doc(CORE, KIND_FALLBACK_EVENT, event_id, {
            "id": event_id,
            "created_at": int(time.time()),
            "iface": iface,
            "country_code": result.get("country_code"),
            "previous_hostname": previous,
            "hostname": hostname,
            "egress_ok": bool(result.get("egress_ok")),
        })
        rows = await self.store.list_docs(CORE, KIND_FALLBACK_EVENT)
        for row in sorted(rows, key=lambda row: (row["created_at"], row["id"]))[:-FALLBACK_EVENT_LIMIT]:
            await self.store.delete_doc(CORE, KIND_FALLBACK_EVENT, row["id"])

    async def _fallback_one(
        self,
        bind: dict[str, Any],
        relays: list[dict[str, Any]],
        *,
        optimize: bool = False,
        probe_failed: bool = False,
        automatic: bool = False,
    ) -> dict[str, Any]:
        iface = normalize_exit_interface(bind.get("iface"))
        if not iface:
            return {**self._present_binding(bind), "status": "failed", "message": "missing iface"}
        async with self._tunnel_locks.lock(iface):
            # The API probe and periodic worker are independent processes.
            with (self.config_dir / f".{iface}.agent-fallback.lock").open("a") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return {**self._present_binding(bind), "status": "ok", "message": "fallback already running"}
                latest = await self.binding_for(str(bind.get("country_code") or ""))
                if latest and latest.get("iface") == iface:
                    bind = latest
                result = await self._fallback_locked(bind, relays, optimize=optimize, probe_failed=probe_failed, automatic=automatic)
                if automatic and result.get("status") == "changed":
                    try:
                        await self._record_fallback_event(iface, str(bind.get("hostname") or ""), result)
                    except Exception:
                        log.exception("mullvad fallback event write failed iface=%s", iface)
                return result

    async def _fallback_locked(
        self,
        bind: dict[str, Any],
        relays: list[dict[str, Any]],
        *,
        optimize: bool = False,
        probe_failed: bool = False,
        automatic: bool = False,
    ) -> dict[str, Any]:
        code = canonical_country_code(str(bind.get("country_code") or ""))
        if code:
            bind = {**bind, "country_code": code}
        iface = str(bind.get("iface") or "").strip()
        hostname = str(bind.get("hostname") or "")
        presented = self._present_binding(bind)
        if not iface:
            return {**presented, "status": "failed", "message": "missing iface"}
        if await self._tunnel_disabled(iface):
            return {**presented, "status": "ok", "message": "tunnel disabled"}

        # Per-country pin only — global relay_mode is metric selection (ping/speed), not lock-all.
        if bool(bind.get("fixed") or bind.get("pinned")):
            return {
                **presented,
                "status": "ok",
                "message": "fixed relay — automatic switch disabled for this node",
            }

        # Recent handshake = tunnel is exchanging data. Curl egress often flakes under
        # ads/dns/load; switching relays then kills traffic about one worker cycle later.
        if (automatic or not probe_failed) and not optimize and self._iface_up(iface) and await self._has_recent_handshake(iface, max_age=180):
            return {
                **presented,
                "status": "ok",
                "message": "handshake recent — skip fallback",
            }

        healthy = self._iface_up(iface) and await maybe_await(self._iface_healthy(iface))
        if healthy and not optimize:
            return {**presented, "status": "ok", "message": "healthy"}

        config = conf_path(self.config_dir, iface)
        previous_config: str | None = None
        if automatic:
            # One failed external probe can be a routing or test endpoint failure.
            if not self._iface_up(iface):
                started = await self._start_tunnel(iface)
                if not started.get("ok"):
                    return {**presented, "status": "failed", "message": "current tunnel could not start"}
            await asyncio.sleep(1)
            if self._iface_up(iface) and (
                await self._has_recent_handshake(iface)
                or await maybe_await(self._iface_healthy(iface))
            ):
                return {**presented, "status": "ok", "message": "relay recovered on recheck"}
            if not config.is_file():
                return {**presented, "status": "failed", "message": "cannot safely switch without existing config"}
            previous_config = config.read_text(encoding="utf-8")

        candidates = active_relays(relays, code)
        tried = {hostname.strip().lower()} if hostname.strip() and not optimize else set()
        last_error = "no Mullvad relay left in country"
        last_changed: dict[str, Any] | None = None
        if not candidates:
            log.warning("mullvad fallback no catalog relays country=%s iface=%s", code, iface)
            return {**presented, "status": "failed", "message": last_error}

        metric = await self.relay_metric()
        if metric == RELAY_METRIC_SPEED and optimize:
            return await self._fallback_one_by_speed(
                bind,
                candidates,
                optimize=optimize,
                healthy=healthy,
                tried=tried,
            )

        scored = await score_relays(
            candidates, exclude_hostnames=tried, probe=self.probe, prefer_measured=False,
        )
        if optimize and healthy:
            if not scored:
                return {**presented, "status": "ok", "message": "healthy"}
            best_score, best = scored[0]
            best_host = str(best.get("hostname") or "").strip()
            if best_host.lower() == hostname.strip().lower():
                return {**presented, "status": "ok", "message": "already best by ping"}
            current_score = next(
                (
                    score
                    for score, row in scored
                    if str(row.get("hostname") or "").strip().lower() == hostname.strip().lower()
                ),
                None,
            )
            if (
                current_score is not None
                and best_score < 40_000
                and current_score < 40_000
                and (current_score - best_score) < max(20, int(current_score * 0.2))
            ):
                return {
                    **presented,
                    "status": "ok",
                    "message": f"current relay within ping margin ({current_score}ms vs {best_score}ms)",
                }
            tried = {hostname.strip().lower()} if hostname.strip() else set()

        attempts = min(4, max(1, len(candidates)))
        log.info(
            "mullvad fallback start country=%s iface=%s candidates=%s exclude=%s optimize=%s metric=%s",
            code,
            iface,
            len(candidates),
            ",".join(sorted(tried)) or "-",
            optimize,
            metric,
        )
        shortlist = [
            relay for _, relay in scored
            if str(relay.get("hostname") or "").strip().lower() not in tried
        ]
        attempted_switch = False
        for relay in shortlist[:attempts]:
            relay_host = str(relay.get("hostname") or "").strip()
            try:
                attempted_switch = True
                await self._apply_relay(iface, relay)
                if automatic:
                    await self._restart_fallback_tunnel(iface)
                    await asyncio.sleep(max(1.0, float(self.handshake_wait or 0)))
                    if not await maybe_await(self._iface_healthy(iface)):
                        await asyncio.sleep(2)
                        if not await maybe_await(self._iface_healthy(iface)):
                            last_error = f"egress still down after restarting {relay_host}"
                            continue
                await self._put_binding(
                    country_code=code,
                    iface=iface,
                    relay=relay,
                    adopted=bool(bind.get("adopted")),
                    extra={
                        "last_fallback_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "last_error": "",
                        "manual_switch": False,
                        "fixed": False,
                        "pinned": False,
                    },
                )
                log.info("mullvad fallback country=%s iface=%s hostname=%s", code, iface, relay_host)
                last_changed = {
                    **self._present_binding(await self.binding_for(code) or bind),
                    "status": "changed",
                    "message": f"switched to {relay_host}",
                }
                if automatic:
                    return {**last_changed, "egress_ok": True}
                wait = float(getattr(self, "handshake_wait", 0) or 0)
                if wait > 0:
                    await asyncio.sleep(wait)
                if await maybe_await(self._iface_healthy(iface)):
                    return {**last_changed, "egress_ok": True}
                log.warning(
                    "mullvad fallback still unhealthy country=%s iface=%s hostname=%s",
                    code,
                    iface,
                    relay_host,
                )
                last_error = f"egress still down after {relay_host}"
            except Exception as exc:
                if not automatic and not isinstance(exc, AgentError):
                    raise
                last_error = exc.message if isinstance(exc, AgentError) else str(exc)
                log.warning(
                    "mullvad fallback apply failed country=%s iface=%s hostname=%s: %s",
                    code,
                    iface,
                    relay_host,
                    last_error,
                )
        if previous_config is not None and attempted_switch:
            try:
                atomic_write_sync(config, previous_config, mode=0o600)
                await maybe_await(self._sync_iface(iface, config))
                await self._restart_fallback_tunnel(iface)
            except Exception as exc:
                last_error = f"{last_error}; restore failed: {exc}"

        if optimize and healthy:
            previous = next(
                (row for row in candidates if str(row.get("hostname") or "").strip().lower() == hostname.lower()),
                None,
            )
            if previous is not None and shortlist:
                try:
                    await self._apply_relay(iface, previous)
                    await self.store.put_doc(CORE, KIND_LOCATION, code, bind)
                    return {**presented, "status": "failed", "message": last_error}
                except AgentError as exc:
                    return {**presented, "status": "failed", "message": f"{last_error}; restore failed: {exc.message}"}

        if last_changed is not None:
            return {**last_changed, "message": f"{last_changed['message']} (egress still down)"}
        return {**presented, "status": "failed", "message": last_error}

    async def _restart_fallback_tunnel(self, iface: str) -> None:
        await self._exec(
            ["systemctl", "restart", f"agent-mullvad-wg@{iface}.service"],
            check=True,
            timeout=30,
        )

    async def _measure_iface_speed(self, iface: str) -> float | None:
        ok, _message, mbps = await curl_speed_mbps(interface=iface, runner=self.runner)
        if not ok or mbps is None:
            return None
        return float(mbps)

    async def _fallback_one_by_speed(
        self,
        bind: dict[str, Any],
        candidates: list[dict[str, Any]],
        *,
        optimize: bool,
        healthy: bool,
        tried: set[str],
    ) -> dict[str, Any]:
        """Pick relay by real curl download Mbps bound to the WireGuard iface name."""
        code = str(bind.get("country_code") or "").strip().lower()
        iface = str(bind.get("iface") or "").strip()
        hostname = str(bind.get("hostname") or "").strip()
        presented = self._present_binding(bind)
        if not iface:
            return {**presented, "status": "failed", "message": "missing iface"}

        if healthy and not optimize:
            return {**presented, "status": "ok", "message": "healthy"}

        shortlist_n = 5 if optimize else 4
        ranked = await score_relays(
            candidates,
            exclude_hostnames=tried,
            probe=self.probe,
            prefer_measured=True,
            metric=RELAY_METRIC_PING,
        )
        shortlist = [row for _score, row in ranked[:shortlist_n]]
        if not shortlist:
            return {**presented, "status": "failed", "message": "no Mullvad relay left in country"}

        log.info(
            "mullvad speed-rank start country=%s iface=%s shortlist=%s optimize=%s",
            code,
            iface,
            ",".join(str(r.get("hostname") or "") for r in shortlist),
            optimize,
        )

        best_relay: dict[str, Any] | None = None
        best_mbps = -1.0
        current_mbps: float | None = None
        last_error = "speed probe failed"
        applied_host = hostname
        current_relay = next(
            (row for row in candidates if str(row.get("hostname") or "").strip().lower() == hostname.lower()),
            None,
        )

        # Measure current first without switching when already healthy.
        if healthy and hostname:
            current_mbps = await self._measure_iface_speed(iface)
            if current_mbps is not None:
                best_mbps = current_mbps
                best_relay = current_relay
                log.info(
                    "mullvad speed current iface=%s hostname=%s mbps=%s",
                    iface,
                    hostname,
                    current_mbps,
                )

        for relay in shortlist:
            relay_host = str(relay.get("hostname") or "").strip()
            if not relay_host:
                continue
            if relay_host.lower() in tried and relay_host.lower() != hostname.lower():
                continue
            if healthy and relay_host.lower() == hostname.lower():
                continue
            try:
                applied_host = relay_host
                await self._apply_relay(iface, relay)
                await self._put_binding(
                    country_code=code,
                    iface=iface,
                    relay=relay,
                    adopted=bool(bind.get("adopted")),
                    extra={
                        "last_fallback_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "last_error": "",
                        "manual_switch": False,
                        "fixed": False,
                        "pinned": False,
                    },
                )
                wait = float(getattr(self, "handshake_wait", 0) or 0)
                if wait > 0:
                    await asyncio.sleep(wait)
                mbps = await self._measure_iface_speed(iface)
                if mbps is None:
                    last_error = f"curl speed failed on {relay_host}"
                    tried.add(relay_host.lower())
                    continue
                log.info(
                    "mullvad speed measured iface=%s hostname=%s mbps=%s",
                    iface,
                    relay_host,
                    mbps,
                )
                if mbps > best_mbps:
                    best_mbps = mbps
                    best_relay = relay
            except AgentError as exc:
                last_error = exc.message
                log.warning(
                    "mullvad speed apply failed country=%s iface=%s hostname=%s: %s",
                    code,
                    iface,
                    relay_host,
                    exc.message,
                )
                tried.add(relay_host.lower())

        no_measurement = best_relay is None
        if no_measurement and healthy:
            best_relay = current_relay
        if best_relay is None:
            return {**presented, "status": "failed", "message": last_error}

        if (
            optimize and healthy and current_relay is not None and current_mbps is not None
            and (best_mbps - current_mbps) < max(0.5, current_mbps * 0.1)
        ):
            best_relay = current_relay
            best_mbps = current_mbps

        best_host = str(best_relay.get("hostname") or "").strip()
        if applied_host.lower() != best_host.lower():
            try:
                await self._apply_relay(iface, best_relay)
                await self._put_binding(
                    country_code=code,
                    iface=iface,
                    relay=best_relay,
                    adopted=bool(bind.get("adopted")),
                    extra={
                        "last_fallback_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "last_error": "",
                        "manual_switch": False,
                        "fixed": False,
                        "pinned": False,
                    },
                )
            except AgentError as exc:
                return {**presented, "status": "failed", "message": exc.message}

        if no_measurement:
            return {**presented, "status": "failed", "message": last_error}
        if best_host.lower() == hostname.lower():
            return {
                **self._present_binding(await self.binding_for(code) or bind),
                "status": "ok",
                "message": f"already best by curl speed ({best_mbps} Mbps)",
            }
        return {
            **self._present_binding(await self.binding_for(code) or bind),
            "status": "changed",
            "message": f"switched to {best_host} ({best_mbps} Mbps via curl --interface {iface})",
        }

    async def _allocate_iface(self, country_code: str) -> str:
        preferred = preferred_iface(country_code)
        used = {str(row.get("iface") or "").strip() for row in await self.bindings()}
        if preferred not in used:
            parsed = read_conf(conf_path(self.config_dir, preferred))
            if parsed is None or await self._conf_looks_mullvad(parsed):
                return preferred
            raise AgentError(
                "CONFLICT",
                f"Interface {preferred} exists and is not a Mullvad tunnel",
                409,
            )
        raise AgentError("CONFLICT", f"Country {country_code} already has an interface", 409)

    async def _conf_looks_mullvad(self, parsed: dict[str, Any]) -> bool:
        try:
            catalog = await maybe_await(self.fetch())
        except AgentError:
            return False
        peers = parsed.get("peers") or []
        if not peers:
            return False
        return match_relay(catalog, pubkey=str(peers[0].get("PublicKey") or ""), endpoint_host=str(peers[0].get("Endpoint") or "")) is not None

    async def _apply_relay(self, iface: str, relay: dict[str, Any], *, persist: bool = True) -> None:
        settings = await self.settings()
        account = await self._effective_account(iface)
        path = conf_path(self.config_dir, iface)
        parsed = read_conf(path) or {"interface": {}, "peers": []}
        interface = dict(parsed.get("interface") or {})
        # Conf on disk wins. Fallback/probe must never stomp a working PrivateKey with a
        # stale settings copy — that is what killed Mullvad handshakes after v0.4.68.
        private_key = str(interface.get("PrivateKey") or account.get("private_key") or "").strip()
        address = str(interface.get("Address") or account.get("address") or "").strip()
        if not private_key:
            raise AgentError("VALIDATION_ERROR", "Mullvad private key is not set", 422)
        if not address:
            raise AgentError(
                "VALIDATION_ERROR",
                "Mullvad tunnel Address is missing; set PrivateKey after an existing Mullvad interface is present",
                422,
            )
        interface["PrivateKey"] = private_key
        interface["Address"] = normalize_tunnel_address(
            address if "/" in address or "," in address else f"{address}/32"
        ) or (address if "/" in address else f"{address}/32")
        if "Table" not in interface:
            interface["Table"] = "off"

        pubkey = str(relay.get("pubkey") or "").strip()
        ipv4 = str(relay.get("ipv4_addr_in") or "").strip()
        endpoint = f"{ipv4}:{WG_PORT}"
        peers = [dict(peer) for peer in (parsed.get("peers") or []) if isinstance(peer, dict)]
        peer = peers[0] if peers else {}
        peer["PublicKey"] = pubkey
        peer["Endpoint"] = endpoint
        if "AllowedIPs" not in peer:
            peer["AllowedIPs"] = "0.0.0.0/0"
        if "PersistentKeepalive" not in peer:
            peer["PersistentKeepalive"] = "25"
        parsed = {"interface": interface, "peers": [peer]}
        self.config_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_sync(path, dump_wg_conf(parsed), mode=0o600)
        if not await self._tunnel_disabled(iface):
            await maybe_await(self._sync_iface(iface, path))
            if persist:
                try:
                    await self._ensure_persist_unit(iface)
                except Exception as exc:
                    log.warning("mullvad persist unit failed iface=%s: %s", iface, exc)
        # Seed account settings from conf only when missing — never wipe relay_metric.
        current = await self.store.get_doc(CORE, KIND_SETTINGS, SETTINGS_ID) or {}
        if not (settings["default_account_id"] or settings["tunnel_accounts"].get(iface)) and (
            not current.get("private_key") or not current.get("address")
        ):
            seeded = dict(current) if isinstance(current, dict) else {}
            seeded["private_key"] = str(current.get("private_key") or private_key)
            seeded["address"] = str(current.get("address") or interface["Address"])
            if "relay_metric" not in seeded:
                seeded["relay_metric"] = normalize_relay_metric(settings.get("relay_metric"))
            if "relay_mode" not in seeded and "selection_mode" not in seeded:
                mode = normalize_relay_mode(settings.get("relay_mode") or settings.get("selection_mode"))
                seeded["relay_mode"] = mode
                seeded["selection_mode"] = mode
            await self.store.put_doc(CORE, KIND_SETTINGS, SETTINGS_ID, seeded)

    async def reload_bindings(self, *, on_progress: Callable[[str], None] | None = None) -> dict[str, Any]:
        """Recreate missing Mullvad confs from stored bindings and bring tunnels up.

        A live interface with a conf file on disk is left up. A deleted conf is
        rewritten from the account private key plus the binding pubkey/endpoint.
        """
        rebuilt: list[str] = []
        restored: list[str] = []
        persisted: list[str] = []
        failed: list[dict[str, str]] = []
        binds = {
            iface: bind
            for bind in await self.bindings()
            if (iface := normalize_exit_interface(bind.get("iface")))
        }
        if not binds:
            return {
                "ok": True,
                "skipped": True,
                "reason": "no mullvad bindings",
                "rebuilt": rebuilt,
                "restored": restored,
                "persisted": persisted,
                "failed": failed,
            }

        finished = 0

        async def restore(iface: str, bind: dict[str, Any]) -> None:
            async with self._tunnel_locks.lock(iface):
                if await self._tunnel_disabled(iface):
                    return
                path = conf_path(self.config_dir, iface)
                parsed = read_conf(path) if path.is_file() else None
                if parsed is None:
                    await self._rewrite_conf_from_binding(iface, bind, await self._effective_account(iface))
                    rebuilt.append(iface)
                elif not self._iface_up(iface):
                    await maybe_await(self._sync_iface(iface, path))
                    restored.append(iface)
                unit = await self._ensure_persist_unit(iface)
                if unit.get("ok") and unit.get("started") is not False:
                    persisted.append(iface)
                elif not unit.get("skipped"):
                    raise AgentError("EXEC_ERROR", str(unit.get("reason") or "persist unit failed"), 500)

        async def restore_one(iface: str, bind: dict[str, Any]) -> None:
            nonlocal finished
            log.info("mullvad reload started iface=%s", iface)
            try:
                await asyncio.wait_for(restore(iface, bind), timeout=self.lifecycle_timeout)
            except asyncio.TimeoutError:
                message = f"reload timed out after {self.lifecycle_timeout:g}s"
                log.warning("mullvad reload failed iface=%s: %s", iface, message)
                failed.append({"iface": iface, "error": message})
            except Exception as exc:
                message = getattr(exc, "message", None) or str(exc)
                log.warning("mullvad reload failed iface=%s: %s", iface, message)
                failed.append({"iface": iface, "error": message})
            finally:
                finished += 1
            if on_progress:
                on_progress(f"{finished}/{len(binds)} interfaces checked · {iface}")

        if on_progress:
            on_progress(f"Restoring {len(binds)} interface(s)")
        await bounded_gather(
            [lambda iface=iface, bind=bind: restore_one(iface, bind) for iface, bind in binds.items()],
            limit=self.lifecycle_concurrency,
        )
        return {
            "ok": not failed,
            "skipped": False,
            "rebuilt": rebuilt,
            "restored": restored,
            "persisted": persisted,
            "failed": failed,
        }

    async def _rewrite_conf_from_binding(
        self,
        iface: str,
        bind: dict[str, Any],
        account: dict[str, Any],
    ) -> None:
        private_key = str(account.get("private_key") or "").strip()
        address = str(account.get("address") or "").strip()
        pubkey = str(bind.get("pubkey") or "").strip()
        host = _endpoint_host(str(bind.get("endpoint") or ""))
        missing: list[str] = []
        if not private_key:
            missing.append("private key")
        if not address:
            missing.append("address")
        if not pubkey:
            missing.append("relay public key")
        if not host:
            missing.append("endpoint")
        if missing:
            raise AgentError(
                "VALIDATION_ERROR",
                f"Cannot rebuild {iface}: stored Mullvad data is missing {', '.join(missing)}",
                422,
            )
        await self._apply_relay(iface, {"pubkey": pubkey, "ipv4_addr_in": host}, persist=False)

    async def restore_interfaces(self, *, check_interval: float = 0) -> dict[str, Any]:
        restored: list[str] = []
        persisted: list[str] = []
        failed: list[str] = []
        for bind in await self.bindings():
            iface = normalize_exit_interface(str(bind.get("iface") or ""))
            if not iface or await self._tunnel_disabled(iface):
                self._restore_checks.pop(iface, None)
                continue
            path = conf_path(self.config_dir, iface)
            try:
                try:
                    stat = path.stat()
                    fingerprint = (stat.st_ino, stat.st_mtime_ns, stat.st_size)
                except FileNotFoundError:
                    fingerprint = None
                up = self._iface_up(iface)
                previous = self._restore_checks.get(iface)
                if (up and fingerprint is not None and previous is not None
                    and previous[0] == fingerprint and time.monotonic() - previous[1] < check_interval):
                    continue

                if fingerprint is not None and not up:
                    await maybe_await(self._sync_iface(iface, path))
                    restored.append(iface)
                elif fingerprint is not None:
                    # Address changes only add the new IP. A leftover Mullvad
                    # address stays primary, and Xray's interface bind then
                    # sources traffic from an address the relay drops.
                    await maybe_await(self._assign_tunnel_address(iface, path))
                result = await self._ensure_persist_unit(iface)
                if result.get("ok") and result.get("started") is not False:
                    persisted.append(iface)
                    if fingerprint is not None and check_interval > 0:
                        self._restore_checks[iface] = (fingerprint, time.monotonic())
                else:
                    self._restore_checks.pop(iface, None)
            except Exception as exc:
                log.warning("mullvad restore failed iface=%s: %s", iface, exc)
                failed.append(iface)
        return {"restored": restored, "persisted": persisted, "failed": failed}

    async def _ensure_persist_unit(self, iface: str, *, activate: bool = True) -> dict[str, Any]:
        name = normalize_exit_interface(iface)
        if not name:
            return {"ok": False, "skipped": True, "reason": "invalid iface"}
        if await self._tunnel_disabled(name):
            return {"ok": False, "skipped": True, "reason": "tunnel disabled"}
        if shutil.which("systemctl") is None:
            return {"ok": False, "skipped": True, "reason": "systemctl not found"}

        script_text = render_persist_hold_script(self.config_dir)
        unit_text = render_persist_unit(self.persist_script)
        # The unit template is shared by every exit. Parallel start/restart used
        # to rewrite it and daemon-reload at the same time, which made systemctl
        # time out or apply a half-written unit to the other interfaces.
        try:
            async with self._persist_lock:
                self.persist_script.parent.mkdir(parents=True, exist_ok=True)
                self.persist_unit_path.parent.mkdir(parents=True, exist_ok=True)
                previous_script = self.persist_script.read_text(encoding="utf-8") if self.persist_script.is_file() else ""
                previous_unit = self.persist_unit_path.read_text(encoding="utf-8") if self.persist_unit_path.is_file() else ""
                changed = previous_script != script_text or previous_unit != unit_text
                if previous_script != script_text:
                    self.persist_script.write_text(script_text, encoding="utf-8")
                    try:
                        self.persist_script.chmod(0o755)
                    except OSError:
                        pass
                if previous_unit != unit_text:
                    self.persist_unit_path.write_text(unit_text, encoding="utf-8")
                if changed:
                    await self._exec(["systemctl", "daemon-reload"], check=False, timeout=30)
        except OSError as exc:
            log.warning("mullvad persist unit write failed: %s", exc)
            return {"ok": False, "skipped": False, "reason": str(exc)}

        instance = f"agent-mullvad-wg@{name}.service"
        legacy = f"wg-quick@{name}.service"
        enabled, legacy_enabled = await gather_independent(
            self._exec(["systemctl", "is-enabled", instance], check=False, timeout=10),
            self._exec(["systemctl", "is-enabled", legacy], check=False, timeout=10),
        )
        if (getattr(legacy_enabled, "stdout", "") or "").strip() in {"enabled", "enabled-runtime", "linked", "linked-runtime"}:
            await self._exec(["systemctl", "disable", legacy], check=False, timeout=30)
        if getattr(enabled, "returncode", 1) != 0:
            await self._exec(["systemctl", "enable", instance], check=False, timeout=30)
        if not activate:
            return {"ok": True, "unit": instance}
        active = await self._exec(["systemctl", "is-active", instance], check=False, timeout=10)
        started = getattr(active, "returncode", 1) == 0
        if not started:
            start = await self._exec(["systemctl", "start", instance], check=False, timeout=30)
            started = getattr(start, "returncode", 1) == 0
        return {"ok": True, "unit": instance, "started": started}

    async def _sync_iface(self, iface: str, path: Path) -> None:
        stripped = await self._stripped_conf(iface, path)
        existed = self._iface_up(iface)
        if not existed:
            await self._create_wg_link(iface)
        await self._wg_apply_conf(iface, stripped)
        await self._link_up(iface)
        await self._assign_tunnel_address(iface, path)

    async def _stripped_conf(self, iface: str, path: Path) -> str:
        strip = await self._exec(["wg-quick", "strip", str(path)], check=False, timeout=15)
        if getattr(strip, "returncode", 1) != 0:
            strip = await self._exec(["wg-quick", "strip", iface], check=False, timeout=15)
        stripped = (getattr(strip, "stdout", "") or "").strip()
        if getattr(strip, "returncode", 1) != 0 or not stripped:
            raise AgentError("EXEC_ERROR", f"wg-quick strip failed for {iface}", 500)
        return stripped

    def _proc_err(self, proc: Any, fallback: str) -> str:
        return (getattr(proc, "stderr", "") or getattr(proc, "stdout", "") or fallback).strip() or fallback

    def _is_exists_err(self, err: str) -> bool:
        text = err.lower()
        return (
            "file exists" in text
            or "already exists" in text
            or "already assigned" in text
        )

    async def _create_wg_link(self, iface: str) -> None:
        add = await self._exec(["ip", "link", "add", "name", iface, "type", "wireguard"], check=False, timeout=10)
        if getattr(add, "returncode", 1) == 0 or self._iface_up(iface):
            return
        err = self._proc_err(add, f"ip link add {iface} failed")
        if self._is_exists_err(err):
            return
        raise AgentError("EXEC_ERROR", err, 500)

    async def _wg_apply_conf(self, iface: str, stripped: str) -> None:
        tmp = Path(str(self.config_dir / iface) + ".sync")
        tmp.write_text(stripped + "\n", encoding="utf-8")
        try:
            applied = await self._exec(["wg", "setconf", iface, str(tmp)], check=False, timeout=15)
            if getattr(applied, "returncode", 1) != 0:
                applied = await self._exec(["wg", "syncconf", iface, str(tmp)], check=False, timeout=15)
            if getattr(applied, "returncode", 1) != 0:
                raise AgentError("EXEC_ERROR", self._proc_err(applied, f"wg setconf {iface} failed"), 500)
        finally:
            try:
                tmp.unlink()
            except OSError:
                pass

    async def _link_up(self, iface: str) -> None:
        result = await self._exec(["ip", "link", "set", "dev", iface, "up"], check=False, timeout=10)
        if getattr(result, "returncode", 1) == 0:
            return
        raise AgentError("EXEC_ERROR", self._proc_err(result, f"ip link set {iface} up failed"), 500)

    async def _assign_tunnel_address(self, iface: str, path: Path) -> None:
        parsed = read_conf(path) or {}
        address = str((parsed.get("interface") or {}).get("Address") or "").strip()
        if not address:
            return
        await self._drop_stale_tunnel_addresses(iface, address)
        for raw in address.split(","):
            cidr = raw.strip()
            if not cidr:
                continue
            if "/" not in cidr:
                cidr = f"{cidr}/32"
            family = "-6" if ":" in cidr.split("/", 1)[0] else "-4"
            result = await self._exec(
                ["ip", family, "addr", "add", cidr, "dev", iface],
                check=False,
                timeout=10,
            )
            if getattr(result, "returncode", 1) == 0:
                continue
            err = self._proc_err(result, f"ip addr add {cidr} dev {iface} failed")
            if self._is_exists_err(err):
                continue
            raise AgentError("EXEC_ERROR", err, 500)

    async def _drop_stale_tunnel_addresses(self, iface: str, address: str) -> None:
        shown = await self._exec(["ip", "-j", "addr", "show", "dev", iface], check=False, timeout=10)
        if getattr(shown, "returncode", 1) != 0:
            return
        try:
            payload = json.loads(getattr(shown, "stdout", "") or "[]")
        except json.JSONDecodeError:
            return
        infos: list[Any] = []
        if isinstance(payload, list):
            for item in payload:
                if isinstance(item, dict):
                    rows = item.get("addr_info")
                    if isinstance(rows, list):
                        infos.extend(rows)
        for cidr in stale_tunnel_cidrs(address, infos):
            family = "-6" if ":" in cidr else "-4"
            deleted = await self._exec(
                ["ip", family, "addr", "del", cidr, "dev", iface],
                check=False,
                timeout=10,
            )
            if getattr(deleted, "returncode", 1) == 0:
                log.info("mullvad dropped stale address iface=%s cidr=%s", iface, cidr)
                continue
            err = self._proc_err(deleted, f"ip addr del {cidr} dev {iface} failed")
            if "cannot find" in err.lower() or "not found" in err.lower():
                continue
            log.warning("mullvad stale address delete failed iface=%s cidr=%s: %s", iface, cidr, err)

    def _iface_up(self, iface: str) -> bool:
        return Path(f"/sys/class/net/{iface}").is_dir()

    async def _iface_healthy(self, iface: str) -> bool:
        ok, message, _latency = await maybe_await(self.egress_probe(interface=iface, runner=self.runner))
        if ok:
            return True
        log.info("mullvad egress down iface=%s: %s", iface, message)
        return False

    async def _has_recent_handshake(self, iface: str, *, max_age: int = 180) -> bool:
        handshake = await maybe_await(self._latest_handshake(iface))
        if not handshake or int(handshake) <= 0:
            return False
        age = max(0, int(time.time()) - int(handshake))
        return age <= max(1, int(max_age))

    async def _latest_handshake(self, iface: str) -> int | None:
        result = await self._exec(["wg", "show", iface, "latest-handshakes"], check=False, timeout=5)
        if getattr(result, "returncode", 1) != 0:
            return None
        newest = 0
        for line in (getattr(result, "stdout", "") or "").splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            try:
                ts = int(parts[-1])
            except ValueError:
                continue
            newest = max(newest, ts)
        return newest or None

    async def _scan_interfaces(self) -> list[tuple[str, dict[str, Any], dict[str, str] | None]]:
        names: set[str] = set()
        if self.config_dir.is_dir():
            for path in self.config_dir.glob("*.conf"):
                names.add(path.stem)
        listed = await self._exec(["wg", "show", "interfaces"], check=False, timeout=5)
        if getattr(listed, "returncode", 0) == 0:
            for name in (getattr(listed, "stdout", "") or "").split():
                if name.strip():
                    names.add(name.strip())
        wanted = [name for name in sorted(names) if normalize_exit_interface(name)]
        peers = await gather_independent(*(maybe_await(self._live_peer(name)) for name in wanted))
        rows: list[tuple[str, dict[str, Any], dict[str, str] | None]] = []
        for name, live in zip(wanted, peers):
            parsed = read_conf(conf_path(self.config_dir, name)) or {"interface": {}, "peers": []}
            rows.append((name, parsed, live if isinstance(live, dict) else None))
        return rows

    async def _live_peer(self, iface: str) -> dict[str, str] | None:
        dump = await self._exec(["wg", "show", iface, "dump"], check=False, timeout=5)
        if getattr(dump, "returncode", 1) != 0:
            return None
        lines = [line for line in (getattr(dump, "stdout", "") or "").splitlines() if line.strip()]
        if len(lines) < 2:
            return None
        parts = lines[1].split("\t")
        if len(parts) < 4:
            return None
        return {"public_key": parts[0], "endpoint": parts[2] if parts[2] != "(none)" else ""}

    async def _seed_settings_from_conf(self, parsed: dict[str, Any]) -> None:
        interface = parsed.get("interface") or {}
        private_key = str(interface.get("PrivateKey") or "").strip()
        address = str(interface.get("Address") or "").strip()
        current = await self.store.get_doc(CORE, KIND_SETTINGS, SETTINGS_ID) or {}
        if current.get("private_key") and current.get("address"):
            return
        if not private_key and not address:
            return
        mode = normalize_relay_mode(current.get("relay_mode") or current.get("selection_mode"))
        await self.store.put_doc(
            CORE,
            KIND_SETTINGS,
            SETTINGS_ID,
            {
                "private_key": str(current.get("private_key") or private_key),
                "address": str(current.get("address") or address),
                "relay_metric": normalize_relay_metric(current.get("relay_metric")),
                "relay_mode": mode,
                "selection_mode": mode,
            },
        )

    async def _put_binding(
        self,
        *,
        country_code: str,
        iface: str,
        relay: dict[str, Any] | None,
        adopted: bool,
        extra: dict[str, Any] | None = None,
    ) -> None:
        country_code = canonical_country_code(country_code)
        current = await self.binding_for(country_code) or {}
        payload = {
            "country_code": country_code,
            "country_name": str((relay or {}).get("country_name") or current.get("country_name") or country_code),
            "iface": iface,
            "hostname": str((relay or {}).get("hostname") or current.get("hostname") or ""),
            "pubkey": str((relay or {}).get("pubkey") or current.get("pubkey") or ""),
            "endpoint": (
                f"{relay.get('ipv4_addr_in')}:{WG_PORT}"
                if relay and relay.get("ipv4_addr_in")
                else str(current.get("endpoint") or "")
            ),
            "adopted": adopted,
            "last_fallback_at": current.get("last_fallback_at"),
            "last_error": current.get("last_error") or "",
        }
        if extra:
            payload.update(extra)
        await self.store.put_doc(CORE, KIND_LOCATION, country_code, payload)
        iface_name = str(payload.get("iface") or "").strip()
        for alias, iso in COUNTRY_FOR_IFACE.items():
            if iso != country_code or alias == country_code:
                continue
            legacy = await self.store.get_doc(CORE, KIND_LOCATION, alias)
            if not isinstance(legacy, dict):
                continue
            legacy_iface = str(legacy.get("iface") or "").strip()
            if legacy_iface and iface_name and legacy_iface != iface_name:
                continue
            await self.store.delete_doc(CORE, KIND_LOCATION, alias)

    def _present_binding(self, bind: dict[str, Any]) -> dict[str, Any]:
        fixed = bool(bind.get("fixed") or bind.get("pinned"))
        return {
            "country_code": str(bind.get("country_code") or ""),
            "country_name": str(bind.get("country_name") or ""),
            "iface": str(bind.get("iface") or ""),
            "hostname": str(bind.get("hostname") or "") or None,
            "endpoint": str(bind.get("endpoint") or "") or None,
            "adopted": bool(bind.get("adopted")),
            "fixed": fixed,
            "pinned": fixed,
            "last_fallback_at": bind.get("last_fallback_at"),
            "last_error": str(bind.get("last_error") or "") or None,
        }

    async def _discover_address(self) -> str:
        for _iface, parsed, _live in await self._scan_interfaces():
            address = str((parsed.get("interface") or {}).get("Address") or "").strip()
            if address:
                return address
        return ""


def service_from_app(request) -> MullvadService:
    settings = request.app.state.settings
    limit, timeout = lifecycle_limits(settings)
    return MullvadService(
        request.app.state.store,
        config_dir=settings.wireguard_config_dir,
        lifecycle_concurrency=limit,
        lifecycle_timeout=timeout,
    )
