from __future__ import annotations

import os
import asyncio
import ipaddress
import shutil
import subprocess
import tempfile
import time
import uuid
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent.audit import AuditLog
from agent.auth_scope import filter_visible, row_visible
from agent.config import AgentSettings
from agent.db import Store
from agent.drivers.base import CoreDriver
from agent.errors import AgentError
from agent.models import ClientUsageModel, InboundUsageModel, UsageSnapshotModel
from agent.support import normalize_peer, record_is_enabled
from agent.support.client_identity import apply_panel_identity, keep_stored_identity_fields, panel_client_response
from agent.support.config_validate import validate_wg_conf_stripped, validate_wg_iface
from agent.asyncutil import bounded_gather, gather_independent
from agent.support.interface_lifecycle import (
    InterfaceLockRegistry,
    lifecycle_limits,
    run_interface_operations,
)
from agent.support.process import run, run_exit
from agent.logutil import get_logger
from agent.runtime import RuntimeTrace

_ONLINE_HANDSHAKE_SECONDS = 120
_IP_WINDOW_SECONDS = 600
_IP_LOG_LIMIT = 50
_WG_MTU = 1420
_AWG_MTU = 1280
_PEER_BATCH_MAX = 200

log = get_logger("wireguard")


def _read_text_if_present(path: Path) -> str | None:
    if not path.exists():
        return None
    return path.read_text(encoding="utf-8")


def _wg_quick_already_down(stderr: str) -> bool:
    text = stderr.lower()
    return any(
        needle in text
        for needle in (
            "is not a wireguard interface",
            "is not a wireguard",
            "does not exist",
            "cannot find device",
            "no such device",
        )
    )


async def _apply_wg_syncconf(cli: str, name: str, stripped: str, *, directory: Path):
    """Push a stripped config via a real file.

    ``wg syncconf iface /dev/stdin`` does fopen() on that path. Under systemd the
    agent's stdin is a pipe, and reopening ``/dev/stdin`` returns ENXIO
    (``fopen: No such device or address``), which aborts a WireGuard restore.
    """
    directory.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        prefix=f".{name}.",
        suffix=".sync",
        dir=directory,
        delete=False,
    )
    path = Path(handle.name)
    try:
        text = stripped if stripped.endswith("\n") else stripped + "\n"
        handle.write(text)
        handle.close()
        try:
            path.chmod(0o600)
        except OSError:
            pass
        return await run([cli, "syncconf", name, str(path)], check=False)
    finally:
        path.unlink(missing_ok=True)


def peer_handshake_unix(peer: dict[str, Any]) -> int:
    """Return last handshake as unix seconds, or 0 when unknown/never."""
    raw = peer.get("handshake_at")
    if isinstance(raw, (int, float)):
        return int(raw) if int(raw) > 0 else 0
    if isinstance(raw, str) and raw.strip():
        try:
            ts = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            stamp = int(ts.timestamp())
            return stamp if stamp > 0 else 0
        except ValueError:
            return 0
    return 0


def endpoint_host(endpoint: str | None) -> str | None:
    if not endpoint or endpoint in ("(none)", ""):
        return None
    raw = str(endpoint).strip()
    if raw.startswith("["):
        end = raw.find("]")
        if end > 0:
            return raw[1:end] or None
    if raw.count(":") == 1:
        return raw.rsplit(":", 1)[0].strip() or None
    return raw or None


def _parse_ip_log(item: Any) -> tuple[str | None, int]:
    if isinstance(item, str) and item.strip():
        return item.strip(), 0
    if isinstance(item, dict):
        ip = str(item.get("ip") or item.get("host") or "").strip()
        try:
            seen = int(item.get("seen_at") or 0)
        except (TypeError, ValueError):
            seen = 0
        return (ip or None), seen
    return None, 0


def remember_peer_ip(peer: dict[str, Any], host: str | None, *, now: int | None = None, limit: int = _IP_LOG_LIMIT) -> None:
    ip = endpoint_host(host)
    if not ip:
        return

    stamp = int(now or time.time())
    logs: list[dict[str, Any]] = []
    found = False
    for item in list(peer.get("ip_logs") or []):
        current, seen = _parse_ip_log(item)
        if not current:
            continue
        if current == ip:
            logs.append({"ip": current, "seen_at": stamp})
            found = True
            continue
        logs.append({"ip": current, "seen_at": seen or stamp})
    if not found:
        logs.append({"ip": ip, "seen_at": stamp})
    peer["ip_logs"] = logs[-limit:]


def recent_peer_ips(
    peer: dict[str, Any],
    *,
    window: int = _IP_WINDOW_SECONDS,
    now: int | None = None,
) -> list[str]:
    stamp = int(now or time.time())
    ips: list[str] = []
    for item in peer.get("ip_logs") or []:
        ip, seen = _parse_ip_log(item)
        if not ip:
            continue
        if seen == 0 or (stamp - seen) <= window:
            if ip not in ips:
                ips.append(ip)
    live = endpoint_host(peer.get("endpoint")) if peer.get("online") else None
    if live and live not in ips:
        ips.insert(0, live)
    return ips


async def _wg_pubkey(cli: str, private_key: str) -> str:
    try:
        result = await run([cli, "pubkey"], input_text=private_key, timeout=5, check=True)
        return result.stdout.strip()
    except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return ""


async def _wg_keypair(cli: str = "wg") -> tuple[str, str]:
    try:
        priv = await run([cli, "genkey"], timeout=5, check=True)
        private = priv.stdout.strip()
        pub = await run([cli, "pubkey"], input_text=private, timeout=5, check=True)
        public = pub.stdout.strip()
        if not private or not public:
            raise subprocess.CalledProcessError(1, cli)
        return private, public
    except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise AgentError(
            "VALIDATION_ERROR",
            "WireGuard key generation failed (is wg installed?)",
            500,
        ) from exc


async def _require_wg_pubkey(cli: str, private_key: str) -> str:
    public = await _wg_pubkey(cli, private_key)
    if not public:
        raise AgentError("VALIDATION_ERROR", "Invalid WireGuard private key", 422)
    return public


async def _materialize_peer_keypair(peer: dict[str, Any], cli: str) -> None:
    """Ensure peer document always carries a matching private/public key pair."""
    private = str(peer.get("private_key") or "").strip()
    public = str(peer.get("public_key") or "").strip()
    if private and public:
        peer["private_key"] = private
        peer["public_key"] = public
        return
    if private:
        peer["private_key"] = private
        peer["public_key"] = await _require_wg_pubkey(cli, private)
        return

    generated_private, generated_public = await _wg_keypair(cli)
    peer["private_key"] = generated_private
    peer["public_key"] = generated_public


async def _keypair_for_payload(payload: dict[str, Any], cli: str) -> tuple[str, str]:
    stub = {
        "private_key": payload.get("private_key"),
        "public_key": payload.get("public_key"),
    }
    await _materialize_peer_keypair(stub, cli)
    return str(stub.get("private_key") or ""), str(stub.get("public_key") or "")


def _server_address(subnet: str) -> str:
    """First usable host in the subnet — WireGuard interface gateway."""
    network = ipaddress.ip_network(_normalize_subnet(subnet), strict=False)
    return str(next(network.hosts()))


def _interface_gateway_host(iface: dict[str, Any]) -> str:
    stored = str(iface.get("interface_address") or "").strip()
    if stored:
        return stored.split("/", 1)[0].strip()
    return _server_address(str(iface.get("subnet") or ""))


def _ensure_interface_address(iface: dict[str, Any], *, previous_subnet: str | None = None) -> None:
    """Keep a stable gateway IP when the peer pool widens (e.g. /24 → /16)."""
    subnet = str(iface.get("subnet") or "").strip()
    if not subnet:
        return

    network = ipaddress.ip_network(_normalize_subnet(subnet), strict=False)
    stored = str(iface.get("interface_address") or "").split("/", 1)[0].strip()
    if stored:
        try:
            if ipaddress.ip_address(stored) in network:
                iface["interface_address"] = stored
                return
        except ValueError:
            pass

    if previous_subnet:
        old_gateway = _server_address(previous_subnet)
        try:
            if ipaddress.ip_address(old_gateway) in network:
                iface["interface_address"] = old_gateway
                return
        except ValueError:
            pass

    inferred = _infer_gateway_from_peers(iface)
    if inferred:
        try:
            if ipaddress.ip_address(inferred) in network:
                iface["interface_address"] = inferred
                return
        except ValueError:
            pass

    iface["interface_address"] = _server_address(subnet)


def _interface_address_cidr(iface: dict[str, Any]) -> str:
    subnet = _normalize_subnet(str(iface.get("subnet") or ""))
    network = ipaddress.ip_network(subnet, strict=False)
    return f"{_interface_gateway_host(iface)}/{network.prefixlen}"


def _interface_address_changed(before: dict[str, Any], after: dict[str, Any]) -> bool:
    old_subnet = str(before.get("subnet") or "")
    before_copy = deepcopy(before)
    after_copy = deepcopy(after)
    _ensure_interface_address(before_copy, previous_subnet=old_subnet or None)
    _ensure_interface_address(after_copy, previous_subnet=old_subnet or None)
    try:
        return _interface_address_cidr(before_copy) != _interface_address_cidr(after_copy)
    except AgentError:
        return str(before.get("subnet") or "") != str(after.get("subnet") or "")


def _subnet_prefix_widened(before_subnet: str, after_subnet: str) -> bool:
    try:
        before_net = ipaddress.ip_network(_normalize_subnet(before_subnet), strict=False)
        after_net = ipaddress.ip_network(_normalize_subnet(after_subnet), strict=False)
    except ValueError:
        return before_subnet != after_subnet
    return after_net.prefixlen < before_net.prefixlen


def _interface_needs_recycle(before: dict[str, Any], after: dict[str, Any]) -> bool:
    """Recycle wg-quick only when the tunnel address/prefix actually changes."""
    old_subnet = str(before.get("subnet") or "")
    new_subnet = str(after.get("subnet") or "")
    if _subnet_prefix_widened(old_subnet, new_subnet):
        return True
    return _interface_address_changed(before, after)


def _infer_gateway_from_peers(iface: dict[str, Any]) -> str | None:
    """Guess legacy /24 gateway (e.g. 10.90.68.1) after pool widen to /16."""
    subnet = str(iface.get("subnet") or "").strip()
    if not subnet:
        return None

    try:
        network = ipaddress.ip_network(_normalize_subnet(subnet), strict=False)
    except ValueError:
        return None

    if network.prefixlen > 24:
        return None

    counts: dict[str, int] = {}
    for peer in iface.get("peers") or []:
        host = str(peer.get("address") or "").split("/", 1)[0].strip()
        if not host:
            allowed = str(peer.get("allowed_ips") or "").split(",", 1)[0].strip()
            host = allowed.split("/", 1)[0].strip()
        if not host:
            continue
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            continue
        if ip not in network:
            continue
        prefix = ".".join(host.split(".")[:3])
        counts[prefix] = counts.get(prefix, 0) + 1

    if not counts:
        return None

    top = max(counts, key=counts.get)
    parts = top.split(".")
    if len(parts) != 3:
        return None
    return f"{parts[0]}.{parts[1]}.{parts[2]}.1"


def _interface_gateway_reserved(iface: dict[str, Any]) -> set[str]:
    _ensure_interface_address(iface)
    return {_interface_gateway_host(iface)}


def _normalize_subnet(subnet: str, *, default_prefix: int = 16) -> str:
    """
    Canonical CIDR for peer allocation.

    Panel/operators often store bare addresses like 10.90.0.0 meaning a /16 pool.
    Without an explicit prefix, Python treats 10.90.68.0 as /32 (one host) and
    peer creation fails with 'No free IPs in subnet'.
    """
    text = str(subnet or "").strip()
    if not text:
        raise AgentError("VALIDATION_ERROR", "WireGuard subnet is required")

    host = text.split("/", 1)[0].strip()
    if "/" not in text:
        return f"{host}/{default_prefix}"

    network = ipaddress.ip_network(text, strict=False)
    if network.prefixlen >= 31:
        raise AgentError("VALIDATION_ERROR", f"WireGuard subnet [{text}] is too small for peers")

    return str(network)


def _reserved_peer_addresses(subnet: str) -> set[str]:
    """Network, broadcast, gateway, and last host must not be assigned to peers."""
    network = ipaddress.ip_network(_normalize_subnet(subnet), strict=False)
    hosts = list(network.hosts())
    reserved = {str(network.network_address), str(network.broadcast_address)}
    if not hosts:
        return reserved
    reserved.add(str(hosts[0]))
    if len(hosts) > 1:
        reserved.add(str(hosts[-1]))
    return reserved


def _next_ip(subnet: str, used: set[str], *, start_after: str | None = None) -> str:
    """Next free host. ``start_after`` skips every address at or below that host.

    A tunnel IP that was already issued must not be handed out again. Callers
    pass the interface high-water mark so holes under it stay unused.
    """
    from agent.support.l2tp_ip import wireguard_skips_host

    reserved = {_host_ip(item) for item in _reserved_peer_addresses(subnet)}
    blocked = {_host_ip(item) for item in used} | reserved
    blocked.discard("")
    network = ipaddress.ip_network(_normalize_subnet(subnet), strict=False)
    floor = _ip_or_none(_host_ip(start_after))
    for host in network.hosts():
        if floor is not None and int(host) <= int(floor):
            continue
        ip = str(host)
        if ip in blocked or wireguard_skips_host(ip):
            continue
        return ip
    raise AgentError("VALIDATION_ERROR", "No free IPs in subnet")


def _slash_16_supernet(subnet: str) -> str | None:
    """Map 10.x.y.0/24 (or smaller) to the containing RFC1918-style /16 pool."""
    network = ipaddress.ip_network(_normalize_subnet(subnet), strict=False)
    if network.version != 4 or network.prefixlen <= 16:
        return None

    octets = network.network_address.packed
    return str(ipaddress.ip_network(f"{octets[0]}.{octets[1]}.0.0/16", strict=False))


def _expand_subnet_if_exhausted(subnet: str, used_ips: set[str]) -> str | None:
    """
    When a legacy /24 pool is full, expand to the containing /16 if every assigned
    peer address already fits inside it.
    """
    expanded = _slash_16_supernet(subnet)
    if expanded is None:
        return None

    normalized = _normalize_subnet(subnet)
    if expanded == normalized:
        return None

    parent = ipaddress.ip_network(expanded, strict=False)
    for raw in used_ips:
        ip_text = str(raw or "").split("/", 1)[0].strip()
        if not ip_text:
            continue
        try:
            if ipaddress.ip_address(ip_text) not in parent:
                return None
        except ValueError:
            return None

    try:
        _next_ip(expanded, used_ips)
    except AgentError:
        return None

    return expanded


def _assign_peer_address_with_expand(
    iface: dict[str, Any],
    peer: dict[str, Any],
    used_ips: set[str],
) -> bool:
    subnet = str(iface.get("subnet") or "")
    try:
        _assign_peer_address(peer, subnet, used_ips, iface=iface)
        return False
    except AgentError as exc:
        if "No free IPs" not in str(getattr(exc, "message", exc)):
            raise

    expanded = _expand_subnet_if_exhausted(subnet, used_ips)
    if expanded is None:
        raise AgentError(
            "VALIDATION_ERROR",
            "No free IPs in subnet — set a wider subnet (e.g. 10.90.0.0/16) and refresh the interface",
        )

    iface["subnet"] = expanded
    _ensure_interface_address(iface, previous_subnet=subnet)
    _assign_peer_address(peer, expanded, used_ips, iface=iface)
    return True


_IMMUTABLE_PEER_KEYS = frozenset({"private_key", "public_key", "address", "allowed_ips"})


def _host_ip(value: Any) -> str:
    return str(value or "").split("/", 1)[0].strip()


def _ip_or_none(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not value:
        return None
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _widen_subnet_for_host(iface: dict[str, Any], host: str) -> bool:
    """Grow a narrow pool (often /24) to its /16 when the database IP sits in that /16.

    10.90.68.5 is inside 10.90.0.0/16 and outside 10.90.0.0/24. Leaving the
    prefix unchanged makes sync keep the first auto host (10.90.0.2).
    """
    subnet = str(iface.get("subnet") or "").strip()
    host = _host_ip(host)
    if not subnet or not host:
        return False
    ip = _ip_or_none(host)
    if ip is None:
        return False
    try:
        network = ipaddress.ip_network(_normalize_subnet(subnet), strict=False)
    except (AgentError, ValueError):
        return False
    if ip in network:
        return False
    expanded = _slash_16_supernet(subnet)
    if expanded is None:
        return False
    parent = ipaddress.ip_network(expanded, strict=False)
    if ip not in parent:
        return False
    iface["subnet"] = expanded
    _ensure_interface_address(iface, previous_subnet=subnet)
    log.info("wireguard widened subnet %s -> %s to fit %s", subnet, expanded, host)
    return True


def _ensure_address_cursor(iface: dict[str, Any], extra: set[str] | None = None) -> None:
    """Remember the highest tunnel IP ever seen so later allocators cannot go backwards."""
    best = _ip_or_none(_host_ip(iface.get("address_cursor")))
    hosts = [_host_ip(peer.get("address")) for peer in iface.get("peers") or []]
    hosts.extend(_host_ip(item) for item in (extra or set()))
    for host in hosts:
        ip = _ip_or_none(host)
        if ip is None:
            continue
        if best is None or int(ip) > int(best):
            best = ip
    if best is not None:
        iface["address_cursor"] = str(best)


def _note_issued(iface: dict[str, Any], host: str) -> None:
    ip = _ip_or_none(_host_ip(host))
    if ip is None:
        return
    current = _ip_or_none(_host_ip(iface.get("address_cursor")))
    if current is None or int(ip) > int(current):
        iface["address_cursor"] = str(ip)


def _auto_address(iface: dict[str, Any], subnet: str, blocked: set[str]) -> str:
    _ensure_address_cursor(iface, blocked)
    addr = _next_ip(
        subnet,
        blocked,
        start_after=_host_ip(iface.get("address_cursor")) or None,
    )
    _note_issued(iface, addr)
    return addr


def _displace_peer_address(
    iface: dict[str, Any],
    requested: str,
    *,
    keep_id: str = "",
    keep_email: str = "",
) -> None:
    """Move any other peer off ``requested`` onto a never-before-issued host."""
    requested = _host_ip(requested)
    if not requested:
        return
    peers = list(iface.get("peers") or [])
    subnet = str(iface.get("subnet") or "")
    for row in peers:
        row_id = str(row.get("id") or "")
        row_email = str(row.get("email") or "")
        if keep_id and row_id == keep_id:
            continue
        if not keep_id and keep_email and row_email == keep_email:
            continue
        if _host_ip(row.get("address")) != requested:
            continue
        blocked = {_host_ip(peer.get("address")) for peer in peers}
        blocked.add(requested)
        blocked.discard("")
        new_addr = _auto_address(iface, subnet, blocked)
        row["address"] = new_addr
        row["allowed_ips"] = f"{new_addr}/32"
        log.info(
            "wireguard moved peer %s off %s to %s",
            row_email or row_id or "?",
            requested,
            new_addr,
        )


def _place_requested_peer_address(
    iface: dict[str, Any],
    peers: list[dict[str, Any]],
    before: dict[str, Any],
    merged: dict[str, Any],
    payload: dict[str, Any],
) -> None:
    """Write the database tunnel IP onto the peer, widening the pool when it fits the /16."""
    current = _host_ip(before.get("address"))
    if "address" not in payload or not _host_ip(payload.get("address")):
        merged["address"] = before.get("address")
        merged["allowed_ips"] = before.get("allowed_ips") or (f"{current}/32" if current else None)
        return

    requested = _host_ip(payload.get("address"))
    try:
        ip = ipaddress.ip_address(requested)
    except ValueError as exc:
        raise AgentError("VALIDATION_ERROR", f"Peer address [{requested}] is not an IP", 422) from exc

    _widen_subnet_for_host(iface, requested)

    if requested == current:
        merged["address"] = current
        merged["allowed_ips"] = before.get("allowed_ips") or f"{requested}/32"
        _note_issued(iface, requested)
        return

    from agent.support.l2tp_ip import wireguard_skips_host

    if wireguard_skips_host(requested):
        raise AgentError(
            "VALIDATION_ERROR",
            f"Peer address [{requested}] is outside the WireGuard range",
            422,
        )

    subnet = str(iface.get("subnet") or "").strip()
    if subnet:
        try:
            network = ipaddress.ip_network(_normalize_subnet(subnet), strict=False)
        except ValueError as exc:
            raise AgentError("VALIDATION_ERROR", f"Interface subnet [{subnet}] is invalid", 422) from exc
        if ip not in network:
            raise AgentError(
                "VALIDATION_ERROR",
                f"Peer address [{requested}] is outside subnet [{subnet}]",
                422,
            )
        reserved = {_host_ip(item) for item in _reserved_peer_addresses(subnet)}
        reserved |= {_host_ip(item) for item in _interface_gateway_reserved(iface)}
        if requested in reserved:
            # A gateway or broadcast must not replace a real client address.
            merged["address"] = before.get("address")
            merged["allowed_ips"] = before.get("allowed_ips") or (f"{current}/32" if current else None)
            return

    self_id = str(before.get("id") or "")
    self_email = str(before.get("email") or "")
    holders = peers if peers else list(iface.get("peers") or [])
    if holders is not iface.get("peers") and iface.get("peers"):
        iface["peers"] = holders
    _displace_peer_address(iface, requested, keep_id=self_id, keep_email=self_email)

    merged["address"] = requested
    merged["allowed_ips"] = f"{requested}/32"
    _note_issued(iface, requested)


def _assign_peer_address(
    peer: dict[str, Any],
    subnet: str,
    used_ips: set[str],
    *,
    iface: dict[str, Any] | None = None,
) -> None:
    """Pick a peer tunnel address; a named database IP is never replaced with the first free host."""
    if iface is not None:
        requested_probe = _host_ip(peer.get("address"))
        if requested_probe and _widen_subnet_for_host(iface, requested_probe):
            subnet = str(iface.get("subnet") or subnet)

    reserved = {_host_ip(item) for item in _reserved_peer_addresses(subnet)}
    if iface is not None:
        reserved |= {_host_ip(item) for item in _interface_gateway_reserved(iface)}
    reserved.discard("")

    requested = _host_ip(peer.get("address"))
    used_hosts = {_host_ip(item) for item in used_ips}
    used_hosts.discard("")

    if requested and requested not in reserved:
        from agent.support.l2tp_ip import wireguard_skips_host

        if wireguard_skips_host(requested):
            raise AgentError(
                "VALIDATION_ERROR",
                f"Peer address [{requested}] is outside the WireGuard range",
                422,
            )
        if subnet:
            network = ipaddress.ip_network(_normalize_subnet(subnet), strict=False)
            ip = _ip_or_none(requested)
            if ip is None:
                raise AgentError("VALIDATION_ERROR", f"Peer address [{requested}] is not an IP", 422)
            if ip not in network:
                raise AgentError(
                    "VALIDATION_ERROR",
                    f"Peer address [{requested}] is outside subnet [{subnet}]",
                    422,
                )
        if requested in used_hosts:
            if iface is None:
                raise AgentError("VALIDATION_ERROR", f"Peer address [{requested}] is already in use", 422)
            _displace_peer_address(
                iface,
                requested,
                keep_id=str(peer.get("id") or ""),
                keep_email=str(peer.get("email") or ""),
            )
            used_hosts = {_host_ip(row.get("address")) for row in iface.get("peers") or []}
            used_hosts.discard("")
            if requested in used_hosts:
                raise AgentError("VALIDATION_ERROR", f"Peer address [{requested}] is already in use", 422)
        peer["address"] = requested
        peer["allowed_ips"] = f"{requested}/32"
        if iface is not None:
            _note_issued(iface, requested)
        return

    floor = None
    if iface is not None:
        _ensure_address_cursor(iface, used_hosts)
        floor = _host_ip(iface.get("address_cursor")) or None
    peer["address"] = _next_ip(subnet, used_hosts | reserved, start_after=floor)
    peer["allowed_ips"] = f"{peer['address']}/32"
    if iface is not None:
        _note_issued(iface, peer["address"])


def _repair_reserved_peer_addresses(iface: dict[str, Any]) -> bool:
    """Re-home peers that were assigned gateway (.1) or other reserved addresses."""
    subnet = str(iface.get("subnet") or "").strip()
    if not subnet:
        return False

    reserved = {_host_ip(item) for item in _reserved_peer_addresses(subnet)}
    reserved |= {_host_ip(item) for item in _interface_gateway_reserved(iface)}
    reserved.discard("")
    _ensure_address_cursor(iface)
    used: set[str] = set()
    for row in iface.get("peers", []):
        addr = _host_ip(row.get("address"))
        if addr and addr not in reserved:
            used.add(addr)

    changed = False
    for row in iface.get("peers", []):
        addr = _host_ip(row.get("address"))
        if addr and addr not in reserved:
            continue
        new_addr = _next_ip(subnet, used, start_after=_host_ip(iface.get("address_cursor")) or None)
        used.add(new_addr)
        _note_issued(iface, new_addr)
        row["address"] = new_addr
        row["allowed_ips"] = f"{new_addr}/32"
        changed = True
    return changed


def _peer_id_label(peer: dict[str, Any]) -> str:
    return str(peer.get("id") or peer.get("email") or "").strip()


def _peer_tunnel_ip(peer: dict[str, Any]) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    raw = str(peer.get("address") or "").strip()
    if not raw:
        allowed = str(peer.get("allowed_ips") or "").split(",", 1)[0].strip()
        raw = allowed.split("/", 1)[0].strip()
    if not raw:
        return ipaddress.ip_address("255.255.255.255")
    try:
        return ipaddress.ip_address(raw)
    except ValueError:
        return ipaddress.ip_address("255.255.255.255")


def _peer_sort_key(peer: dict[str, Any]) -> tuple[Any, ...]:
    return (_peer_tunnel_ip(peer), _peer_id_label(peer))


def _enabled_peers_sorted_by_ip(iface: dict[str, Any]) -> list[dict[str, Any]]:
    peers = [row for row in iface.get("peers", []) if record_is_enabled(row)]
    return sorted(peers, key=_peer_sort_key)


def _unapplied_peer_keys(iface: dict[str, Any], dump: dict[str, Any]) -> list[str]:
    """Public keys that are enabled in the store but absent from `wg show`."""
    present = set(dump or {})
    missing: list[str] = []
    for peer in iface.get("peers") or []:
        if not isinstance(peer, dict) or not record_is_enabled(peer):
            continue
        public_key = str(peer.get("public_key") or "").strip()
        if public_key and public_key not in present:
            missing.append(public_key)
    return missing


def _allowed_ip_set(value: Any) -> frozenset[str]:
    """Order-insensitive AllowedIPs. Formatting differences are not drift."""
    found: set[str] = set()
    for part in str(value or "").split(","):
        token = part.strip()
        if not token:
            continue
        try:
            if "/" in token:
                found.add(str(ipaddress.ip_network(token, strict=False)))
            else:
                addr = ipaddress.ip_address(token)
                prefix = 32 if addr.version == 4 else 128
                found.add(str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False)))
        except ValueError:
            found.add(token)
    return frozenset(found)


def parse_wg_all_dump(text: str) -> dict[str, dict[str, dict[str, Any]]]:
    """Parse ``wg show all dump`` into ``{iface: {public_key: counters}}``.

    Each line starts with the interface name. The interface row has five fields.
    A peer row has the interface name plus the eight peer columns from ``wg show dump``.
    ``incoming`` is kernel TX and ``outgoing`` is kernel RX, matching the per-interface parser.
    """
    found: dict[str, dict[str, dict[str, Any]]] = {}
    for raw in text.splitlines():
        parts = raw.split("\t")
        if len(parts) < 9:
            continue
        iface_name = parts[0].strip()
        public_key = parts[1].strip()
        if not iface_name or not public_key:
            continue
        endpoint = parts[3]
        allowed_ips = parts[4]
        try:
            handshake_at = int(parts[5] or 0)
            transfer_rx = int(parts[6] or 0)
            transfer_tx = int(parts[7] or 0)
        except ValueError:
            continue
        found.setdefault(iface_name, {})[public_key] = {
            "incoming": transfer_tx,
            "outgoing": transfer_rx,
            "handshake_at": handshake_at,
            "endpoint": endpoint,
            "allowed_ips": allowed_ips,
            "public_key": public_key,
        }
    return found


def _apply_dump_counters(iface: dict[str, Any], dump: dict[str, Any] | None) -> bool:
    """Copy kernel counters onto the current peer rows. Does not add, drop, or rewrite config."""
    changed = False
    live = dump or {}
    for peer in iface.get("peers") or []:
        if not isinstance(peer, dict):
            continue
        public_key = str(peer.get("public_key") or "")
        stats = live.get(public_key)
        if stats is None:
            if peer.get("online"):
                peer["online"] = False
                changed = True
            continue
        before = (
            peer.get("incoming"),
            peer.get("outgoing"),
            peer.get("_raw_incoming"),
            peer.get("_raw_outgoing"),
            peer.get("handshake_at"),
            peer.get("online"),
            peer.get("endpoint"),
            str(peer.get("ip_logs") or []),
        )
        accumulate_transfer(
            peer,
            incoming=int(stats.get("incoming") or 0),
            outgoing=int(stats.get("outgoing") or 0),
            handshake_at=int(stats.get("handshake_at") or 0),
            endpoint=stats.get("endpoint"),
        )
        after = (
            peer.get("incoming"),
            peer.get("outgoing"),
            peer.get("_raw_incoming"),
            peer.get("_raw_outgoing"),
            peer.get("handshake_at"),
            peer.get("online"),
            peer.get("endpoint"),
            str(peer.get("ip_logs") or []),
        )
        if before != after:
            changed = True
    return changed


def parse_ipv4_routes(text: str) -> list[tuple[ipaddress.IPv4Network, str]]:
    """Routes from one `ip -4 route show`. Lines without a device are ignored."""
    found: list[tuple[ipaddress.IPv4Network, str]] = []
    for raw in text.splitlines():
        parts = raw.split()
        if "dev" not in parts:
            continue
        dev_at = parts.index("dev")
        if dev_at + 1 >= len(parts):
            continue
        dest = parts[0]
        if dest in {"blackhole", "unreachable", "prohibit", "throw"}:
            continue
        if dest == "default":
            dest = "0.0.0.0/0"
        elif "/" not in dest:
            dest = f"{dest}/32"
        try:
            network = ipaddress.ip_network(dest, strict=False)
        except ValueError:
            continue
        if not isinstance(network, ipaddress.IPv4Network):
            continue
        found.append((network, parts[dev_at + 1]))
    return found


def winning_route_device(routes: list[tuple[ipaddress.IPv4Network, str]], host: str) -> str | None:
    """Longest-prefix device for host. The first route wins a prefix-length tie."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    if not isinstance(address, ipaddress.IPv4Address):
        return None
    best: ipaddress.IPv4Network | None = None
    device: str | None = None
    for network, dev in routes:
        if address in network and (best is None or network.prefixlen > best.prefixlen):
            best = network
            device = dev
    return device


def peer_route_gaps(iface: dict[str, Any], routes: list[tuple[ipaddress.IPv4Network, str]]) -> list[dict[str, Any]]:
    """Enabled peers whose tunnel IPv4 is not reached through this interface.

    Handshake time and byte counters are not consulted. A peer covered by this
    device's connected route is healthy and must not be rewritten.
    """
    name = str(iface.get("name") or "").strip()
    if not name:
        return []
    gaps: list[dict[str, Any]] = []
    for peer in iface.get("peers") or []:
        if not isinstance(peer, dict) or not record_is_enabled(peer):
            continue
        host = _host_ip(peer.get("address"))
        parsed = _ip_or_none(host)
        if parsed is None or parsed.version != 4:
            continue
        device = winning_route_device(routes, host)
        if device == name:
            continue
        gaps.append(
            {
                "peer": peer,
                "peer_id": str(peer.get("id") or peer.get("email") or ""),
                "public_key": str(peer.get("public_key") or ""),
                "reason": "route_dev",
                "live_allowed": device or "",
                "action": "route_replace",
                "host": host,
            }
        )
    return gaps


_recovery_notes: set[tuple[str, str, str]] = set()


def _recovery_identity(row: dict[str, Any]) -> str:
    return str(row.get("public_key") or row.get("peer_id") or row.get("host") or "")


def log_peer_recovery(
    iface_name: str,
    rows: list[dict[str, Any]],
    *,
    verified: set[str],
    noted: set[tuple[str, str, str]] | None = None,
) -> None:
    """One line per recovery. Repeated failures are logged once until they clear."""
    notes = _recovery_notes if noted is None else noted
    for row in rows:
        public_key = str(row.get("public_key") or "")
        reason = str(row.get("reason") or "")
        identity = _recovery_identity(row)
        note = (iface_name, identity, reason)
        skipped = row.get("action") == "skip"
        ok = not skipped and identity not in verified
        if ok:
            notes.discard(note)
        elif note in notes:
            continue
        else:
            notes.add(note)
        before = str(row.get("live_allowed") or "")
        if len(before) > 120:
            before = before[:117] + "..."
        log.info(
            "peer recovery iface=%s peer=%s key=%s reason=%s before=%s action=%s result=%s verify=%s",
            iface_name,
            row.get("peer_id") or "",
            public_key[:8],
            reason,
            before,
            row.get("action") or "",
            "skipped" if skipped else ("ok" if ok else "failed"),
            "skipped" if skipped else ("ok" if ok else "still_drifted"),
        )


async def _ipv4_route_show(runner: Any) -> str | None:
    from agent.support.process import execute

    try:
        result = await execute(runner, ["ip", "-4", "route", "show"], check=False, timeout=10)
    except Exception:
        return None
    if int(getattr(result, "returncode", 1)) != 0:
        return None
    return str(getattr(result, "stdout", "") or "")


async def _replace_host_route(runner: Any, host: str, device: str) -> bool:
    from agent.support.process import execute

    try:
        result = await execute(
            runner,
            ["ip", "route", "replace", f"{host}/32", "dev", device],
            check=False,
            timeout=10,
        )
    except Exception:
        return False
    return int(getattr(result, "returncode", 1)) == 0


async def repair_tunnel_routes(
    interfaces: list[dict[str, Any]],
    *,
    runner: Any = None,
) -> dict[str, Any]:
    """Install missing host routes for peers that `wg syncconf` does not route.

    One main-table dump covers every peer. An empty or failed dump is not
    evidence that every peer is unrouted.
    """
    named = [
        iface
        for iface in interfaces
        if isinstance(iface, dict) and str(iface.get("name") or "").strip()
    ]
    if not named:
        return {"ok": True, "repaired": 0, "failed": 0}

    shown = await _ipv4_route_show(runner)
    if not shown or not shown.strip():
        return {"ok": True, "skipped": True, "repaired": 0, "failed": 0}

    routes = parse_ipv4_routes(shown)
    work: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for iface in named:
        for gap in peer_route_gaps(iface, routes):
            work.append((iface, gap))
    if not work:
        return {"ok": True, "repaired": 0, "failed": 0}

    for iface, gap in work:
        gap["replaced"] = await _replace_host_route(runner, str(gap["host"]), str(iface.get("name") or ""))

    verify_text = await _ipv4_route_show(runner)
    verify_routes = parse_ipv4_routes(verify_text or "")
    still: set[str] = set()
    by_iface: dict[str, list[dict[str, Any]]] = {}
    for iface, gap in work:
        name = str(iface.get("name") or "")
        by_iface.setdefault(name, []).append(gap)
        if not gap.get("replaced") or not verify_text or winning_route_device(verify_routes, str(gap["host"])) != name:
            still.add(_recovery_identity(gap))
    for name, rows in by_iface.items():
        log_peer_recovery(name, rows, verified=still)
    failed = len(still)
    return {"ok": failed == 0, "repaired": len(work) - failed, "failed": failed}


def _dump_is_usable(iface: dict[str, Any], dump: dict[str, Any] | None) -> bool:
    """An empty dump is a failed `wg show`, not evidence that every peer is missing."""
    if dump:
        return True
    for peer in iface.get("peers") or []:
        if isinstance(peer, dict) and record_is_enabled(peer) and str(peer.get("public_key") or "").strip():
            return False
    return True


def _iface_apply_token(iface: dict[str, Any]) -> tuple[Any, ...]:
    """Identity of the config `wg syncconf` installs. Routes and counters are excluded."""
    peers: list[tuple[Any, ...]] = []
    for peer in iface.get("peers") or []:
        if not isinstance(peer, dict):
            continue
        peers.append(
            (
                str(peer.get("id") or ""),
                str(peer.get("public_key") or "").strip(),
                record_is_enabled(peer),
                tuple(sorted(_allowed_ip_set(peer.get("allowed_ips")))),
                _peer_keepalive_seconds(peer) or 0,
                str(peer.get("preshared_key") or ""),
            )
        )
    peers.sort()
    return (
        str(iface.get("name") or ""),
        str(iface.get("private_key") or ""),
        str(iface.get("listen_port") or ""),
        tuple(peers),
    )


def _peer_kernel_drift(iface: dict[str, Any], dump: dict[str, Any]) -> list[dict[str, Any]]:
    """
    Peers whose kernel config cannot match the store.

    Handshake time and RX/TX are ignored. An idle peer that is present with the
    right AllowedIPs is healthy. Two enabled peers that want the same prefix
    are reported as a conflict and must not be reinstalled in a loop.
    """
    live = dump or {}
    enabled: list[tuple[str, dict[str, Any]]] = []
    owners: dict[str, str] = {}
    conflicts: set[str] = set()
    for peer in iface.get("peers") or []:
        if not isinstance(peer, dict) or not record_is_enabled(peer):
            continue
        public_key = str(peer.get("public_key") or "").strip()
        if not public_key:
            continue
        enabled.append((public_key, peer))
        for prefix in _allowed_ip_set(peer.get("allowed_ips")):
            previous = owners.get(prefix)
            if previous is not None and previous != public_key:
                conflicts.add(previous)
                conflicts.add(public_key)
            else:
                owners[prefix] = public_key

    desired_keys = {public_key for public_key, _peer in enabled}
    drift: list[dict[str, Any]] = []
    for public_key, peer in enabled:
        row = live.get(public_key)
        peer_id = str(peer.get("id") or peer.get("email") or "")
        if public_key in conflicts:
            drift.append(
                {
                    "peer": peer,
                    "peer_id": peer_id,
                    "public_key": public_key,
                    "reason": "allowed_ips_conflict",
                    "live_allowed": str((row or {}).get("allowed_ips") or ""),
                    "action": "skip",
                }
            )
            continue
        desired = _allowed_ip_set(peer.get("allowed_ips"))
        if not desired:
            continue
        if row is None:
            drift.append(
                {
                    "peer": peer,
                    "peer_id": peer_id,
                    "public_key": public_key,
                    "reason": "missing",
                    "live_allowed": "",
                    "action": "add",
                }
            )
            continue
        if desired != _allowed_ip_set(row.get("allowed_ips")):
            drift.append(
                {
                    "peer": peer,
                    "peer_id": peer_id,
                    "public_key": public_key,
                    "reason": "allowed_ips",
                    "live_allowed": str(row.get("allowed_ips") or ""),
                    "action": "reinstall",
                }
            )

    for public_key, row in live.items():
        if public_key in desired_keys:
            continue
        drift.append(
            {
                "peer": {},
                "peer_id": "",
                "public_key": public_key,
                "reason": "disabled_present",
                "live_allowed": str((row or {}).get("allowed_ips") or ""),
                "action": "remove",
            }
        )
    return drift


def _strip_peer_keepalive_fields(peer: dict[str, Any]) -> bool:
    """Remove stored keepalive so conf/live stay clean until panel sets seconds."""
    changed = False
    for key in ("persistent_keepalive", "PersistentKeepalive", "keepalive"):
        if key in peer:
            peer.pop(key, None)
            changed = True
    return changed


def _peer_keepalive_seconds(peer: dict[str, Any]) -> int | None:
    """Return explicit keepalive seconds, or None when unset/disabled."""
    raw = peer.get("persistent_keepalive", peer.get("PersistentKeepalive", peer.get("keepalive")))
    # bool is a subclass of int in Python — int(True) == 1 must never become keepalive.
    if raw is None or raw == "" or isinstance(raw, bool):
        return None
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    return value if value > 0 else None


def _peer_lines_for_conf(peer: dict[str, Any]) -> list[str]:
    lines = ["[Peer]"]
    label = _peer_id_label(peer)
    if label:
        lines.append(f"# {label}")
    lines.extend(
        [
            f"PublicKey = {peer.get('public_key')}",
            f"AllowedIPs = {peer.get('allowed_ips')}",
        ]
    )
    keepalive = _peer_keepalive_seconds(peer)
    if keepalive is not None:
        lines.append(f"PersistentKeepalive = {keepalive}")
    lines.append("")
    return lines


def _peer_change_needs_wg_apply(before: dict[str, Any], after: dict[str, Any]) -> bool:
    """True when live WireGuard peer config must change (not just egress metadata)."""
    wg_keys = (
        "public_key",
        "allowed_ips",
        "persistent_keepalive",
        "address",
        "private_key",
        "preshared_key",
    )
    for key in wg_keys:
        if before.get(key) != after.get(key):
            return True
    if record_is_enabled(before) != record_is_enabled(after):
        return True
    return False


def _peer_routing_key(peer: dict[str, Any]) -> tuple[str, str, str] | None:
    """Identity of the egress this peer needs.

    ``lookup`` installs a policy rule. ``main`` does not: the peer stays on the
    main table, but NAT and FORWARD still have to be reconciled. Disabled
    peers with no companion link install nothing.
    """
    from agent.support.peer_egress import normalize_exit_interface, peer_source_cidr

    cidr = peer_source_cidr(peer.get("address"))
    if not cidr:
        return None
    host = cidr.split("/", 1)[0]
    exit_iface = normalize_exit_interface(peer.get("exit_interface")) or ""
    from agent.support.peer_egress import public_exit_ipv4

    exit_ip = public_exit_ipv4(peer.get("exit_ipv4"))
    linked = str(peer.get("linked_peer_id") or "").strip()
    enabled = record_is_enabled(peer)
    if linked and (not enabled or not exit_iface):
        return (host, "prohibit", "", "")
    if not enabled:
        return None
    if not exit_iface:
        return (host, "main", "", exit_ip)
    return (host, "lookup", exit_iface, exit_ip)


def _peer_routing_changed(before: dict[str, Any], after: dict[str, Any]) -> bool:
    """True when the peer's desired policy rule changed. Quota and counters do not."""
    return _peer_routing_key(before) != _peer_routing_key(after)


def _migrate_wg_counter_fields(peer: dict[str, Any]) -> None:
    """
    Legacy WireGuard peers stored kernel raw counters in _incoming/_outgoing.
    Quota baselines from the panel must stay cumulative in _incoming/_outgoing.
    """
    from agent.support.disable_reason import baseline_looks_like_raw_kernel

    if "_raw_incoming" in peer or "_raw_outgoing" in peer:
        peer.setdefault("_raw_incoming", 0)
        peer.setdefault("_raw_outgoing", 0)
        return

    base_in = int(peer.get("_incoming") or 0)
    base_out = int(peer.get("_outgoing") or 0)
    cum_in = int(peer.get("incoming") or 0)
    cum_out = int(peer.get("outgoing") or 0)

    if baseline_looks_like_raw_kernel(base_in, base_out, cum_in, cum_out):
        peer["_raw_incoming"] = base_in
        peer["_raw_outgoing"] = base_out
        peer["_incoming"] = cum_in
        peer["_outgoing"] = cum_out
    else:
        peer["_raw_incoming"] = 0
        peer["_raw_outgoing"] = 0


def _align_quota_baseline_to_cumulative(peer: dict[str, Any]) -> bool:
    """Keep quota baselines aligned with cumulative totals (e.g. after kernel rx/tx reset)."""
    cum_in = int(peer.get("incoming") or 0)
    cum_out = int(peer.get("outgoing") or 0)
    base_in = int(peer.get("_incoming") or 0)
    base_out = int(peer.get("_outgoing") or 0)
    changed = False

    if base_in > cum_in:
        peer["_incoming"] = cum_in
        changed = True
    if base_out > cum_out:
        peer["_outgoing"] = cum_out
        changed = True

    if changed:
        from agent.support.disable_reason import clear_disabled_metadata

        clear_disabled_metadata(peer)

    return changed


def accumulate_transfer(
    peer: dict[str, Any],
    incoming: int,
    outgoing: int,
    handshake_at: int = 0,
    endpoint: str | None = None,
) -> dict[str, Any]:
    """
    WireGuard keeps rx/tx in kernel memory; after reboot counters restart at 0.
    Persist cumulative totals in incoming/outgoing and raw kernel snapshots in
    _raw_incoming/_raw_outgoing. Panel quota baselines live in _incoming/_outgoing.
    """
    _migrate_wg_counter_fields(peer)

    prev_in = int(peer.get("_raw_incoming", 0) or 0)
    prev_out = int(peer.get("_raw_outgoing", 0) or 0)
    total_in = int(peer.get("incoming", 0) or 0)
    total_out = int(peer.get("outgoing", 0) or 0)

    kernel_reset = (prev_in > 0 and incoming < prev_in) or (prev_out > 0 and outgoing < prev_out)
    # Raw baseline was lost while cumulative totals already exist. Anchoring to
    # the live kernel must not add that lifetime counter on top of incoming.
    if prev_in == 0 and total_in > 0:
        delta_in = 0
    else:
        delta_in = incoming if incoming < prev_in else incoming - prev_in
    if prev_out == 0 and total_out > 0:
        delta_out = 0
    else:
        delta_out = outgoing if outgoing < prev_out else outgoing - prev_out

    peer["incoming"] = total_in + delta_in
    peer["outgoing"] = total_out + delta_out
    peer["_raw_incoming"] = int(incoming)
    peer["_raw_outgoing"] = int(outgoing)
    _align_quota_baseline_to_cumulative(peer)

    if kernel_reset:
        peer.pop("disabled_reason", None)
        peer.pop("disabled_at", None)
        peer.pop("disabled_detail", None)

    if endpoint and endpoint not in ("(none)", ""):
        peer["endpoint"] = endpoint
        remember_peer_ip(peer, endpoint)

    if handshake_at > 0:
        peer["handshake_at"] = datetime.fromtimestamp(handshake_at, tz=timezone.utc).isoformat()
        peer["online"] = (time.time() - handshake_at) < _ONLINE_HANDSHAKE_SECONDS
    else:
        peer["online"] = False

    return peer


class WireGuardDriver(CoreDriver):
    key = "wireguard"
    label = "WireGuard"
    _kind = "interface"
    _protocol = "wireguard"

    def __init__(self, settings: AgentSettings, audit: AuditLog, store: Store):
        self.settings = settings
        self.audit = audit
        self.store = store
        self._iface_locks = InterfaceLockRegistry()
        self._repair_noted: set[tuple[str, str, str]] = set()

    async def _migrate_keepalive_opt_in(self) -> None:
        """
        One-shot: drop stored peer PersistentKeepalive defaults (25/1/True).
        Keepalive is opt-in from panel interface/format settings only.
        """
        meta_key = "keepalive_opt_in_v2"
        if await self.store.get_meta(self.key, meta_key):
            return

        for iface in list(await self.store.list_docs(self.key, self._kind)):
            for peer in list(iface.get("peers") or []):
                _strip_peer_keepalive_fields(peer)

            iface_id = iface.get("id")
            await self.store.put_doc(self.key, self._kind, str(iface_id), iface)
            try:
                # Rewrite conf without PersistentKeepalive lines.
                self._sync_conf(iface)
            except Exception:
                log.exception("keepalive opt-in conf rewrite failed iface=%s", iface_id)
            # Live keepalive clear happens on the next async apply; __init__ cannot await.

        await self.store.set_meta(self.key, meta_key, True)
        await self.audit.record("migrate", f"{self.key}/keepalive_opt_in_v2")

    def capabilities(self) -> list[str]:
        return [
            "peers",
            "online_clients",
            "client_traffic",
            "ip_logs",
            "backup_restore",
            "peer_egress_routing",
        ]

    def installed(self) -> bool:
        return self._cli_bin() is not None

    def running(self) -> bool:
        return self.installed()

    async def version(self) -> str | None:
        cli = self._cli_bin()
        if not cli:
            return None
        try:
            result = await run([cli, "--version"], timeout=5, check=False)
            return (result.stdout or result.stderr).strip() or None
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return None

    async def install(self) -> dict[str, Any]:
        from agent.ops import install_amnezia, install_wireguard

        if self.key == "amnezia":
            return await install_amnezia()
        return await install_wireguard()

    async def enable(self) -> dict[str, Any]:
        report = await self._run_interface_lifecycle("start")
        return self._lifecycle_payload(report, enabled=bool(report.get("ok")))

    async def disable(self) -> dict[str, Any]:
        report = await self._run_interface_lifecycle("stop")
        return self._lifecycle_payload(report, enabled=False)

    async def restart(self) -> dict[str, Any]:
        report = await self._run_interface_lifecycle("restart")
        payload = self._lifecycle_payload(report, enabled=bool(report.get("ok")))
        payload["restarted"] = bool(report.get("ok") and report.get("count"))
        return payload

    async def _run_interface_lifecycle(self, operation: str) -> dict[str, Any]:
        """Start, stop, or restart every stored interface without a shared cancel.

        Peer-egress rules are reconciled once after the batch. Doing that inside
        each parallel ``wg-quick`` call races nftables and lets one slow
        interface rewrite routes the others still own.
        """
        if self.key == "amnezia" and not self.installed():
            return {"ok": False, "status": "not_installed", "action": operation, "errors": [{"error": "AmneziaWG tools not installed"}]}
        all_ifaces = list(await self.list_interfaces())
        owned = filter_visible(all_ifaces, self.key)
        by_id = {str(iface.get("id")): iface for iface in owned}
        limit, timeout = lifecycle_limits(self.settings)

        async def worker(interface_id: str, _interface_name: str, op: str) -> dict[str, Any]:
            iface = by_id[interface_id]
            if self.key == "amnezia" and operation != "restart":
                if await self._interface_is_up(_interface_name) == (op == "start"):
                    return {"ok": True, "changed": False}
            if op == "stop":
                return await self._bring_down(iface, sync_egress=False, hold_lock=False)
            return await self._bring_up(iface, sync_egress=False, hold_lock=False)

        report = await run_interface_operations(
            [(str(iface.get("id")), str(iface.get("name") or "")) for iface in owned],
            operation,
            worker,
            locks=self._iface_locks,
            limit=limit,
            timeout=timeout,
            logger=log,
        )
        if self.key == "amnezia" and not owned:
            return {**report, "status": "no_interfaces"}
        try:
            await self._reconcile_after_lifecycle(all_ifaces, list(report.get("results") or []), operation)
        except Exception as exc:
            report["ok"] = False
            report["errors"] = [*report.get("errors", []), {"error": str(exc)}]
        results = report.get("results") or []
        if results and report.get("ok") and all(row.get("changed") is False for row in results):
            report["status"] = "no_op"
        return report

    async def _reconcile_after_lifecycle(
        self,
        ifaces: list[dict[str, Any]],
        results: list[dict[str, Any]],
        operation: str,
    ) -> None:
        if operation == "stop":
            stopped = {str(row.get("interface_id")) for row in results if row.get("ok")}
            remaining = [row for row in ifaces if str(row.get("id")) not in stopped]
            await self._lifecycle_egress(remaining)
            return
        for iface in ifaces:
            name = str(iface.get("name") or "")
            if not name or not await self._interface_is_up(name):
                continue
            try:
                await self._repair_kernel_peers(iface)
            except Exception:
                if self.key == "amnezia":
                    raise
                log.exception(
                    "wireguard peer recovery failed core=%s interface=%s operation_id=%s",
                    self.key,
                    name,
                    RuntimeTrace.request_id() or "-",
                )
        await self._lifecycle_egress()

    async def _lifecycle_egress(self, interfaces: list[dict[str, Any]] | None = None) -> None:
        if self.key != "amnezia":
            await self._sync_peer_egress(interfaces)
            return
        report = await self._apply_peer_egress(interfaces)
        if not report.get("ok"):
            raise AgentError("EXEC_ERROR", report.get("pin_error") or report.get("reason") or "Peer egress reconciliation failed", 500)
        await self._sync_bandwidth()

    def _lifecycle_payload(self, report: dict[str, Any], *, enabled: bool) -> dict[str, Any]:
        results = [row for row in (report.get("results") or []) if isinstance(row, dict)]
        return {
            "enabled": enabled,
            "ok": bool(report.get("ok")),
            "interfaces": results,
            "summary": dict(report.get("summary") or {}),
            "action": report.get("action"),
            "errors": list(report.get("errors") or []),
            "count": int(report.get("count") or 0),
            "status": report.get("status") or (
                "success" if report.get("ok") else
                "partial_failure" if (report.get("summary") or {}).get("successful") else "failed"
            ),
            "failed_count": int(report.get("failed_count") or 0),
        }

    async def peer_ips(self, email: str) -> list[str]:
        ifaces = filter_visible(await self.list_interfaces(), self.key)
        dumps = await gather_independent(
            *(self._peer_dump(str(iface.get("name") or "")) for iface in ifaces)
        )
        for iface, live in zip(ifaces, dumps):
            if isinstance(live, dict):
                _apply_dump_counters(iface, live)
            for peer in iface.get("peers", []):
                if str(peer.get("email")) == email or str(peer.get("id")) == email:
                    return recent_peer_ips(peer)
        return []

    async def diagnose_address(self, address: str) -> dict[str, Any]:
        """Full interface/peer/routing diagnostic for a peer AllowedIP address."""
        from agent.support.peer_diagnose import diagnose_peer_address

        await self.sync_peer_stats()
        return await diagnose_peer_address(
            self.store,
            self.key,
            address,
            peer_dump_fn=self._peer_dump,
            interface_is_up_fn=self._interface_is_up,
        )

    async def trace_address(self, address: str) -> dict[str, Any]:
        """Read-only forwarding path for a peer address. Does not sync or apply routes."""
        from agent.support.traffic_trace import trace_stored_peer

        return await trace_stored_peer(
            self.store,
            self.key,
            address,
            peer_dump_fn=self._peer_dump,
            interface_is_up_fn=self._interface_is_up,
        )

    async def clear_peer_ips(self, email: str) -> bool:
        changed = False
        for iface in filter_visible(await self.list_interfaces(), self.key):
            for peer in iface.get("peers", []):
                if str(peer.get("email")) == email or str(peer.get("id")) == email:
                    peer["ip_logs"] = []
                    changed = True
            if changed:
                await self.store.put_doc(self.key, self._kind, str(iface.get("id")), iface)
        return True

    async def reset_peer_traffic(self, interface_id: int | str, peer_id: str) -> dict[str, Any]:
        """
        Zero billing totals and reset live WG/AWG kernel transfer counters.

        Kernel rx/tx only reset when the peer is removed and re-added on the live
        interface; clearing agent store fields alone would re-bill old usage.
        """
        iface = await self.get_interface(interface_id)
        async with self._iface_locks.lock(self._iface_lock_key(iface)):
            return await self._reset_peer_traffic_locked(interface_id, peer_id)

    async def _reset_peer_traffic_locked(self, interface_id: int | str, peer_id: str) -> dict[str, Any]:
        iface = await self.get_interface(interface_id)
        iface_name = str(iface.get("name") or "")
        target_idx: int | None = None
        target: dict[str, Any] | None = None

        for idx, peer in enumerate(iface.get("peers", [])):
            if str(peer.get("id")) == str(peer_id) or str(peer.get("email")) == str(peer_id):
                target_idx = idx
                target = peer
                break

        if target is None or target_idx is None:
            raise AgentError("CLIENT_NOT_FOUND", f"Peer [{peer_id}] not found", 404)

        pub = str(target.get("public_key") or "").strip()
        was_enabled = record_is_enabled(target)
        live_up = bool(iface_name) and await self._interface_is_up(iface_name)

        if was_enabled and pub and live_up:
            await self._remove_live_peer(iface_name, pub)

        from agent.support.disable_reason import clear_disabled_metadata

        reset_peer = deepcopy(target)
        reset_peer["incoming"] = 0
        reset_peer["outgoing"] = 0
        reset_peer["_incoming"] = 0
        reset_peer["_outgoing"] = 0
        reset_peer["_raw_incoming"] = 0
        reset_peer["_raw_outgoing"] = 0
        clear_disabled_metadata(reset_peer)

        iface["peers"][target_idx] = reset_peer
        await self.store.put_doc(self.key, self._kind, str(iface.get("id")), iface)

        if was_enabled and pub and live_up and not await self._add_live_peer(iface_name, reset_peer):
            raise AgentError(
                "VALIDATION_ERROR",
                f"Failed to re-add peer [{peer_id}] on live interface [{iface_name}] after traffic reset",
                422,
            )

        await self.audit.record("reset_traffic", f"{self.key}/peer/{peer_id}")
        await self._clear_billing_cursor(reset_peer)
        return reset_peer

    async def _clear_billing_cursor(self, peer: dict[str, Any]) -> None:
        """Drop unacked chunks and the sampler cursor after a peer traffic reset.

        The kernel counters were just zeroed. Leaving the old cursor makes the
        next sample treat the post-reset total as a regression, and leaving the
        old chunks makes reset look like a no-op in the unacked table.
        """
        from agent.auth_scope import current_scope

        labels = []
        for candidate in (peer.get("id"), peer.get("email")):
            label = str(candidate or "").strip()
            if label and label not in labels:
                labels.append(label)
        if not labels:
            return
        for label in labels:
            await self.store.delete_traffic_pending(self.key, label)
        await self.store.bulk_set_client_traffic_cursors(
            current_scope(),
            [(self.key, label, 0, 0) for label in labels],
        )

    async def backup(self) -> dict[str, Any]:
        return {"interfaces": filter_visible(await self.list_interfaces(), self.key), "core": self.key}

    async def restore(self, payload: dict[str, Any]) -> bool:
        """Replace interfaces in one apply per interface, not one apply per peer.

        The panel transfer posts the whole backup at once. Adding each peer
        through the live path rewrites WireGuard and rebuilds nft/policy
        routing for every row, so a few hundred peers take minutes.
        """
        interfaces = list(payload.get("interfaces") or [])
        from agent.logutil import report_progress

        total = len(interfaces)
        report_progress(0, total, f"{self.label}: {total} interface")
        for existing in filter_visible(list(await self.list_interfaces()), self.key):
            await self.delete_interface(existing.get("id"))
        for index, row in enumerate(interfaces, start=1):
            peers = [peer for peer in (row.get("peers") or []) if isinstance(peer, dict)]
            body = {key: value for key, value in row.items() if key != "peers"}
            name = str(body.get("name") or self.key)
            report_progress(index - 1, total, f"{self.label} {name}: {len(peers)} peer")
            iface = await self.create_interface(body, apply=False)
            try:
                if peers:
                    iface = await self._stage_peers(iface["id"], peers)
                report_progress(index - 1, total, f"{self.label} {name}: bringing up")
                up = await self._bring_up(iface)
                if not up.get("ok"):
                    detail = up.get("stderr") or up.get("message") or "wg-quick up failed"
                    raise AgentError("VALIDATION_ERROR", f"WireGuard interface failed to start: {detail}")
                report_progress(index, total, f"{self.label} {name}: up")
            except Exception:
                await self._drop_interface_quietly(iface.get("id"))
                raise
        await self.audit.record("restore", self.key)
        return True

    async def _stage_peers(self, interface_id: int | str, peers: list[dict[str, Any]]) -> dict[str, Any]:
        """Store every peer, then let the caller bring the interface up once."""
        iface = deepcopy(await self.get_interface(interface_id))
        rows = list(iface.get("peers") or [])
        used_ips = {str(peer.get("address") or "") for peer in rows if peer.get("address")}
        await self._prefetch_create_keypairs(peers, {}, {}, "add")
        for raw in peers:
            if isinstance(raw, dict):
                key_error = raw.pop("_keypair_error", None)
                if key_error:
                    raise AgentError("VALIDATION_ERROR", str(key_error), 500)
            rows.append(await self._spawn_peer(iface, raw, used_ips))
        iface["peers"] = rows
        _ensure_interface_address(iface)
        await self.store.put_doc(self.key, self._kind, str(iface.get("id")), iface)
        return iface

    async def _drop_interface_quietly(self, interface_id: Any) -> None:
        if interface_id is None:
            return
        try:
            await self.delete_interface(interface_id)
        except Exception:
            await self.store.delete_doc(self.key, self._kind, str(interface_id))
            log.exception("restore cleanup failed interface=%s", interface_id)

    # --- interface / peer CRUD ---
    async def list_interfaces(self) -> list[dict[str, Any]]:
        await self._migrate_keepalive_opt_in()
        return await self.store.list_docs(self.key, self._kind)

    async def _interface_lock_key_for_id(self, interface_id: int | str) -> str:
        shell = await self.store.get_interface_shell(self.key, str(interface_id))
        if shell and row_visible(self.key, shell.get("scope")):
            return self._iface_lock_key(shell)
        return self._iface_lock_key(await self.get_interface(interface_id))

    async def get_interface(self, interface_id: int | str) -> dict[str, Any]:
        by_id = await self.store.get_doc(self.key, self._kind, str(interface_id))
        if by_id and row_visible(self.key, by_id.get("scope")):
            return by_id
        for iface in await self.list_interfaces():
            if not row_visible(self.key, iface.get("scope")):
                continue
            if iface.get("name") == interface_id or str(iface.get("id")) == str(interface_id):
                return iface
        raise AgentError("CONFIG_NOT_FOUND", f"Interface [{interface_id}] not found", 404)

    async def create_interface(self, payload: dict[str, Any], *, apply: bool = True) -> dict[str, Any]:
        iface_id = payload.get("id")
        if iface_id is None:
            existing_ids = []
            for row in await self.list_interfaces():
                try:
                    existing_ids.append(int(row.get("id", 0)))
                except (TypeError, ValueError):
                    continue
            iface_id = max(existing_ids + [0]) + 1

        name = payload.get("name") or f"{'awg' if self.key == 'amnezia' else 'wg'}{iface_id}"
        private_key = payload.get("private_key")
        cli = self._cli_bin() or "wg"
        if not private_key:
            private_key, public_key = await _wg_keypair(cli)
        else:
            public_key = await _require_wg_pubkey(cli, str(private_key))

        iface = {
            "id": iface_id,
            "name": name,
            "listen_port": int(payload.get("listen_port", 51820)),
            "subnet": await self._unique_subnet(payload.get("subnet"), exclude_id=iface_id),
            "private_key": private_key,
            "public_key": public_key,
            "peers": list(payload.get("peers") or []),
        }
        if payload.get("obfuscation") is not None:
            iface["obfuscation"] = payload["obfuscation"]

        _ensure_interface_address(iface)
        await self.store.put_doc(self.key, self._kind, str(iface_id), iface)
        await self.audit.record("create", f"{self.key}/interface/{iface_id}")
        if not apply:
            return iface
        up = await self._bring_up(iface)
        if not up.get("ok"):
            await self.store.delete_doc(self.key, self._kind, str(iface_id))
            self._conf_file(iface["name"]).unlink(missing_ok=True)
            detail = up.get("stderr") or up.get("message") or "wg-quick up failed"
            raise AgentError("VALIDATION_ERROR", f"WireGuard interface failed to start: {detail}")
        return iface

    async def _unique_subnet(self, requested: Any, *, exclude_id: int | str | None = None) -> str:
        used = {
            str(row.get("subnet") or "")
            for row in await self.list_interfaces()
            if exclude_id is None or str(row.get("id")) != str(exclude_id)
        }
        wanted = str(requested or "").strip()
        if wanted:
            wanted = _normalize_subnet(wanted)
        if wanted and wanted not in used:
            return wanted
        base = 112 if self.key == "amnezia" else 80
        for second in range(base, base + 16):
            for third in range(256):
                cidr = f"10.{second}.{third}.0/24"
                if cidr not in used:
                    return cidr
        raise AgentError("VALIDATION_ERROR", "No free subnet for WireGuard/Amnezia interface")

    async def update_interface(
        self,
        interface_id: int | str,
        payload: dict[str, Any],
        *,
        drop_keys: list[str] | None = None,
        sync_egress: bool = True,
        hold_lock: bool = True,
        member_ids: set[str] | None = None,
    ) -> dict[str, Any]:
        if hold_lock:
            lock_key = await self._interface_lock_key_for_id(interface_id)
            async with self._iface_locks.lock(lock_key):
                return await self.update_interface(
                    interface_id,
                    payload,
                    drop_keys=drop_keys,
                    sync_egress=sync_egress,
                    hold_lock=False,
                    member_ids=member_ids,
                )
        iface = await self.get_interface(interface_id)
        previous = deepcopy(iface)
        updates = {k: v for k, v in payload.items() if k not in ("id",)}
        old_subnet = str(previous.get("subnet") or "")
        if "subnet" in updates and updates["subnet"] is not None:
            updates["subnet"] = _normalize_subnet(str(updates["subnet"]))
        iface.update(updates)
        _ensure_interface_address(iface, previous_subnet=old_subnet or None)
        bring_up = _interface_needs_recycle(previous, iface)
        stripped = await self._validate_before_apply(iface)
        if member_ids is not None:
            # Reserving an explicitly requested address can move a different peer.
            prior_peers = {str(peer.get("node_id") or peer["id"]): peer for peer in previous.get("peers", [])}
            member_ids = member_ids | {
                key for peer in iface.get("peers", [])
                if (key := str(peer.get("node_id") or peer["id"])) and prior_peers.get(key) != peer
            }
        await self.store.put_doc(self.key, self._kind, str(iface.get("id")), iface, member_ids=member_ids)
        try:
            await self._apply_live(
                iface,
                force_bring_up=bring_up,
                stripped=stripped,
                drop_keys=drop_keys,
                sync_egress=sync_egress,
                hold_lock=False,
                peer_delta=self._single_peer_delta(previous, iface, member_ids) if not bring_up else None,
            )
        except AgentError:
            await self.store.put_doc(self.key, self._kind, str(previous.get("id")), previous, member_ids=member_ids)
            raise
        return iface

    async def delete_interface(self, interface_id: int | str) -> bool:
        iface = await self.get_interface(interface_id)
        await self._bring_down(iface)
        self._conf_file(iface["name"]).unlink(missing_ok=True)
        if not await self.store.delete_doc(self.key, self._kind, str(iface.get("id"))):
            raise AgentError("CONFIG_NOT_FOUND", f"Interface [{interface_id}] not found", 404)
        await self.audit.record("delete", f"{self.key}/interface/{interface_id}")
        return True

    async def add_peer(
        self,
        interface_id: int | str,
        payload: dict[str, Any],
        *,
        hold_lock: bool = True,
    ) -> dict[str, Any]:
        if hold_lock:
            lock_key = await self._interface_lock_key_for_id(interface_id)
            async with self._iface_locks.lock(lock_key):
                return await self.add_peer(interface_id, payload, hold_lock=False)
        iface = await self.get_interface(interface_id)
        peer = apply_panel_identity(normalize_peer(payload), store_kind="agent")
        peer.setdefault("email", peer.get("name") or str(peer["id"])[:8])

        # Existing peer: never invent new keys/address. Sync/upsert must stay identity-stable.
        # Key rotation is delete + create (panel "change connection link").
        for existing in iface.get("peers", []):
            if str(existing.get("id")) == str(peer["id"]):
                return await self.update_peer(interface_id, str(existing.get("id") or peer["id"]), payload, hold_lock=False)

        used_ips = {str(p.get("address") or "") for p in iface.get("peers", []) if p.get("address")}
        _assign_peer_address_with_expand(iface, peer, used_ips)
        cli = self._cli_bin() or "wg"
        await _materialize_peer_keypair(peer, cli)
        peer.setdefault("incoming", 0)
        peer.setdefault("outgoing", 0)
        peer.setdefault("_incoming", 0)
        peer.setdefault("_outgoing", 0)
        peer.setdefault("_raw_incoming", 0)
        peer.setdefault("_raw_outgoing", 0)
        peer.setdefault("handshake_at", None)
        peer.setdefault("online", False)
        peer.setdefault("ip_logs", [])
        peer.setdefault("max_connection", 0)
        # persistent_keepalive is opt-in via interface/format settings — never invent defaults.
        if _peer_keepalive_seconds(peer) is None:
            _strip_peer_keepalive_fields(peer)

        iface.setdefault("peers", []).append(peer)
        await self.update_interface(
            interface_id, iface, hold_lock=False, member_ids={str(peer.get("node_id") or peer["id"])},
        )
        await self.audit.record("create", f"{self.key}/peer/{peer['id']}")
        return peer

    async def update_peer(
        self,
        interface_id: int | str,
        peer_id: str,
        payload: dict[str, Any],
        *,
        hold_lock: bool = True,
    ) -> dict[str, Any]:
        if hold_lock:
            lock_key = await self._interface_lock_key_for_id(interface_id)
            async with self._iface_locks.lock(lock_key):
                return await self.update_peer(interface_id, peer_id, payload, hold_lock=False)
        iface = await self.get_interface(interface_id)
        for idx, peer in enumerate(iface.get("peers", [])):
            if str(peer.get("id")) == peer_id or str(peer.get("email")) == peer_id:
                before = deepcopy(peer)
                merged = deepcopy(peer)
                normalized = normalize_peer(payload)
                # Keys stay put. An explicit address is the panel tunnel IP and replaces the live one.
                for key, value in normalized.items():
                    if key in _IMMUTABLE_PEER_KEYS:
                        continue
                    merged[key] = value
                merged["private_key"] = before.get("private_key")
                merged["public_key"] = before.get("public_key")
                subnet_before = str(iface.get("subnet") or "")
                _place_requested_peer_address(iface, list(iface.get("peers") or []), before, merged, payload)
                subnet_changed = str(iface.get("subnet") or "") != subnet_before
                for field in ("exit_interface", "exit_ipv4"):
                    if field in payload and field not in normalized:
                        merged.pop(field, None)
                if any(key in payload for key in ("persistent_keepalive", "PersistentKeepalive", "keepalive")):
                    if "persistent_keepalive" in normalized:
                        merged["persistent_keepalive"] = normalized["persistent_keepalive"]
                    else:
                        merged.pop("persistent_keepalive", None)
                        merged.pop("PersistentKeepalive", None)
                        merged.pop("keepalive", None)
                keep_stored_identity_fields(merged, before)
                if record_is_enabled(merged):
                    from agent.support.disable_reason import clear_disabled_metadata

                    clear_disabled_metadata(merged)
                iface["peers"][idx] = merged
                member_ids = {str(merged.get("node_id") or merged["id"])}

                # Quota, counters, and labels do not change policy routing.
                # A WireGuard-only change (keepalive, allowed IPs) still syncconfs
                # without reconciling egress. Exit, address, enable, and link do.
                needs_wg = _peer_change_needs_wg_apply(before, merged) or subnet_changed
                needs_route = _peer_routing_changed(before, merged)
                if needs_wg:
                    await self.update_interface(
                        interface_id, iface, sync_egress=needs_route, hold_lock=False, member_ids=member_ids,
                    )
                elif needs_route:
                    await self.store.put_doc(self.key, self._kind, str(iface.get("id")), iface, member_ids=member_ids)
                    await self._sync_peer_egress()
                else:
                    await self.store.put_doc(self.key, self._kind, str(iface.get("id")), iface, member_ids=member_ids)
                    if "exit_ipv4" in payload or "exit_interface" in payload:
                        await self._sync_peer_egress()
                    else:
                        await self._sync_bandwidth()
                return merged
        raise AgentError("CLIENT_NOT_FOUND", f"Peer [{peer_id}] not found", 404)

    async def delete_peer(
        self,
        interface_id: int | str,
        peer_id: str,
        *,
        hold_lock: bool = True,
    ) -> bool:
        if hold_lock:
            lock_key = await self._interface_lock_key_for_id(interface_id)
            async with self._iface_locks.lock(lock_key):
                return await self.delete_peer(interface_id, peer_id, hold_lock=False)
        iface = await self.get_interface(interface_id)
        _ensure_address_cursor(iface)
        peers = iface.get("peers", [])
        drop_keys: list[str] = []
        member_ids: set[str] = set()
        filtered: list[dict[str, Any]] = []
        for peer in peers:
            if str(peer.get("id")) == peer_id or str(peer.get("email")) == peer_id:
                member_ids.add(str(peer.get("node_id") or peer.get("id") or ""))
                for key in (peer.get("id"), peer.get("email")):
                    text = str(key or "").strip()
                    if text:
                        drop_keys.append(text)
                continue
            filtered.append(peer)
        if len(filtered) == len(peers):
            raise AgentError("CLIENT_NOT_FOUND", f"Peer [{peer_id}] not found", 404)
        iface["peers"] = filtered
        await self.update_interface(
            interface_id, iface, drop_keys=drop_keys or None, hold_lock=False, member_ids=member_ids,
        )
        await self.audit.record("delete", f"{self.key}/peer/{peer_id}")
        return True

    @staticmethod
    def _peer_matches_remove_key(peer: dict[str, Any], key: str) -> bool:
        key = str(key or "").strip()
        if not key:
            return False
        for field in ("id", "email", "name", "agent_id"):
            if str(peer.get(field) or "").strip() == key:
                return True
        return False

    def _peer_index(self, iface: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        by_id: dict[str, dict[str, Any]] = {}
        by_email: dict[str, dict[str, Any]] = {}
        for row in iface.get("peers", []):
            peer_id = str(row.get("id") or "").strip()
            email = str(row.get("email") or "").strip()
            if peer_id:
                by_id[peer_id] = row
            if email:
                by_email[email] = row
        return by_id, by_email

    def _find_existing_peer(
        self,
        by_id: dict[str, dict[str, Any]],
        by_email: dict[str, dict[str, Any]],
        peer: dict[str, Any],
    ) -> dict[str, Any] | None:
        peer_id = str(peer.get("id") or "").strip()
        email = str(peer.get("email") or "").strip()
        if peer_id and peer_id in by_id:
            return by_id[peer_id]
        if peer_id:
            return None
        if email and email in by_email:
            return by_email[email]
        return None

    async def _prefetch_create_keypairs(
        self,
        peers: list[dict[str, Any]],
        by_id: dict[str, dict[str, Any]],
        by_email: dict[str, dict[str, Any]],
        mode_key: str,
    ) -> None:
        """Mint missing WireGuard keypairs concurrently before the serial IP assign."""
        if mode_key == "update":
            return
        pending: list[dict[str, Any]] = []
        for raw in peers:
            if not isinstance(raw, dict):
                continue
            if str(raw.get("private_key") or "").strip() and str(raw.get("public_key") or "").strip():
                continue
            probe = apply_panel_identity(normalize_peer(raw), store_kind="agent")
            if not probe.get("email"):
                probe["email"] = probe.get("name") or str(probe["id"])[:8]
            if self._find_existing_peer(by_id, by_email, probe) is not None:
                continue
            pending.append(raw)
        if not pending:
            return
        cli = self._cli_bin() or "wg"
        minted = await bounded_gather(
            [lambda raw=raw: _keypair_for_payload(raw, cli) for raw in pending],
            limit=32,
            return_exceptions=True,
        )
        for raw, keys in zip(pending, minted):
            if isinstance(keys, tuple):
                raw["private_key"], raw["public_key"] = keys
            elif isinstance(keys, BaseException):
                raw["_keypair_error"] = f"{type(keys).__name__}: {keys}"

    async def _spawn_peer(self, iface: dict[str, Any], payload: dict[str, Any], used_ips: set[str]) -> dict[str, Any]:
        peer = apply_panel_identity(normalize_peer(payload), store_kind="agent")
        peer.setdefault("email", peer.get("name") or str(peer["id"])[:8])
        _assign_peer_address_with_expand(iface, peer, used_ips)
        used_ips.add(str(peer["address"]))
        cli = self._cli_bin() or "wg"
        await _materialize_peer_keypair(peer, cli)
        peer.setdefault("incoming", 0)
        peer.setdefault("outgoing", 0)
        peer.setdefault("_incoming", 0)
        peer.setdefault("_outgoing", 0)
        peer.setdefault("_raw_incoming", 0)
        peer.setdefault("_raw_outgoing", 0)
        peer.setdefault("handshake_at", None)
        peer.setdefault("online", False)
        peer.setdefault("ip_logs", [])
        peer.setdefault("max_connection", 0)
        if _peer_keepalive_seconds(peer) is None:
            _strip_peer_keepalive_fields(peer)
        return peer

    @staticmethod
    def _preserve_cumulative_counters(merged: dict[str, Any], before: dict[str, Any]) -> None:
        """Panel billed usage must not regress agent cumulative store counters on sync."""
        for key in ("incoming", "outgoing", "_incoming", "_outgoing"):
            if key not in merged:
                continue
            try:
                new_val = int(merged.get(key) or 0)
                old_val = int(before.get(key) or 0)
            except (TypeError, ValueError):
                continue
            if old_val > 0 and new_val < old_val:
                merged[key] = old_val

    def _merge_peer_row(
        self,
        before: dict[str, Any],
        payload: dict[str, Any],
        iface: dict[str, Any] | None = None,
        peers: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        merged = deepcopy(before)
        normalized = normalize_peer(payload)
        for key, value in normalized.items():
            if key in _IMMUTABLE_PEER_KEYS:
                continue
            if value is None:
                merged.pop(key, None)
                continue
            merged[key] = value
        merged["private_key"] = before.get("private_key")
        merged["public_key"] = before.get("public_key")
        _place_requested_peer_address(iface or {}, peers or [], before, merged, payload)
        for field in ("exit_interface", "exit_ipv4"):
            if field in payload and field not in normalized:
                merged.pop(field, None)
        keep_stored_identity_fields(merged, before)
        self._preserve_cumulative_counters(merged, before)
        from agent.support.quota import reseed_baseline_if_stale

        store_in = int(merged.get("incoming") or 0)
        store_out = int(merged.get("outgoing") or 0)
        reseed_baseline_if_stale(merged, store_in, store_out)
        if record_is_enabled(merged):
            from agent.support.disable_reason import clear_disabled_metadata

            clear_disabled_metadata(merged)
            # A panel re-enable must not be undone by usage that already happened
            # while this peer was disabled. Cutoff after this point is billed by
            # UpdateSubscribeStats, which then pushes is_enabled=false.
            if not record_is_enabled(before):
                cumulative_in = int(merged.get("incoming") or 0)
                cumulative_out = int(merged.get("outgoing") or 0)
                if cumulative_in > int(merged.get("_incoming") or 0):
                    merged["_incoming"] = cumulative_in
                if cumulative_out > int(merged.get("_outgoing") or 0):
                    merged["_outgoing"] = cumulative_out
        return merged

    async def batch_peers(
        self,
        interface_id: int | str,
        peers: list[dict[str, Any]],
        *,
        mode: str = "upsert",
        atomic: bool = False,
        hold_lock: bool = True,
    ) -> dict[str, Any]:
        if hold_lock:
            lock_key = await self._interface_lock_key_for_id(interface_id)
            async with self._iface_locks.lock(lock_key):
                return await self.batch_peers(
                    interface_id,
                    peers,
                    mode=mode,
                    atomic=atomic,
                    hold_lock=False,
                )
        mode_key = str(mode or "upsert").strip().lower()
        if mode_key == "edit":
            mode_key = "update"
        if mode_key not in {"upsert", "add", "update"}:
            raise AgentError("VALIDATION_ERROR", "mode must be upsert|add|edit|update", 422)
        if len(peers) > _PEER_BATCH_MAX:
            raise AgentError(
                "PAYLOAD_TOO_LARGE",
                f"peer batch limit is {_PEER_BATCH_MAX} per request",
                413,
            )

        started = time.perf_counter()
        iface = deepcopy(await self.get_interface(interface_id))
        previous = deepcopy(iface)
        _ensure_address_cursor(iface)
        by_id, by_email = self._peer_index(iface)
        rows: list[dict[str, Any]] = list(iface.get("peers", []))
        used_ips = {_host_ip(p.get("address")) for p in rows if _host_ip(p.get("address"))}
        await self._prefetch_create_keypairs(peers, by_id, by_email, mode_key)

        succeeded = 0
        failed = 0
        errors: list[dict[str, str]] = []
        applied: list[dict[str, Any]] = []
        wg_apply = False
        routing = False

        for raw in peers:
            if not isinstance(raw, dict):
                failed += 1
                errors.append({"email": "", "message": "peer must be an object"})
                continue
            email = str(raw.get("email") or raw.get("name") or "")
            try:
                probe = apply_panel_identity(normalize_peer(raw), store_kind="agent")
                if not probe.get("email"):
                    probe["email"] = probe.get("name") or str(probe.get("id") or uuid.uuid4())[:8]
                email = str(probe.get("email") or email)
                existing = self._find_existing_peer(by_id, by_email, probe)

                if mode_key == "add" and existing is not None:
                    failed += 1
                    errors.append({"email": email, "message": "peer already exists"})
                    continue
                if mode_key == "update" and existing is None:
                    failed += 1
                    errors.append({"email": email, "message": "peer not found"})
                    continue

                if existing is not None:
                    before = deepcopy(existing)
                    merged = self._merge_peer_row(before, raw, iface, rows)
                    old_ip = _host_ip(before.get("address"))
                    new_ip = _host_ip(merged.get("address"))
                    if old_ip and old_ip != new_ip:
                        used_ips.discard(old_ip)
                    if new_ip:
                        used_ips.add(new_ip)
                    if _peer_change_needs_wg_apply(before, merged):
                        wg_apply = True
                    if _peer_routing_changed(before, merged):
                        routing = True
                    for idx, row in enumerate(rows):
                        if str(row.get("id")) == str(existing.get("id")):
                            rows[idx] = merged
                            break
                    peer_id = str(merged.get("id") or "")
                    if peer_id:
                        by_id[peer_id] = merged
                    merged_email = str(merged.get("email") or "")
                    if merged_email:
                        by_email[merged_email] = merged
                    applied.append(merged)
                else:
                    key_error = raw.pop("_keypair_error", None)
                    if key_error:
                        raise AgentError("VALIDATION_ERROR", str(key_error), 500)
                    created = await self._spawn_peer(iface, raw, used_ips)
                    rows.append(created)
                    by_id[str(created.get("id") or "")] = created
                    if created.get("email"):
                        by_email[str(created["email"])] = created
                    wg_apply = True
                    if _peer_routing_changed({}, created):
                        routing = True
                    applied.append(created)

                used_ips.clear()
                used_ips.update(
                    host
                    for host in (_host_ip(row.get("address")) for row in rows)
                    if host
                )
                succeeded += 1
            except Exception as exc:  # noqa: BLE001 — partial success per row
                failed += 1
                errors.append({"email": email, "message": f"{type(exc).__name__}: {exc}"})

        elapsed_ms = int((time.perf_counter() - started) * 1000)
        if atomic and failed:
            return {
                "ok": False,
                "succeeded": 0,
                "failed": failed,
                "errors": errors,
                "peers": [],
                "ms": elapsed_ms,
            }

        if succeeded == 0:
            return {
                "ok": failed == 0,
                "succeeded": 0,
                "failed": failed,
                "errors": errors,
                "peers": [],
                "ms": elapsed_ms,
            }

        iface["peers"] = rows
        _ensure_interface_address(iface, previous_subnet=str(previous.get("subnet") or "") or None)
        if _subnet_prefix_widened(str(previous.get("subnet") or ""), str(iface.get("subnet") or "")):
            wg_apply = True
        bring_up = _interface_needs_recycle(previous, iface)
        stripped = await self._validate_before_apply(iface) if wg_apply else None
        changed_ids = {str(peer.get("node_id") or peer["id"]) for peer in applied}
        peer_delta = self._single_peer_delta(previous, iface, changed_ids) if wg_apply and not bring_up else None
        member_ids = changed_ids if peer_delta is not None else None
        await self.store.put_doc(self.key, self._kind, str(iface.get("id")), iface, member_ids=member_ids)
        try:
            if wg_apply:
                await self._apply_live(
                    iface,
                    force_bring_up=bring_up,
                    stripped=stripped,
                    sync_egress=routing,
                    hold_lock=False,
                    peer_delta=peer_delta,
                )
            elif routing:
                await self._sync_peer_egress()
            elif any("exit_ipv4" in raw or "exit_interface" in raw for raw in peers if isinstance(raw, dict)):
                await self._sync_peer_egress()
        except AgentError:
            await self.store.put_doc(self.key, self._kind, str(previous.get("id")), previous, member_ids=member_ids)
            raise

        await self.audit.record(
            "update",
            f"{self.key}/interface/{interface_id}/peers/batch",
            f"mode={mode_key} succeeded={succeeded} failed={failed} ms={elapsed_ms}",
        )
        return {
            "ok": failed == 0,
            "succeeded": succeeded,
            "failed": failed,
            "errors": errors,
            "peers": [panel_client_response(row) for row in applied],
            "ms": elapsed_ms,
        }

    async def batch_remove_peers(
        self,
        interface_id: int | str,
        *,
        emails: list[str] | None = None,
        ids: list[str] | None = None,
        hold_lock: bool = True,
    ) -> dict[str, Any]:
        if hold_lock:
            lock_key = await self._interface_lock_key_for_id(interface_id)
            async with self._iface_locks.lock(lock_key):
                return await self.batch_remove_peers(
                    interface_id,
                    emails=emails,
                    ids=ids,
                    hold_lock=False,
                )
        email_keys = [str(value).strip() for value in (emails or []) if str(value).strip()]
        id_keys = [str(value).strip() for value in (ids or []) if str(value).strip()]
        if not email_keys and not id_keys:
            raise AgentError("VALIDATION_ERROR", "emails or ids required", 422)
        if len(email_keys) + len(id_keys) > _PEER_BATCH_MAX:
            raise AgentError(
                "PAYLOAD_TOO_LARGE",
                f"peer batch limit is {_PEER_BATCH_MAX} per request",
                413,
            )

        started = time.perf_counter()
        iface = deepcopy(await self.get_interface(interface_id))
        previous = deepcopy(iface)
        _ensure_address_cursor(iface)
        remove_keys = set(email_keys + id_keys)
        errors: list[dict[str, str]] = []
        matched: set[str] = set()

        filtered: list[dict[str, Any]] = []
        drop_keys: list[str] = []
        changed_ids: set[str] = set()
        for peer in iface.get("peers", []):
            if not any(self._peer_matches_remove_key(peer, key) for key in remove_keys):
                filtered.append(peer)
                continue
            for key in remove_keys:
                if self._peer_matches_remove_key(peer, key):
                    matched.add(key)
            peer_id = str(peer.get("id") or "")
            changed_ids.add(str(peer.get("node_id") or peer_id))
            email = str(peer.get("email") or "")
            if peer_id:
                drop_keys.append(peer_id)
            if email:
                drop_keys.append(email)

        unmatched = [key for key in remove_keys if key not in matched]

        if drop_keys:
            iface["peers"] = filtered
            stripped = await self._validate_before_apply(iface)
            peer_delta = self._single_peer_delta(previous, iface, changed_ids)
            member_ids = changed_ids if peer_delta is not None else None
            await self.store.put_doc(self.key, self._kind, str(iface.get("id")), iface, member_ids=member_ids)
            try:
                await self._apply_live(
                    iface, stripped=stripped, drop_keys=drop_keys or None, hold_lock=False, peer_delta=peer_delta,
                )
            except AgentError:
                await self.store.put_doc(self.key, self._kind, str(previous.get("id")), previous, member_ids=member_ids)
                raise

        for key in unmatched:
            try:
                await self.delete_peer(interface_id, key, hold_lock=False)
                matched.add(key)
            except AgentError as exc:
                if str(exc.code or "").upper() == "CLIENT_NOT_FOUND":
                    matched.add(key)
                    continue
                errors.append({"email": key, "id": key, "message": exc.message})

        succeeded = len(matched)
        failed = len(remove_keys) - succeeded

        if succeeded == 0:
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            return {
                "ok": failed == 0,
                "succeeded": 0,
                "failed": failed,
                "errors": errors,
                "ms": elapsed_ms,
            }

        elapsed_ms = int((time.perf_counter() - started) * 1000)
        await self.audit.record(
            "delete",
            f"{self.key}/interface/{interface_id}/peers/batch",
            f"removed={succeeded} failed={failed} ms={elapsed_ms}",
        )
        return {
            "ok": failed == 0,
            "succeeded": succeeded,
            "failed": failed,
            "errors": errors,
            "ms": elapsed_ms,
        }

    async def _live_public_key_for_peer(self, iface: dict[str, Any], peer: dict[str, Any]) -> str:
        name = str(iface.get("name") or "")
        if not name:
            return ""

        live = await self._peer_dump(name)
        address = str(peer.get("address") or "").strip()
        if address:
            want = f"{address}/32"
            for pub, stats in live.items():
                allowed = str(stats.get("allowed_ips") or "")
                parts = [part.strip() for part in allowed.split(",") if part.strip()]
                if want in parts:
                    return pub

        stored_pub = str(peer.get("public_key") or "").strip()
        if stored_pub and stored_pub in live:
            return stored_pub

        return ""

    async def _save_peer_row(self, iface: dict[str, Any], peer: dict[str, Any]) -> None:
        peer_id = str(peer.get("id") or "")
        email = str(peer.get("email") or "")
        for idx, row in enumerate(iface.get("peers", [])):
            if str(row.get("id")) == peer_id or (email and str(row.get("email")) == email):
                iface["peers"][idx] = peer
                await self.store.put_doc(self.key, self._kind, str(iface.get("id")), iface)
                return

    async def _assert_peer_keys_match_live(
        self,
        iface: dict[str, Any],
        peer: dict[str, Any],
        derived: str,
        *,
        retry_apply: bool = False,
    ) -> str:
        live_pub = await self._live_public_key_for_peer(iface, peer)
        if retry_apply and record_is_enabled(peer) and not live_pub:
            try:
                await self._apply_live(iface)
            except AgentError:
                pass
            live_pub = await self._live_public_key_for_peer(iface, peer)

        if record_is_enabled(peer):
            if not live_pub or live_pub != derived:
                raise AgentError(
                    "PEER_KEY_MISMATCH",
                    "Peer private key does not match the live WireGuard public key; rotate the connection link.",
                    409,
                )
        elif live_pub and live_pub != derived:
            raise AgentError(
                "PEER_KEY_MISMATCH",
                "Peer private key does not match the live WireGuard public key; rotate the connection link.",
                409,
            )

        return live_pub

    async def _prepare_peer_config_material(self, iface: dict[str, Any], peer: dict[str, Any]) -> dict[str, Any]:
        """Ensure exported client config matches live WireGuard peer identity."""
        cli = self._cli_bin() or "wg"
        priv = str(peer.get("private_key") or "").strip()
        if not priv:
            raise AgentError("PEER_KEY_MISSING", "Peer private key is missing on the node.", 500)

        derived = await _require_wg_pubkey(cli, priv)
        stored_pub = str(peer.get("public_key") or "").strip()
        changed = False

        if stored_pub != derived:
            peer["public_key"] = derived
            changed = True

        await self._assert_peer_keys_match_live(iface, peer, derived, retry_apply=True)

        if changed:
            await self._save_peer_row(iface, peer)

        return peer

    async def repair_peer_private_key(self, interface_id: int | str, peer_id: str, private_key: str) -> dict[str, Any]:
        """One-time store repair when panel still has the private key matching live wg public key."""
        iface = await self.get_interface(interface_id)
        peer = None
        idx = None
        for i, row in enumerate(iface.get("peers", [])):
            if str(row.get("id")) == peer_id or str(row.get("email")) == peer_id:
                peer = row
                idx = i
                break
        if peer is None or idx is None:
            raise AgentError("CLIENT_NOT_FOUND", f"Peer [{peer_id}] not found", 404)

        cli = self._cli_bin() or "wg"
        candidate = str(private_key or "").strip()
        derived = await _require_wg_pubkey(cli, candidate)

        live_pub = await self._live_public_key_for_peer(iface, peer)
        stored_pub = str(peer.get("public_key") or "").strip()
        expected = live_pub or stored_pub
        if not expected or derived != expected:
            raise AgentError(
                "PEER_KEY_MISMATCH",
                "Private key does not match live peer public key",
                409,
            )

        repaired = deepcopy(peer)
        repaired["private_key"] = candidate
        repaired["public_key"] = derived
        iface["peers"][idx] = repaired
        await self._validate_before_apply(iface)
        await self.store.put_doc(self.key, self._kind, str(iface.get("id")), iface)
        if stored_pub != derived or (live_pub and live_pub != stored_pub):
            try:
                await self._apply_live(iface)
            except AgentError:
                pass
        await self.audit.record("repair", f"{self.key}/peer/{peer_id}/keys")
        return repaired

    async def reset_peer_keys(self, interface_id: int | str, peer_id: str) -> dict[str, Any]:
        """Regenerate key material when store/DB no longer match live wg (keeps id/email/address)."""
        iface = deepcopy(await self.get_interface(interface_id))
        previous = deepcopy(iface)
        peer = None
        idx = None
        for i, row in enumerate(iface.get("peers", [])):
            if str(row.get("id")) == peer_id or str(row.get("email")) == peer_id:
                peer = row
                idx = i
                break
        if peer is None or idx is None:
            raise AgentError("CLIENT_NOT_FOUND", f"Peer [{peer_id}] not found", 404)

        cli = self._cli_bin() or "wg"
        reset = deepcopy(peer)
        reset.pop("private_key", None)
        reset.pop("public_key", None)
        await _materialize_peer_keypair(reset, cli)

        iface["peers"][idx] = reset
        await self._validate_before_apply(iface)
        await self.store.put_doc(self.key, self._kind, str(iface.get("id")), iface)
        try:
            await self._apply_live(iface)
        except AgentError:
            await self.store.put_doc(self.key, self._kind, str(previous.get("id")), previous)
            raise

        # Verify live kernel reflects the regenerated pair for this client slot.
        live_pub = await self._live_public_key_for_peer(iface, reset)
        if live_pub and live_pub != reset.get("public_key"):
            raise AgentError(
                "PEER_KEY_MISMATCH",
                "WireGuard live peer public key did not update after key reset",
                500,
            )

        await self.audit.record("reset_keys", f"{self.key}/peer/{peer_id}")
        return reset

    def _format_client_config(
        self,
        iface: dict[str, Any],
        peer: dict[str, Any],
        endpoint_host: str = "127.0.0.1",
        dns: str = "1.1.1.1",
    ) -> str:
        lines = [
            "[Interface]",
            f"PrivateKey = {peer.get('private_key')}",
            f"Address = {peer.get('address')}/32",
            f"MTU = {self._client_mtu(peer)}",
            f"DNS = {dns}",
            "",
            "[Peer]",
            f"PublicKey = {iface.get('public_key')}",
            f"Endpoint = {endpoint_host}:{iface.get('listen_port')}",
            "AllowedIPs = 0.0.0.0/0",
        ]
        keepalive = _peer_keepalive_seconds(peer)
        if keepalive is not None:
            lines.append(f"PersistentKeepalive = {keepalive}")
        lines.append("")
        return "\n".join(lines)

    async def peer_config_bundle(
        self,
        interface_id: int | str,
        peer_id: str,
        endpoint_host: str = "127.0.0.1",
    ) -> dict[str, str]:
        iface = await self.get_interface(interface_id)
        peer = None
        for row in iface.get("peers", []):
            if str(row.get("id")) == peer_id or str(row.get("email")) == peer_id:
                peer = deepcopy(row)
                break
        if peer is None:
            raise AgentError("CLIENT_NOT_FOUND", f"Peer [{peer_id}] not found", 404)

        peer = await self._prepare_peer_config_material(iface, peer)
        return {
            "config": self._format_client_config(
                iface,
                peer,
                endpoint_host,
                dns=await self._client_dns(iface),
            ),
            "client_public_key": str(peer.get("public_key") or ""),
        }

    async def peer_config(self, interface_id: int | str, peer_id: str, endpoint_host: str = "127.0.0.1") -> str:
        return (await self.peer_config_bundle(interface_id, peer_id, endpoint_host))["config"]

    async def usage_snapshot(self) -> UsageSnapshotModel:
        # Billing compares this reading with the previous core counter.
        # Pending gets only the delta. The accumulated peer total is not the
        # core counter: after reboot it is still gigabytes, so the delta
        # formula would queue that whole history.
        ifaces = await self.list_interfaces()
        dumps = await self._dump_interfaces(ifaces)
        rows: list[InboundUsageModel] = []
        for iface in filter_visible(ifaces, self.key):
            name = str(iface.get("name") or "")
            live = dumps.get(name) or {}
            if not _dump_is_usable(iface, live):
                continue
            clients = []
            for peer in iface.get("peers", []):
                if not record_is_enabled(peer):
                    continue
                stats = live.get(str(peer.get("public_key") or ""))
                if not isinstance(stats, dict):
                    continue
                handshake = int(stats.get("handshake_at") or 0)
                clients.append(
                    ClientUsageModel(
                        id=str(peer.get("id")),
                        email=peer.get("email"),
                        incoming=int(stats.get("incoming") or 0),
                        outgoing=int(stats.get("outgoing") or 0),
                        inbound_id=iface.get("id"),
                        handshake_at=handshake or None,
                    )
                )
            rows.append(
                InboundUsageModel(
                    id=iface.get("id"),
                    tag=str(iface.get("name") or f"wg{iface.get('id')}"),
                    incoming=sum(c.incoming for c in clients),
                    outgoing=sum(c.outgoing for c in clients),
                    clients=clients,
                )
            )
        return UsageSnapshotModel(inbounds=rows)

    async def online_users(self) -> list[str]:
        from agent.support.l2tp_diagnose import live_linked_peer_keys

        ifaces = filter_visible(await self.list_interfaces(), self.key)
        dumps = await gather_independent(
            *(self._peer_dump(str(iface.get("name") or "")) for iface in ifaces)
        )
        companion = await live_linked_peer_keys(self.store)
        online: list[str] = []
        seen: set[str] = set()
        now = time.time()
        for iface, live in zip(ifaces, dumps):
            if not isinstance(live, dict):
                live = {}
            for peer in iface.get("peers") or []:
                if not isinstance(peer, dict) or not record_is_enabled(peer):
                    continue
                peer_id = str(peer.get("id") or "").strip()
                email = str(peer.get("email") or "").strip()
                stats = live.get(str(peer.get("public_key") or "")) or {}
                handshake = int(stats.get("handshake_at") or 0)
                connected = handshake > 0 and (now - handshake) < _ONLINE_HANDSHAKE_SECONDS
                if not connected and peer_id not in companion and email not in companion:
                    continue
                for label in (peer_id, email):
                    if label and label not in seen:
                        seen.add(label)
                        online.append(label)
        return online

    async def online_traffic(self) -> dict[str, dict[str, int]]:
        from agent.support.online_traffic import online_traffic_from_snapshot

        return await online_traffic_from_snapshot(self)

    async def sync_peer_stats(self) -> None:
        ifaces = filter_visible(await self.list_interfaces(), self.key)
        dumps = await gather_independent(
            *(self._peer_dump(str(iface.get("name") or "")) for iface in ifaces)
        )
        for iface, live in zip(ifaces, dumps):
            if not isinstance(live, dict):
                live = {}
            if not live and not iface.get("peers"):
                continue

            # The dump was taken before this lock. Re-read so a peer added or
            # edited in between cannot be overwritten by the stale snapshot.
            async with self._iface_locks.lock(self._iface_lock_key(iface)):
                current = iface
                iface_id = iface.get("id")
                if iface_id is not None:
                    try:
                        current = await self.get_interface(iface_id)
                    except AgentError:
                        current = iface
                if not _dump_is_usable(current, live):
                    continue
                # Counters and online live in the kernel dump. Persisting them
                # rewrites clients.meta for every peer on the stats poll.
                _apply_dump_counters(current, live)
                drift = _peer_kernel_drift(current, live)
                if any(row["action"] != "skip" for row in drift):
                    await self._repair_kernel_peers(current, hold_lock=False)
                elif drift:
                    self._log_peer_recovery(str(current.get("name") or ""), drift, verified=set())

    async def _client_dns(self, iface: dict[str, Any] | None = None) -> str:
        """AdGuard gateway when ads-block is on; otherwise a public resolver."""
        try:
            from agent.adguard import ADS_ENABLED_MARKER

            if ADS_ENABLED_MARKER.is_file():
                if iface:
                    gateway = _interface_gateway_host(iface)
                    if gateway:
                        return gateway
                from agent.dns_leak import preferred_client_dns

                servers = [item for item in await preferred_client_dns() if str(item).strip()]
                if servers:
                    return ", ".join(servers[:2])
        except Exception:
            pass
        return "1.1.1.1"

    def _client_mtu(self, peer: dict[str, Any] | None = None) -> int:
        custom = (peer or {}).get("mtu")
        try:
            if custom is not None and int(custom) > 0:
                return int(custom)
        except (TypeError, ValueError):
            pass
        return _AWG_MTU if self.key == "amnezia" else _WG_MTU

    def _server_mtu(self) -> int:
        return _AWG_MTU if self.key == "amnezia" else _WG_MTU

    def _cli_bin(self) -> str | None:
        if self.key == "amnezia":
            return shutil.which("awg")
        return shutil.which("wg")

    def _quick_bin(self) -> str | None:
        if self.key == "amnezia":
            return shutil.which("awg-quick")
        return shutil.which("wg-quick")

    def _conf_file(self, name: str) -> Path:
        return self._config_dir() / f"{name}.conf"

    async def _dump_interfaces(self, ifaces: list[dict[str, Any]]) -> dict[str, dict[str, dict[str, Any]]]:
        combined = await self._peer_dump_all()
        if combined is not None:
            return combined
        names = [str(iface.get("name") or "") for iface in ifaces]
        dumps = await gather_independent(*(self._peer_dump(name) for name in names))
        found: dict[str, dict[str, dict[str, Any]]] = {}
        for name, live in zip(names, dumps):
            found[name] = live if isinstance(live, dict) else {}
        return found

    async def _peer_dump_all(self) -> dict[str, dict[str, dict[str, Any]]] | None:
        cli = self._cli_bin()
        if not cli:
            return None
        try:
            result = await run([cli, "show", "all", "dump"], timeout=5, check=False)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0:
            return None
        return parse_wg_all_dump(result.stdout or "")

    async def _peer_dump(self, iface_name: str) -> dict[str, dict[str, Any]]:
        if not iface_name:
            return {}
        cli = self._cli_bin()
        if not cli:
            return {}
        try:
            result = await run([cli, "show", iface_name, "dump"], timeout=5, check=False)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return {}
        if result.returncode != 0 or not result.stdout.strip():
            return {}

        peers: dict[str, dict[str, Any]] = {}
        lines = result.stdout.strip().splitlines()
        for line in lines[1:]:
            parts = line.split("\t")
            if len(parts) < 7:
                continue
            public_key = parts[0]
            endpoint = parts[2] if len(parts) > 2 else ""
            allowed_ips = parts[3] if len(parts) > 3 else ""
            try:
                handshake_at = int(parts[4] or 0)
                transfer_rx = int(parts[5] or 0)
                transfer_tx = int(parts[6] or 0)
            except ValueError:
                continue
            peers[public_key] = {
                "incoming": transfer_tx,
                "outgoing": transfer_rx,
                "handshake_at": handshake_at,
                "endpoint": endpoint,
                "allowed_ips": allowed_ips,
                "public_key": public_key,
            }
        return peers

    def _config_dir(self) -> Path:
        if self.key == "amnezia":
            return Path(self.settings.amnezia.config_dir)
        return Path(self.settings.wireguard.config_dir)

    def _interface_lines(self, iface: dict[str, Any]) -> list[str]:
        _ensure_interface_address(iface)
        address = _interface_address_cidr(iface)

        lines = [
            "[Interface]",
            f"Address = {address}",
            f"ListenPort = {iface['listen_port']}",
            f"PrivateKey = {iface['private_key']}",
            f"MTU = {self._server_mtu()}",
        ]
        obf = iface.get("obfuscation") or {}
        for key in ("Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4"):
            if obf.get(key) is not None:
                lines.append(f"{key} = {obf[key]}")

        # Re-apply policy routing whenever wg-quick brings the interface up (survives reboot).
        from agent.support.peer_egress import apply_script_path

        script = apply_script_path(self.settings.data_dir)
        background_guard = '[ "${NETINJA_DEFER_WG_POSTUP:-0}" = 1 ] ||'
        lines.append(f"PostUp = {background_guard} {script.as_posix()} >/dev/null 2>&1 || true")
        from agent.support.bandwidth import apply_script_path as bandwidth_apply_script

        lines.append(f"PostUp = {background_guard} {bandwidth_apply_script(self.settings.data_dir).as_posix()} %i >/dev/null 2>&1 || true")
        lines.append("")
        return lines

    def _render_conf(self, iface: dict[str, Any]) -> str:
        lines = self._interface_lines(iface)
        for peer in _enabled_peers_sorted_by_ip(iface):
            lines.extend(_peer_lines_for_conf(peer))
        return "\n".join(lines)

    async def _validate_before_apply(self, iface: dict[str, Any]) -> str:
        """Return wg-quick strip stdout for this interface, or "" when wg-quick is absent."""
        _repair_reserved_peer_addresses(iface)
        validate_wg_iface(iface)
        quick = self._quick_bin()
        if not quick:
            return ""
        conf_text = self._render_conf(iface)
        return await validate_wg_conf_stripped(
            conf_text,
            quick_bin=quick,
            config_dir=self._config_dir(),
        )

    async def _interface_is_up(self, name: str) -> bool:
        cli = self._cli_bin()
        if not cli or not name:
            return False
        result = await run([cli, "show", name], check=False, timeout=5)
        return result.returncode == 0

    async def _coalesce_apply_snapshot(
        self,
        iface: dict[str, Any],
        stripped: str | None,
    ) -> tuple[dict[str, Any], str | None]:
        """Apply the interface currently in the store when a newer write landed first."""
        iface_id = iface.get("id")
        if iface_id is None:
            return iface, stripped
        try:
            stored = await self.get_interface(iface_id)
        except AgentError:
            return iface, stripped
        if _iface_apply_token(stored) == _iface_apply_token(iface):
            return iface, stripped
        log.info("wireguard apply coalesced iface=%s", stored.get("name"))
        return stored, await self._validate_before_apply(stored)

    async def _repair_kernel_peers(self, iface: dict[str, Any], *, hold_lock: bool = True) -> bool:
        """
        Reinstall only peers whose live AllowedIPs or presence disagree with the store.

        ``wg syncconf`` skips a peer once `wg show` lists the same key, so a stale
        AllowedIP set survives and the handshake still completes. Removing and
        adding that peer rebuilds its cryptokey route. Healthy peers are not touched.
        """
        if hold_lock:
            async with self._iface_locks.lock(self._iface_lock_key(iface)):
                return await self._repair_kernel_peers(iface, hold_lock=False)

        iface_id = iface.get("id")
        if iface_id is not None:
            try:
                iface = await self.get_interface(iface_id)
            except AgentError:
                return True
        name = str(iface.get("name") or "")
        if not name or not self._cli_bin():
            return True
        dump = await self._peer_dump(name)
        if not _dump_is_usable(iface, dump):
            return False

        drift = _peer_kernel_drift(iface, dump)
        actionable = [row for row in drift if row["action"] != "skip"]
        self._log_peer_recovery(name, [row for row in drift if row["action"] == "skip"], verified=set())
        if not actionable:
            return True

        psk_files: list[Path] = []
        try:
            await self._wg_set_chunked(
                name,
                [
                    ["peer", row["public_key"], "remove"]
                    for row in actionable
                    if row["action"] in {"remove", "reinstall"}
                ],
                per_peer=True,
            )
            await self._wg_set_chunked(
                name,
                [
                    self._peer_add_argv(row["peer"], row["public_key"], psk_files)
                    for row in actionable
                    if row["action"] in {"add", "reinstall"}
                ],
                per_peer=True,
            )
        finally:
            for path in psk_files:
                path.unlink(missing_ok=True)

        verify = await self._peer_dump(name)
        if not _dump_is_usable(iface, verify):
            note = (name, "", "unverified")
            if note not in self._repair_noted:
                self._repair_noted.add(note)
                log.warning("peer recovery iface=%s result=unverified verify=unverified", name)
            return False
        self._repair_noted.discard((name, "", "unverified"))
        still = {
            row["public_key"]
            for row in _peer_kernel_drift(iface, verify)
            if row["action"] != "skip"
        }
        self._log_peer_recovery(name, actionable, verified=still)
        return not still

    def _log_peer_recovery(
        self,
        iface_name: str,
        rows: list[dict[str, Any]],
        *,
        verified: set[str],
    ) -> None:
        log_peer_recovery(iface_name, rows, verified=verified, noted=self._repair_noted)

    def _peer_add_argv(self, peer: dict[str, Any], public_key: str, psk_files: list[Path]) -> list[str]:
        allowed = str(peer.get("allowed_ips") or "").strip()
        argv = [
            "peer",
            public_key,
            "allowed-ips",
            allowed,
            "persistent-keepalive",
            str(_peer_keepalive_seconds(peer) or 0),
        ]
        psk = str(peer.get("preshared_key") or "").strip()
        if not psk:
            return argv
        self._config_dir().mkdir(parents=True, exist_ok=True)
        handle = tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix=".psk.",
            suffix=".key",
            dir=self._config_dir(),
            delete=False,
        )
        try:
            handle.write(psk + "\n")
        finally:
            handle.close()
        path = Path(handle.name)
        try:
            path.chmod(0o600)
        except OSError:
            pass
        psk_files.append(path)
        argv.extend(["preshared-key", str(path)])
        return argv

    async def _wg_set_chunked(
        self,
        iface_name: str,
        groups: list[list[str]],
        *,
        per_peer: bool = False,
    ) -> bool:
        groups = [group for group in groups if group]
        if not groups:
            return True
        cli = self._cli_bin()
        if not cli:
            return False
        ok = True
        step = 64

        async def once(args: list[list[str]]) -> bool:
            flat: list[str] = []
            for group in args:
                flat.extend(group)
            result = await run([cli, "set", iface_name, *flat], check=False, timeout=20)
            return result.returncode == 0

        for offset in range(0, len(groups), step):
            chunk = groups[offset : offset + step]
            if await once(chunk):
                continue
            if not per_peer:
                ok = False
                continue
            for group in chunk:
                if not await once([group]):
                    ok = False
        return ok

    async def _remove_live_peer(self, iface_name: str, public_key: str) -> bool:
        cli = self._cli_bin()
        if not cli or not iface_name or not public_key:
            return False
        result = await run([cli, "set", iface_name, "peer", public_key, "remove"], check=False, timeout=10)
        return result.returncode == 0

    async def _add_live_peer(self, iface_name: str, peer: dict[str, Any]) -> bool:
        cli = self._cli_bin()
        pub = str(peer.get("public_key") or "").strip()
        allowed = str(peer.get("allowed_ips") or "").strip()
        if not cli or not iface_name or not pub or not allowed:
            return False

        args = [
            cli,
            "set",
            iface_name,
            "peer",
            pub,
            "allowed-ips",
            allowed,
            "persistent-keepalive",
            str(_peer_keepalive_seconds(peer) or 0),
        ]
        psk = str(peer.get("preshared_key") or "").strip()
        if psk:
            args.extend(["preshared-key", psk])

        result = await run(args, check=False, timeout=10)
        return result.returncode == 0

    def _sync_conf(self, iface: dict[str, Any]) -> None:
        """Write the interface file. SaveConfig stays off.

        wg-quick only copies kernel state back to the file on ``down`` when
        SaveConfig is true, and that copy can drop peers that were not yet in
        the kernel. The file written here is the persistent source, and it is
        replaced atomically before any shutdown.
        """
        from agent.support.aiofs import atomic_write_sync

        self._config_dir().mkdir(parents=True, exist_ok=True)
        text = self._render_conf(iface)
        if not text.endswith("\n"):
            text += "\n"
        atomic_write_sync(self._conf_file(iface["name"]), text, mode=0o600)
        enabled = sum(
            1
            for peer in (iface.get("peers") or [])
            if isinstance(peer, dict) and record_is_enabled(peer)
        )
        log.info(
            "wireguard persistent configuration updated core=%s interface=%s peers=%s operation_id=%s",
            self.key,
            iface.get("name"),
            enabled,
            RuntimeTrace.request_id() or "-",
        )

    def _iface_lock_key(self, iface: dict[str, Any]) -> str:
        return str(iface.get("name") or iface.get("id") or "")

    async def _bring_up(
        self,
        iface: dict[str, Any],
        *,
        already_valid: bool = False,
        drop_keys: list[str] | None = None,
        sync_egress: bool = True,
        hold_lock: bool = True,
    ) -> dict[str, Any]:
        if hold_lock:
            async with self._iface_locks.lock(self._iface_lock_key(iface)):
                return await self._bring_up(
                    iface,
                    already_valid=already_valid,
                    drop_keys=drop_keys,
                    sync_egress=sync_egress,
                    hold_lock=False,
                )
        if not already_valid:
            await self._validate_before_apply(iface)
        self._sync_conf(iface)
        quick = self._quick_bin()
        name = iface["name"]
        conf = str(self._conf_file(name))
        if not quick:
            return {"name": name, "ok": False, "message": "wg-quick not found"}
        from agent.support.bandwidth import get_manager
        from agent.support.egress_tasks import get_scheduler

        # The persisted hooks remain available to systemd/manual wg-quick.
        # API-driven bringup enqueues these same jobs after a successful up.
        kwargs = {}
        if sync_egress and get_scheduler() is not None and get_manager() is not None:
            kwargs["env"] = {**os.environ, "NETINJA_DEFER_WG_POSTUP": "1"}
        try:
            down = await run_exit([quick, "down", conf], check=False, timeout=45)
            up = await run_exit([quick, "up", conf], check=False, timeout=120, **kwargs)
        except subprocess.TimeoutExpired:
            detail = f"{Path(quick).name} timed out while bringing {name} up"
            return {"name": name, "ok": False, "timed_out": True, "message": detail, "error": detail}
        result = {
            "name": name,
            "ok": up.returncode == 0,
            "stderr": (up.stderr or down.stderr or "").strip(),
        }
        if not result["ok"] and not result["stderr"]:
            result["error"] = "wg-quick up failed"
        if result["ok"] and sync_egress:
            await self._sync_peer_egress(drop_keys=drop_keys)
        return result

    async def _bring_down(
        self,
        iface: dict[str, Any],
        *,
        sync_egress: bool = True,
        hold_lock: bool = True,
    ) -> dict[str, Any]:
        if hold_lock:
            async with self._iface_locks.lock(self._iface_lock_key(iface)):
                return await self._bring_down(iface, sync_egress=sync_egress, hold_lock=False)
        if sync_egress:
            remaining = [
                row
                for row in await self.list_interfaces()
                if str(row.get("id")) != str(iface.get("id"))
            ]
            await self._sync_peer_egress(remaining)
        quick = self._quick_bin()
        name = iface["name"]
        if not quick:
            return {"name": name, "ok": False, "message": "wg-quick not found"}
        try:
            result = await run_exit([quick, "down", str(self._conf_file(name))], check=False, timeout=45)
        except subprocess.TimeoutExpired:
            detail = f"{Path(quick).name} down timed out"
            return {"name": name, "ok": False, "timed_out": True, "stderr": detail, "error": detail}
        ok = result.returncode == 0
        stderr = (result.stderr or "").strip()
        # wg-quick down is non-zero when the interface is already gone. That is
        # a finished stop, not a failure that should block a following start.
        if not ok and _wg_quick_already_down(stderr):
            ok = True
            stderr = ""
        return {"name": name, "ok": ok, "stderr": stderr, "error": None if ok else (stderr or "wg-quick down failed")}

    @staticmethod
    def _single_peer_delta(
        before: dict[str, Any], after: dict[str, Any], member_ids: set[str] | None,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None] | None:
        if member_ids is None or len(member_ids) != 1:
            return None

        def selected(peer: dict[str, Any]) -> bool:
            return str(peer.get("node_id") or peer.get("id") or "") in member_ids

        before_peers = before.get("peers") or []
        after_peers = after.get("peers") or []
        if [peer for peer in before_peers if not selected(peer)] != [
            peer for peer in after_peers if not selected(peer)
        ]:
            return None
        old = next((peer for peer in before_peers if selected(peer)), None)
        new = next((peer for peer in after_peers if selected(peer)), None)

        if old is not None and new is not None:
            if old.get("public_key") != new.get("public_key") or old.get("address") != new.get("address"):
                return None
            if record_is_enabled(old) == record_is_enabled(new):
                return None
        return old, new

    async def _apply_single_peer_delta(
        self, name: str, delta: tuple[dict[str, Any] | None, dict[str, Any] | None],
    ) -> bool:
        old, new = delta
        if new is not None and record_is_enabled(new):
            public_key = str(new.get("public_key") or "").strip()
            if not public_key or not str(new.get("allowed_ips") or "").strip():
                return False
            psk_files: list[Path] = []
            try:
                return await self._wg_set_chunked(name, [self._peer_add_argv(new, public_key, psk_files)])
            finally:
                for path in psk_files:
                    path.unlink(missing_ok=True)
        if old is not None and str(old.get("public_key") or "").strip():
            return await self._remove_live_peer(name, str(old["public_key"]))
        return False

    async def _apply_live(
        self,
        iface: dict[str, Any],
        *,
        force_bring_up: bool = False,
        stripped: str | None = None,
        drop_keys: list[str] | None = None,
        sync_egress: bool = True,
        hold_lock: bool = True,
        peer_delta: tuple[dict[str, Any] | None, dict[str, Any] | None] | None = None,
    ) -> None:
        if hold_lock:
            async with self._iface_locks.lock(self._iface_lock_key(iface)):
                await self._apply_live(
                    iface,
                    force_bring_up=force_bring_up,
                    stripped=stripped,
                    drop_keys=drop_keys,
                    sync_egress=sync_egress,
                    hold_lock=False,
                    peer_delta=peer_delta,
                )
            return
        requested = iface
        iface, stripped = await self._coalesce_apply_snapshot(iface, stripped)
        if iface is not requested:
            peer_delta = None
        if stripped is None:
            stripped = await self._validate_before_apply(iface)

        cli = self._cli_bin()
        quick = self._quick_bin()
        name = iface["name"]
        conf_path = self._conf_file(name)
        backup = await asyncio.to_thread(_read_text_if_present, conf_path)

        if not cli or not quick:
            self._sync_conf(iface)
            if sync_egress:
                await self._sync_peer_egress(drop_keys=drop_keys)
            return

        if force_bring_up:
            try:
                # Rewrite the file before down so an old SaveConfig = true cannot
                # replace it with the kernel dump.
                self._sync_conf(iface)
                if await self._interface_is_up(name):
                    down = await self._bring_down(iface, hold_lock=False)
                    if not down.get("ok"):
                        detail = (down.get("stderr") or "wg-quick down failed").strip()
                        raise AgentError("VALIDATION_ERROR", f"WireGuard interface recycle failed: {detail}")
                up = await self._bring_up(
                    iface,
                    already_valid=True,
                    drop_keys=drop_keys,
                    sync_egress=sync_egress,
                    hold_lock=False,
                )
                if not up.get("ok"):
                    detail = (up.get("stderr") or up.get("message") or "wg-quick up failed").strip()
                    raise AgentError("VALIDATION_ERROR", f"WireGuard interface recycle failed: {detail}")
            except AgentError:
                if backup is not None:
                    conf_path.write_text(backup, encoding="utf-8")
                else:
                    conf_path.unlink(missing_ok=True)
                raise
            return

        if not await self._interface_is_up(name):
            try:
                self._sync_conf(iface)
                up = await self._bring_up(
                    iface,
                    already_valid=True,
                    drop_keys=drop_keys,
                    sync_egress=sync_egress,
                    hold_lock=False,
                )
                if not up.get("ok"):
                    detail = (up.get("stderr") or up.get("message") or "wg-quick up failed").strip()
                    raise AgentError("VALIDATION_ERROR", f"WireGuard interface start failed: {detail}")
                if not await self._repair_kernel_peers(iface, hold_lock=False):
                    raise AgentError(
                        "VALIDATION_ERROR",
                        f"WireGuard peer was stored but is not present on {name}",
                    )
            except AgentError:
                if backup is not None:
                    conf_path.write_text(backup, encoding="utf-8")
                else:
                    conf_path.unlink(missing_ok=True)
                raise
            log.info(
                "wireguard runtime update confirmed core=%s interface=%s operation_id=%s",
                self.key,
                name,
                RuntimeTrace.request_id() or "-",
            )
            return

        try:
            await asyncio.to_thread(self._sync_conf, iface)
            if peer_delta is not None and await self._apply_single_peer_delta(name, peer_delta):
                if sync_egress:
                    await self._sync_peer_egress(drop_keys=drop_keys)
                return
            # Same render validate_wg_conf_stripped already checked. A second
            # wg-quick strip of the file just written would repeat that work.
            if not (stripped or "").strip():
                raise AgentError("VALIDATION_ERROR", "WireGuard live apply rejected: wg-quick strip failed")
            sync = await _apply_wg_syncconf(cli, name, stripped, directory=conf_path.parent)
            if sync.returncode != 0:
                detail = (sync.stderr or sync.stdout or "wg syncconf failed").strip()
                raise AgentError("VALIDATION_ERROR", f"WireGuard live apply rejected: {detail}")
            log.info(
                "wireguard runtime update confirmed core=%s interface=%s operation_id=%s",
                self.key,
                name,
                RuntimeTrace.request_id() or "-",
            )
            if not await self._repair_kernel_peers(iface, hold_lock=False):
                missing = _unapplied_peer_keys(iface, await self._peer_dump(name))
                shown = ", ".join(key[:8] for key in missing) or "allowed-ips drift"
                raise AgentError(
                    "VALIDATION_ERROR",
                    f"WireGuard live apply did not install peer keys: {shown}",
                )
            if sync_egress:
                await self._sync_peer_egress(drop_keys=drop_keys)
        except AgentError:
            if backup is not None:
                conf_path.write_text(backup, encoding="utf-8")
            else:
                conf_path.unlink(missing_ok=True)
            raise

    async def _sync_peer_egress(
        self,
        interfaces: list[dict[str, Any]] | None = None,
        *,
        drop_keys: list[str] | None = None,
    ) -> None:
        # Policy routing is desired state. The peer is already on the interface.
        from agent.support.egress_tasks import schedule_egress

        only_ids = None
        if interfaces is not None:
            only_ids = {str(row.get("id")) for row in interfaces if isinstance(row, dict)}
        scheduled = schedule_egress(self.key, only_ids=only_ids, drop_keys=drop_keys)
        if scheduled is None:
            try:
                await self._apply_peer_egress(interfaces, drop_keys=drop_keys)
            except Exception:
                from agent.logutil import get_logger

                get_logger("wireguard").exception("peer egress reconcile failed core=%s", self.key)
        await self._sync_bandwidth()

    async def _apply_peer_egress(
        self,
        interfaces: list[dict[str, Any]] | None = None,
        *,
        drop_keys: list[str] | None = None,
    ) -> None:
        from agent.support.peer_egress import reconcile_core_egress

        rows = interfaces if interfaces is not None else await self.list_interfaces()
        report = await reconcile_core_egress(
            self.store,
            self.key,
            rows,
            data_dir=self.settings.data_dir,
        )
        await self._sync_linked_l2tp(drop_keys=drop_keys)
        return report

    async def _sync_bandwidth(self, *client_ids: str) -> None:
        # Traffic control is desired-state work. The request must not wait for it.
        from agent.support.bandwidth import schedule_bandwidth

        schedule_bandwidth(*client_ids, core=self.key, action="update" if client_ids else "reconcile")

    async def _sync_linked_l2tp(self, drop_keys: list[str] | None = None) -> None:
        try:
            from agent.drivers.l2tp import L2tpDriver

            await L2tpDriver(self.settings, self.audit, self.store).reconcile_runtime(drop_keys=drop_keys)
        except Exception:
            log.exception("linked l2tp companion reconcile failed")
            raise
