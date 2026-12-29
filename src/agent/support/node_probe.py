"""Connectivity probes for region server nodes (exit interface / Xray outbound)."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import shutil
import socket
import subprocess
import time
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Callable
from urllib.parse import urlparse

from agent.asyncutil import bounded_gather, gather_independent, maybe_await
from agent.errors import AgentError
from agent.support.host_interfaces import list_host_interfaces
from agent.support.process import execute

Runner = Callable[..., Any]

# IP-literal targets ONLY. Hostname probes + ads-block/resolvectl on exit ifaces
# can hang getaddrinfo longer than the panel HTTP timeout, which surfaces as
# "اتصال شبکه به Agent برقرار نشد" for that region node.
#
# Many distinct IPs let parallel node probes install non-conflicting /32 routes.
# Any HTTP status (incl. 301/302) proves egress — redirects are success, not failure.
PROBE_URLS: tuple[str, ...] = (
    'http://1.1.1.1/cdn-cgi/trace',
    'http://1.0.0.1/cdn-cgi/trace',
)
# Back-compat for tests / imports that still reference PROBE_TARGETS.
PROBE_TARGETS: tuple[tuple[str, frozenset[int]], ...] = tuple(
    (url, frozenset(range(100, 600))) for url in PROBE_URLS
)
PROBE_TIMEOUT = 4
CONNECT_TIMEOUT = 3
MAX_PROBE_ATTEMPTS = 3
MAX_PROBE_WORKERS = 12
BIND_ERROR_CODES = frozenset({45, 55})
# Mullvad/WG exits: host curl can flake on Table=off while the tunnel still carries peers.
# A recent handshake means the interface is online for panel health.
HANDSHAKE_ONLINE_MAX_AGE = 180

# Panel ping prefers the WireGuard/Mullvad peer (relay) IP: ping -I <iface> <relay>.
# Fallback only when the iface has no endpoint (non-WG exits).
PING_FALLBACK_TARGET = '8.8.8.8'
PING_WAIT_SECONDS = 2

# Small Cloudflare download used to rank Mullvad relays by real egress throughput.
# Bind by WireGuard interface NAME — never by tunnel IP (shared across exits).
SPEED_TEST_URL = 'https://speed.cloudflare.com/__down?bytes=2000000'
SPEED_CONNECT_TIMEOUT = 4
SPEED_MAX_TIME = 12

# Mullvad exits use Table=off: peer traffic works via policy routing, but host
# curl --interface needs a temporary /32 via that device. Lock per destination so
# parallel probes can proceed on distinct IPs without thrashing the same route.
_probe_route_locks: dict[str, asyncio.Lock] = {}


def _route_lock_for(dest: str) -> asyncio.Lock:
    key = str(dest or '').strip() or '*'
    lock = _probe_route_locks.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _probe_route_locks[key] = lock
    return lock


def _rotated_probe_urls(start_index: int = 0, *, limit: int | None = None) -> list[str]:
    urls = list(PROBE_URLS)
    if not urls:
        return []
    offset = int(start_index or 0) % len(urls)
    rotated = urls[offset:] + urls[:offset] if offset > 0 else urls
    if limit is None or limit <= 0:
        return rotated
    return rotated[:limit]


def _rotated_probe_targets(start_index: int = 0) -> list[tuple[str, frozenset[int]]]:
    """Legacy helper kept for tests — prefer _rotated_probe_urls."""
    return [(url, frozenset(range(100, 600))) for url in _rotated_probe_urls(start_index)]


def _http_code_means_egress(http_code: int) -> bool:
    """Any real HTTP status means the packet left via the bound interface."""
    return 100 <= int(http_code or 0) < 600


async def _wg_latest_handshake(iface: str, *, runner: Runner | None = None) -> int | None:
    name = str(iface or '').strip()
    if not name or _looks_like_ip(name) or not shutil.which('wg'):
        return None
    try:
        result = await execute(runner, ['wg', 'show', name, 'latest-handshakes'], check=False, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    raw_code = getattr(result, 'returncode', 1)
    if int(0 if raw_code is None else raw_code) != 0:
        return None
    newest = 0
    for line in (getattr(result, 'stdout', '') or '').splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        try:
            ts = int(parts[-1])
        except ValueError:
            continue
        newest = max(newest, ts)
    return newest or None


async def _wg_has_recent_handshake(
    iface: str,
    *,
    runner: Runner | None = None,
    max_age: int = HANDSHAKE_ONLINE_MAX_AGE,
) -> bool:
    handshake = await _wg_latest_handshake(iface, runner=runner)
    if not handshake or int(handshake) <= 0:
        return False
    age = max(0, int(time.time()) - int(handshake))
    return age <= max(1, int(max_age))


_PING_TIME_RE = re.compile(
    r'(?:time|rtt)[=<>]\s*([0-9]+(?:\.[0-9]+)?)\s*ms',
    re.IGNORECASE,
)


def _parse_wg_endpoint(raw: str) -> tuple[str, int] | None:
    text = str(raw or '').strip()
    if not text or text in {'(none)', 'none'}:
        return None
    if text.startswith('['):
        if ']:' not in text:
            return None
        host, port_text = text[1:].rsplit(']:', 1)
    else:
        if text.count(':') != 1:
            if text.count(':') > 1:
                return None
            return None
        host, port_text = text.rsplit(':', 1)
    host = host.strip()
    try:
        port = int(port_text.strip())
    except ValueError:
        return None
    if not host or port <= 0 or port > 65535:
        return None
    return host, port


async def _wg_relay_ipv4(iface: str | None, *, runner: Runner | None = None) -> str | None:
    """Peer/relay IPv4 from ``wg show <iface> endpoints``."""
    name = str(iface or '').strip()
    if not name or _looks_like_ip(name) or not shutil.which('wg'):
        return None
    try:
        result = await execute(runner, ['wg', 'show', name, 'endpoints'], check=False, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    raw_code = getattr(result, 'returncode', 1)
    if int(0 if raw_code is None else raw_code) != 0:
        return None
    for line in (getattr(result, 'stdout', '') or '').splitlines():
        parts = line.split()
        if not parts:
            continue
        parsed = _parse_wg_endpoint(parts[-1])
        if parsed is None:
            continue
        host, _port = parsed
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            continue
        if isinstance(ip, ipaddress.IPv4Address):
            return str(ip)
    return None


def _parse_ping_ms(body: str) -> int | None:
    match = _PING_TIME_RE.search(body or '')
    if not match:
        return None
    try:
        return max(1, int(round(float(match.group(1)))))
    except ValueError:
        return None


async def _run_ping_ms(
    dest: str,
    *,
    interface: str | None = None,
    runner: Runner | None = None,
    via_iface_route: bool = False,
) -> int | None:
    if not dest or not shutil.which('ping'):
        return None
    cmd = ['ping', '-4', '-n', '-c', '1', '-W', str(PING_WAIT_SECONDS)]
    bind = str(interface or '').strip()
    if bind:
        cmd.extend(['-I', bind])
    cmd.append(dest)

    try:
        if via_iface_route and bind and not _looks_like_ip(bind):
            async with _host_routes_for_iface(bind, [dest], runner=runner):
                result = await execute(runner, cmd, check=False, timeout=PING_WAIT_SECONDS + 2)
        else:
            result = await execute(runner, cmd, check=False, timeout=PING_WAIT_SECONDS + 2)
    except (OSError, subprocess.TimeoutExpired):
        return None

    body = f"{getattr(result, 'stdout', '') or ''}\n{getattr(result, 'stderr', '') or ''}"
    return _parse_ping_ms(body)


async def _iface_ping_ms(
    interface: str | None,
    *,
    runner: Runner | None = None,
    target: str | None = None,
) -> int | None:
    """Panel ping: ``ping -I <iface> <relay-ip>`` (prefer WG peer endpoint).

    Relay IP is reached via WAN — do not install a Table=off /32 via the WG iface
    (that would try to reach the peer through the tunnel). Fallback ``8.8.8.8``
    still uses a temp host route so ICMP egresses through the exit iface.
    """
    bind = await _resolve_curl_bind(interface, runner=runner)
    if not bind:
        return None

    explicit = str(target or '').strip()
    relay = explicit or await _wg_relay_ipv4(bind if not _looks_like_ip(bind) else str(interface or ''), runner=runner)

    if relay:
        # Best path: ping the node's own Mullvad/WG relay.
        latency = await _run_ping_ms(relay, interface=bind, runner=runner, via_iface_route=False)
        if latency is not None:
            return latency
        # Some hosts reject -I on WG for endpoint probes — plain ping to relay.
        latency = await _run_ping_ms(relay, interface=None, runner=runner, via_iface_route=False)
        if latency is not None:
            return latency

    # Non-WG / missing endpoint: egress ping through the iface to a public IP.
    return await _run_ping_ms(
        PING_FALLBACK_TARGET,
        interface=bind,
        runner=runner,
        via_iface_route=True,
    )


async def _handshake_online_result(
    iface: str,
    *,
    runner: Runner | None = None,
    latency_ms: int | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        'ok': True,
        'message': 'tunnel online (handshake)',
        'interface': iface,
        'via': 'handshake',
    }
    ping_ms = latency_ms if latency_ms is not None else await _iface_ping_ms(iface, runner=runner)
    if ping_ms is not None:
        result['latency_ms'] = ping_ms
        result['message'] = 'tunnel online (handshake)'
    return result


def _url_host(url: str) -> str | None:
    try:
        host = urlparse(str(url or '')).hostname
    except ValueError:
        return None
    text = str(host or '').strip()
    return text or None


async def _resolve_ipv4_hosts(hosts: list[str]) -> list[str]:
    loop = asyncio.get_running_loop()
    ordered = [str(host or '').strip() for host in hosts if str(host or '').strip()]

    async def lookup(text: str) -> list[str]:
        try:
            ip = str(ipaddress.ip_address(text))
        except ValueError:
            ip = ''
        if ip:
            return [] if ':' in ip else [ip]
        try:
            infos = await loop.getaddrinfo(text, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
        except OSError:
            return []
        found: list[str] = []
        for info in infos:
            addr = str(info[4][0] if info and info[4] else '').strip()
            if addr:
                found.append(addr)
        return found

    parts = await gather_independent(*(lookup(text) for text in ordered), return_exceptions=True)
    resolved: list[str] = []
    seen: set[str] = set()
    for part in parts:
        if not isinstance(part, list):
            continue
        for addr in part:
            if addr not in seen:
                seen.add(addr)
                resolved.append(addr)
    return resolved


async def _ip_route_replace_dev(
    dest: str,
    iface: str,
    *,
    runner: Runner | None = None,
    src: str | None = None,
) -> bool:
    cmd = ['ip', 'route', 'replace', f'{dest}/32', 'dev', iface]
    source = str(src or '').strip()
    if source and _looks_like_ip(source):
        cmd.extend(['src', source])
    result = await execute(runner, cmd, check=False, timeout=5)
    code = getattr(result, 'returncode', 1)
    return int(0 if code is None else code) == 0


async def _ip_route_del_dev(dest: str, iface: str, *, runner: Runner | None = None) -> None:
    await execute(
        runner,
        ['ip', 'route', 'del', f'{dest}/32', 'dev', iface],
        check=False,
        timeout=5,
    )


def _curl_interface_arg(bind: str | None) -> str | None:
    """Return curl --interface value. Keep bare names for older curl compatibility."""
    text = str(bind or '').strip()
    return text or None


def _default_gateway_on_dev(route_text: str, dev: str) -> str | None:
    """Gateway of an IPv4 default route that already egresses ``dev``."""
    iface = str(dev or '').strip()
    if not iface:
        return None
    for line in str(route_text or '').splitlines():
        if not line.startswith('default'):
            continue
        parts = line.split()
        found_dev = ''
        gateway = ''
        for index, token in enumerate(parts):
            if token == 'dev' and index + 1 < len(parts):
                found_dev = parts[index + 1]
            elif token == 'via' and index + 1 < len(parts):
                gateway = parts[index + 1]
        if found_dev == iface and _looks_like_ip(gateway):
            return gateway
    return None


async def _ipv4_default_gateway(dev: str, *, runner: Runner | None = None) -> str | None:
    if not shutil.which('ip'):
        return None
    result = await execute(
        runner,
        ['ip', '-4', 'route', 'show', 'default'],
        check=False,
        timeout=5,
    )
    return _default_gateway_on_dev(str(getattr(result, 'stdout', '') or ''), dev)


@asynccontextmanager
async def _host_routes_for_iface(
    iface: str | None,
    destinations: list[str],
    *,
    runner: Runner | None = None,
) -> AsyncIterator[None]:
    """Install temporary /32 routes so curl --interface works with Table=off WG.

    A normal NIC that already has ``default via <gw> dev <iface>`` must not get a
    gateway-less /32: that route blackholes the probe and the panel marks the node down.
    """
    bind = str(iface or '').strip()
    if not bind or _looks_like_ip(bind) or not shutil.which('ip'):
        yield
        return

    if await _ipv4_default_gateway(bind, runner=runner):
        yield
        return

    hosts = await maybe_await(_resolve_ipv4_hosts(destinations))
    if not hosts:
        yield
        return

    ordered = sorted(set(hosts))
    locks = [_route_lock_for(dest) for dest in ordered]
    for lock in locks:
        await lock.acquire()
    installed: list[str] = []
    src = next(iter(sorted(await _interface_addresses(bind, runner=runner))), None)
    try:
        for dest in ordered:
            try:
                if await _ip_route_replace_dev(dest, bind, runner=runner, src=src):
                    installed.append(dest)
            except Exception:
                continue
        yield
    finally:
        for dest in installed:
            try:
                await _ip_route_del_dev(dest, bind, runner=runner)
            except Exception:
                pass
        for lock in reversed(locks):
            lock.release()


async def _interface_row(name: str, *, runner: Runner | None = None) -> dict[str, Any] | None:
    target = str(name or '').strip()
    if not target:
        return None
    for row in await maybe_await(list_host_interfaces(runner=runner)):
        if str(row.get('name') or '').strip() == target:
            return row
    return None


async def _interface_addresses(name: str, *, runner: Runner | None = None) -> set[str]:
    row = await _interface_row(name, runner=runner)
    if row is None:
        return set()

    addresses: set[str] = set()
    for item in row.get('addresses') or []:
        text = str(item or '').strip()
        if not text:
            continue
        if '/' in text:
            try:
                addresses.add(str(ipaddress.ip_interface(text).ip))
            except ValueError:
                addresses.add(text.split('/', 1)[0])
        else:
            addresses.add(text)

    return addresses


async def _resolve_curl_bind(target: str | None, *, runner: Runner | None = None) -> str | None:
    bind = str(target or '').strip()
    if not bind:
        return None

    try:
        ipaddress.ip_address(bind)
        return bind
    except ValueError:
        pass

    row = await _interface_row(bind, runner=runner)
    if row is None:
        return bind

    if row.get('is_up') is False:
        return bind

    return bind


async def _bind_targets_equivalent(left: str | None, right: str | None, *, runner: Runner | None = None) -> bool:
    a = str(left or '').strip()
    b = str(right or '').strip()
    if not a or not b:
        return False
    if a == b:
        return True

    try:
        a_ip = str(ipaddress.ip_address(a))
    except ValueError:
        a_ip = None

    try:
        b_ip = str(ipaddress.ip_address(b))
    except ValueError:
        b_ip = None

    if a_ip and b_ip:
        return a_ip == b_ip

    if a_ip and await _interface_addresses(b, runner=runner) == {a_ip}:
        return True

    if b_ip and await _interface_addresses(a, runner=runner) == {b_ip}:
        return True

    return False


def _parse_curl_write_out(body: str) -> tuple[int, int | None]:
    parts = (body or '').strip().split()
    if not parts:
        return 0, None

    try:
        http_code = int(parts[0])
    except ValueError:
        http_code = 0

    latency_ms: int | None = None
    if len(parts) >= 2:
        try:
            latency_ms = max(1, int(round(float(parts[1]) * 1000)))
        except ValueError:
            latency_ms = None

    return http_code, latency_ms


async def _curl_probe(
    *,
    interface: str | None = None,
    runner: Runner | None = None,
    start_index: int = 0,
) -> tuple[bool, str, int | None]:
    if not shutil.which('curl'):
        return False, 'curl is not installed on the agent', None

    bind = await _resolve_curl_bind(interface, runner=runner)
    errors: list[str] = []
    per_try_timeout = PROBE_TIMEOUT + CONNECT_TIMEOUT + 2
    urls = _rotated_probe_urls(start_index, limit=MAX_PROBE_ATTEMPTS)

    # Install one /32 at a time so parallel probes on different IPs can overlap.
    for url in urls:
        host = _url_host(url)
        async with _host_routes_for_iface(bind, [host] if host else [], runner=runner):
            cmd = [
                'curl',
                '-4',
                '--connect-timeout',
                str(CONNECT_TIMEOUT),
                '--max-time',
                str(PROBE_TIMEOUT),
                '-sS',
                '-o',
                '/dev/null',
                '-w',
                '%{http_code} %{time_total}',
                url,
            ]
            curl_bind = _curl_interface_arg(bind)
            if curl_bind:
                cmd[1:1] = ['--interface', curl_bind]

            try:
                result = await execute(runner, cmd, check=False, timeout=per_try_timeout)
            except subprocess.TimeoutExpired:
                errors.append(f'Connection timed out after {per_try_timeout}s ({url})')
                continue
            except OSError as exc:
                errors.append(str(exc) or 'curl OSError')
                continue

            raw_code = getattr(result, 'returncode', 1)
            code = int(raw_code if raw_code is not None else 1)
            body = (getattr(result, 'stdout', '') or '').strip()
            stderr = (getattr(result, 'stderr', '') or '').strip()

            if code == 0:
                http_code, latency_ms = _parse_curl_write_out(body)
                if _http_code_means_egress(http_code):
                    return True, 'connection established', latency_ms
                errors.append(f'HTTP {http_code or "?"}')
                continue

            # Normalize curl 28 so the panel can show a clear timeout label.
            if code == 28 or 'timed out' in stderr.lower() or 'timeout' in stderr.lower():
                errors.append(stderr or f'Connection timed out (curl exit {code})')
            else:
                errors.append(stderr or f'curl exit {code}')
            if code in BIND_ERROR_CODES or 'bind' in stderr.lower() or 'interface' in stderr.lower():
                break

    detail = errors[-1] if errors else 'connection failed'
    return False, detail, None


def _public_ipv4(text: str) -> str:
    match = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', str(text or ''))
    if not match:
        return ''
    candidate = match.group(0)
    return candidate if _looks_like_ip(candidate) else ''


async def _resolve_ipv4(host: str) -> str:
    """Resolve on the main stack. DNS on a bound exit interface can hang the probe."""
    try:
        infos = await asyncio.wait_for(
            asyncio.to_thread(socket.getaddrinfo, host, 443, socket.AF_INET, socket.SOCK_STREAM),
            timeout=2,
        )
    except (OSError, asyncio.TimeoutError):
        return ''
    for info in infos:
        sockaddr = info[4] if len(info) > 4 else ()
        address = str(sockaddr[0] if sockaddr else '').strip()
        if _looks_like_ip(address):
            return address
    return ''


async def _ifconfig_me_ip(
    bind: str | None,
    *,
    runner: Runner | None = None,
) -> tuple[bool, str]:
    """Ask ifconfig.me which public address this source is using."""
    if not shutil.which('curl'):
        return False, 'curl is not installed on the agent'

    resolved = await _resolve_ipv4('ifconfig.me')
    cmd = [
        'curl',
        '-4',
        '--connect-timeout',
        '3',
        '--max-time',
        '6',
        '-fsS',
        'https://ifconfig.me/ip',
    ]
    if resolved:
        cmd[1:1] = ['--resolve', f'ifconfig.me:443:{resolved}']
    curl_bind = _curl_interface_arg(bind) if bind else None
    if curl_bind:
        cmd[1:1] = ['--interface', curl_bind]

    try:
        result = await execute(runner, cmd, check=False, timeout=8)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return False, str(exc) or 'ifconfig.me timed out'

    code = int(getattr(result, 'returncode', 1) or 0)
    body = (getattr(result, 'stdout', '') or '').strip()
    stderr = (getattr(result, 'stderr', '') or '').strip()
    seen = _public_ipv4(body)
    if code == 0 and seen:
        return True, f'ifconfig.me: {seen}'
    return False, stderr or 'ifconfig.me returned no address'


def _parse_curl_speed(body: str) -> tuple[int, float | None]:
    parts = (body or '').strip().split()
    if not parts:
        return 0, None
    try:
        http_code = int(parts[0])
    except ValueError:
        http_code = 0
    speed_bps: float | None = None
    if len(parts) >= 2:
        try:
            speed_bps = max(0.0, float(parts[1]))
        except ValueError:
            speed_bps = None
    return http_code, speed_bps


async def curl_speed_mbps(
    *,
    interface: str | None = None,
    runner: Runner | None = None,
    url: str = SPEED_TEST_URL,
) -> tuple[bool, str, float | None]:
    """Measure download Mbps through a named interface via curl --interface.

    Mullvad exits share one tunnel Address (same private key). Binding by IP is
    ambiguous; always pass the WireGuard interface name (e.g. ``us``, ``de``).
    """
    if not shutil.which('curl'):
        return False, 'curl is not installed on the agent', None

    # Keep the iface name as-is — do not resolve to the shared tunnel IP.
    bind = str(interface or '').strip()
    if not bind:
        return False, 'interface name is missing', None

    host = _url_host(url)
    destinations = [host] if host else []
    cmd = [
        'curl',
        '-4',
        '--interface',
        bind,
        '--connect-timeout',
        str(SPEED_CONNECT_TIMEOUT),
        '--max-time',
        str(SPEED_MAX_TIME),
        '-sS',
        '-o',
        '/dev/null',
        '-w',
        '%{http_code} %{speed_download}',
        url,
    ]
    async with _host_routes_for_iface(bind, destinations, runner=runner):
        try:
            result = await execute(runner, cmd, check=False, timeout=SPEED_MAX_TIME + SPEED_CONNECT_TIMEOUT + 2)
        except subprocess.TimeoutExpired:
            return False, f'timeout after {SPEED_MAX_TIME + SPEED_CONNECT_TIMEOUT + 2}s', None
        except OSError as exc:
            return False, str(exc) or 'curl OSError', None

    raw_code = getattr(result, 'returncode', 1)
    code = int(raw_code if raw_code is not None else 1)
    body = (getattr(result, 'stdout', '') or '').strip()
    stderr = (getattr(result, 'stderr', '') or '').strip()

    if code != 0:
        return False, stderr or f'curl exit {code}', None

    http_code, speed_bps = _parse_curl_speed(body)
    if http_code not in {200, 204, 206} or speed_bps is None:
        return False, f'HTTP {http_code or "?"} / no speed', None

    mbps = round((speed_bps * 8.0) / 1_000_000.0, 2)
    return True, f'{mbps} Mbps', mbps


async def _tcp_probe(host: str, port: int, *, timeout: float = 5.0) -> tuple[bool, str, int | None]:
    host = str(host or '').strip()
    if not host or port <= 0:
        return False, 'invalid address/port', None
    started = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        await writer.wait_closed()
        latency_ms = max(1, int(round((time.perf_counter() - started) * 1000)))
        return True, 'TCP connected', latency_ms
    except (OSError, asyncio.TimeoutError) as exc:
        return False, str(exc) or 'TCP failed', None


def _find_outbound(tag: str, outbounds: list[dict[str, Any]]) -> dict[str, Any] | None:
    needle = str(tag or '').strip()
    if not needle:
        return None
    for row in outbounds:
        if not isinstance(row, dict):
            continue
        if str(row.get('tag') or '').strip() == needle:
            return row
    return None


def _outbound_server(outbound: dict[str, Any]) -> tuple[str, int] | None:
    settings = outbound.get('settings')
    if not isinstance(settings, dict):
        return None
    vnext = settings.get('vnext')
    if isinstance(vnext, list) and vnext:
        row = vnext[0] if isinstance(vnext[0], dict) else {}
        address = str(row.get('address') or '').strip()
        port = int(row.get('port') or 0)
        if address and port > 0:
            return address, port
    servers = settings.get('servers')
    if isinstance(servers, list) and servers:
        row = servers[0] if isinstance(servers[0], dict) else {}
        address = str(row.get('address') or '').strip()
        port = int(row.get('port') or 0)
        if address and port > 0:
            return address, port
    return None


def _resolve_bind_interface(outbound: dict[str, Any]) -> str:
    send_through = str(outbound.get('sendThrough') or '').strip()
    if send_through:
        return send_through
    stream = outbound.get('streamSettings')
    if isinstance(stream, dict):
        sockopt = stream.get('sockopt')
        if isinstance(sockopt, dict):
            iface = str(sockopt.get('interface') or '').strip()
            if iface:
                return iface
    return ''


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(str(value or '').strip())
        return True
    except ValueError:
        return False


async def _interfaces_sharing_address(address: str, *, runner: Runner | None = None) -> list[str]:
    needle = str(address or '').strip()
    if not needle:
        return []
    try:
        needle_ip = str(ipaddress.ip_address(needle))
    except ValueError:
        return []

    names: list[str] = []
    for row in await maybe_await(list_host_interfaces(runner=runner)):
        name = str(row.get('name') or '').strip()
        if not name:
            continue
        for item in row.get('addresses') or []:
            text = str(item or '').strip()
            if not text:
                continue
            host = text.split('/', 1)[0].strip()
            try:
                if str(ipaddress.ip_address(host)) == needle_ip:
                    names.append(name)
                    break
            except ValueError:
                continue
    return names


async def _prefer_named_bind(
    bind: str | None,
    preferred_iface: str | None,
    *,
    runner: Runner | None = None,
) -> str:
    """Prefer WireGuard iface name over a shared Mullvad tunnel IP for curl --interface."""
    preferred = str(preferred_iface or '').strip()
    current = str(bind or '').strip()
    if preferred:
        return preferred
    if not current or not _looks_like_ip(current):
        return current
    owners = await _interfaces_sharing_address(current, runner=runner)
    if len(owners) == 1:
        return owners[0]
    # Shared Address across Mullvad exits — IP bind is ambiguous.
    return current


async def _should_skip_exit_interface_check(
    outbound_tag: str | None,
    exit_interface: str | None,
    outbounds: list[dict[str, Any]],
    *,
    runner: Runner | None = None,
) -> bool:
    """Skip duplicate exit probe when outbound already curls the same named iface.

    Mullvad freedom outbounds often use a shared tunnel Address as sendThrough; the
    outbound probe prefers exit_interface as --interface, so a second exit_interface
    curl only doubles load and creates false timeouts under parallel batch probes.
    """
    tag = str(outbound_tag or '').strip()
    iface = str(exit_interface or '').strip()
    if not tag or not iface:
        return False

    outbound = _find_outbound(tag, outbounds)
    if outbound is None:
        return False

    protocol = str(outbound.get('protocol') or '').strip().lower()
    if protocol != 'freedom':
        return False

    bind = _resolve_bind_interface(outbound)
    if not bind and not iface:
        return False

    preferred = await _prefer_named_bind(bind, iface, runner=runner)
    return preferred == iface


async def probe_exit_interface(
    name: str,
    *,
    source_ip: str | None = None,
    runner: Runner | None = None,
    start_index: int = 0,
) -> dict[str, Any]:
    iface = str(name or '').strip()
    source = str(source_ip or '').strip()
    if source and not _looks_like_ip(source):
        source = ''
    if not iface and not source:
        return {'ok': False, 'message': 'exit_interface is not set'}

    if iface and not _looks_like_ip(iface):
        row = await _interface_row(iface, runner=runner)
        if row is None:
            return {'ok': False, 'message': f'interface {iface} was not found'}
        if row.get('is_up') is False:
            return {'ok': False, 'message': f'interface {iface} is down'}
        if source and source not in await _interface_addresses(iface, runner=runner):
            return {
                'ok': False,
                'message': f'{source} is not assigned to {iface}',
                'interface': iface,
            }

    bind = source or iface
    # A pinned source is checked by the address ifconfig.me actually sees.
    identity = (
        _ifconfig_me_ip(source, runner=runner)
        if source
        else _curl_probe(interface=bind, runner=runner, start_index=start_index)
    )
    try:
        (ok, message, *_rest), ping_ms = await asyncio.wait_for(
            gather_independent(
                identity,
                maybe_await(_iface_ping_ms(bind, runner=runner)),
            ),
            timeout=10,
        )
    except asyncio.TimeoutError:
        ok, message, ping_ms = False, 'ifconfig.me timed out', None

    if ok:
        row = {
            'ok': True,
            'message': message,
            'interface': source or iface,
            'via': 'egress',
        }
        if ping_ms is not None:
            row['latency_ms'] = ping_ms
        return row

    # Curl egress flake on Table=off Mullvad — recent handshake = interface online.
    # A pinned source IP must fail on its own; a handshake on the NIC is not that IP.
    if not source and iface and await _wg_has_recent_handshake(iface, runner=runner):
        return await _handshake_online_result(iface, runner=runner, latency_ms=ping_ms)

    failed: dict[str, Any] = {'ok': False, 'message': message, 'interface': iface}
    if ping_ms is not None:
        failed['latency_ms'] = ping_ms
    return failed


async def _probe_http_proxy(outbound: dict[str, Any], *, runner: Runner | None = None) -> dict[str, Any]:
    """Verify authenticated CONNECT and HTTPS, rather than only an open port."""
    endpoint = _outbound_server(outbound)
    if not endpoint:
        return {'ok': False, 'message': 'HTTP proxy has no valid endpoint', 'protocol': 'http'}
    if not shutil.which('curl'):
        return {'ok': False, 'message': 'curl is not installed on the agent', 'protocol': 'http'}
    host, port = endpoint
    host = '[' + host + ']' if ':' in host else host
    tls = (outbound.get('streamSettings') or {}).get('security') == 'tls'
    proxy = ('https' if tls else 'http') + f'://{host}:{port}'
    # Keep credentials off argv and out of diagnostic messages / process listings.
    config = 'proxy = ' + json.dumps(proxy, ensure_ascii=False) + '\n'
    servers = (outbound.get('settings') or {}).get('servers') or []
    users = servers[0].get('users') or []
    if users:
        config += 'proxy-user = ' + json.dumps(str(users[0].get('user') or '') + ':' + str(users[0].get('pass') or ''), ensure_ascii=False) + '\n'
    cmd = ['curl', '--disable', '--config', '-', '--noproxy', '', '--proxytunnel',
           '--connect-timeout', str(CONNECT_TIMEOUT), '--max-time', str(PROBE_TIMEOUT),
           '-sS', '-o', '/dev/null', '-w', '%{http_connect} %{http_code} %{time_total}',
           'https://1.1.1.1/cdn-cgi/trace']
    try:
        result = await execute(runner, cmd, input_text=config, check=False, timeout=PROBE_TIMEOUT + 2)
    except (subprocess.TimeoutExpired, OSError):
        return {'ok': False, 'message': 'HTTP proxy CONNECT probe failed or timed out', 'protocol': 'http'}
    parts = str(result.stdout or '').split()
    connected = parts[0] if parts else ''
    status, latency = _parse_curl_write_out(' '.join(parts[1:]))
    ok = result.returncode == 0 and connected == '200' and 200 <= status < 400
    if ok:
        message = 'HTTPS traffic verified through HTTP proxy (TCP only; UDP is not supported)'
    elif connected == '407':
        message = 'HTTP proxy authentication failed (407)'
    elif connected and connected != '000' and connected != '200':
        message = f'HTTP proxy rejected CONNECT ({connected})'
    else:
        message = 'HTTP proxy could not complete CONNECT and HTTPS verification'
    row = {'ok': ok, 'message': message, 'protocol': 'http', 'via': 'https_connect', 'udp_supported': False}
    if ok and latency is not None:
        row['latency_ms'] = latency
    return row


async def probe_outbound_tag(
    tag: str,
    outbounds: list[dict[str, Any]],
    *,
    fallback_interface: str | None = None,
    runner: Runner | None = None,
    start_index: int = 0,
) -> dict[str, Any]:
    needle = str(tag or '').strip()
    if not needle:
        return {'ok': False, 'message': 'outbound_tag is not set'}

    outbound = _find_outbound(needle, outbounds)
    if outbound is None:
        return {'ok': False, 'message': f'outbound {needle} was not found on the agent'}

    protocol = str(outbound.get('protocol') or '').strip().lower()
    bind_iface = _resolve_bind_interface(outbound) or str(fallback_interface or '').strip()

    if protocol == 'blackhole':
        return {'ok': False, 'message': 'outbound is blackhole'}

    if protocol == 'freedom':
        if not bind_iface and not str(fallback_interface or '').strip():
            return {'ok': False, 'message': 'freedom outbound cannot be tested without sendThrough/interface'}
        # Mullvad exits share one tunnel Address — always probe by iface name when known.
        bind_iface = await _prefer_named_bind(bind_iface, fallback_interface, runner=runner)
        if not bind_iface:
            return {'ok': False, 'message': 'freedom outbound cannot be tested without sendThrough/interface'}
        if _looks_like_ip(bind_iface):
            owners = await _interfaces_sharing_address(bind_iface, runner=runner)
            if len(owners) > 1:
                return {
                    'ok': False,
                    'message': (
                        f'sendThrough={bind_iface} is shared by multiple interfaces '
                        f'({", ".join(owners[:6])}); exit_interface is required'
                    ),
                    'protocol': protocol,
                    'interface': bind_iface,
                }
        (ok, message, _curl_latency), ping_ms = await gather_independent(
            _curl_probe(interface=bind_iface, runner=runner, start_index=start_index),
            maybe_await(_iface_ping_ms(bind_iface, runner=runner)),
        )

        if ok:
            row = {
                'ok': True,
                'message': message,
                'protocol': protocol,
                'interface': bind_iface,
                'via': 'egress',
            }
            if ping_ms is not None:
                row['latency_ms'] = ping_ms
            return row

        if not _looks_like_ip(bind_iface) and await _wg_has_recent_handshake(bind_iface, runner=runner):
            row = await _handshake_online_result(bind_iface, runner=runner, latency_ms=ping_ms)
            row['protocol'] = protocol
            return row

        failed = {
            'ok': False,
            'message': message,
            'protocol': protocol,
            'interface': bind_iface,
        }
        if ping_ms is not None:
            failed['latency_ms'] = ping_ms
        return failed

    if protocol == 'http':
        return await _probe_http_proxy(outbound, runner=runner)

    if protocol in {'dns', 'loopback'}:
        return {'ok': True, 'message': f'{protocol} outbound — no egress test', 'protocol': protocol}

    endpoint = _outbound_server(outbound)
    if endpoint is not None:
        host, port = endpoint
        ok, message, latency_ms = await _tcp_probe(host, port)
        result = {
            'ok': ok,
            'message': message,
            'protocol': protocol,
            'endpoint': f'{host}:{port}',
        }
        if latency_ms is not None:
            result['latency_ms'] = latency_ms
        return result

    return {'ok': False, 'message': f'{protocol} outbound cannot be tested', 'protocol': protocol}


async def ping_region_node(
    node: dict[str, Any],
    outbounds: list[dict[str, Any]],
    *,
    runner: Runner | None = None,
) -> int | None:
    from agent.support.peer_egress import normalize_exit_interface

    iface = normalize_exit_interface(node.get("exit_interface"))
    source = str(node.get("exit_ipv4") or "").strip()
    if iface or _looks_like_ip(source):
        return await _iface_ping_ms(iface or source, runner=runner)

    outbound = _find_outbound(str(node.get("outbound_tag") or ""), outbounds)
    if not outbound:
        return None
    bind = _resolve_bind_interface(outbound)
    endpoint = _outbound_server(outbound)
    if endpoint:
        address = await _resolve_ipv4(endpoint[0])
        if address:
            return await _run_ping_ms(address, interface=bind or None, runner=runner)
    if bind:
        return await _iface_ping_ms(bind, runner=runner)
    return None


async def probe_region_node(
    *,
    node_id: int | str,
    outbound_tag: str | None = None,
    exit_interface: str | None = None,
    exit_ipv4: str | None = None,
    outbounds: list[dict[str, Any]] | None = None,
    runner: Runner | None = None,
    start_index: int = 0,
) -> dict[str, Any]:
    checks: dict[str, Any] = {}
    outbounds = outbounds or []

    outbound_tag = str(outbound_tag or '').strip() or None
    exit_interface = str(exit_interface or '').strip() or None
    exit_ipv4 = str(exit_ipv4 or '').strip() or None
    if exit_ipv4 and not _looks_like_ip(exit_ipv4):
        exit_ipv4 = None

    jobs: list[tuple[str, Any]] = []
    # A pinned public IP is the egress under test. Do not also accept the
    # outbound tag, which can succeed on the host default route.
    if exit_ipv4:
        jobs.append(
            (
                'exit_interface',
                probe_exit_interface(
                    exit_interface or '',
                    source_ip=exit_ipv4,
                    runner=runner,
                    start_index=start_index,
                ),
            )
        )
    elif outbound_tag:
        jobs.append(
            (
                'outbound',
                probe_outbound_tag(
                    outbound_tag,
                    outbounds,
                    fallback_interface=exit_interface,
                    runner=runner,
                    start_index=start_index,
                ),
            )
        )
    elif exit_interface and not await _should_skip_exit_interface_check(
        outbound_tag,
        exit_interface,
        outbounds,
        runner=runner,
    ):
        jobs.append(
            (
                'exit_interface',
                probe_exit_interface(
                    exit_interface,
                    runner=runner,
                    start_index=start_index,
                ),
            )
        )

    if not jobs:
        return {
            'id': node_id,
            'ok': False,
            'message': 'no egress path is configured for this node',
            'checks': checks,
        }

    results = await gather_independent(*(job for _key, job in jobs))
    for (key, _job), check in zip(jobs, results):
        if isinstance(check, dict):
            checks[key] = check

    outcomes = [bool(check.get('ok')) for check in checks.values() if isinstance(check, dict)]
    if not outcomes:
        return {
            'id': node_id,
            'ok': False,
            'message': 'no egress path is configured for this node',
            'checks': checks,
        }

    ok = any(outcomes)
    failure_messages = [
        str(check.get('message') or '').strip()
        for check in checks.values()
        if isinstance(check, dict) and not check.get('ok')
    ]
    seen_ip = ''
    seen_message = ''
    for check in checks.values():
        if not isinstance(check, dict):
            continue
        matched = re.search(
            r'ifconfig\.me:\s*(\d{1,3}(?:\.\d{1,3}){3})',
            str(check.get('message') or ''),
        )
        if matched:
            seen_ip = matched.group(1)
            seen_message = f'ifconfig.me: {seen_ip}'
            break
    if seen_message and exit_ipv4 and seen_ip != exit_ipv4:
        ok = False
    latency_values = [
        int(check['latency_ms'])
        for check in checks.values()
        if isinstance(check, dict) and check.get('ok') and isinstance(check.get('latency_ms'), int)
    ]

    if seen_message:
        message = seen_message
    elif ok:
        successful = next((check for check in checks.values() if isinstance(check, dict) and check.get('ok')), {})
        message = str(successful.get('message') or 'traffic is flowing through this node')
    else:
        message = failure_messages[0] if failure_messages else 'failed'

    result: dict[str, Any] = {
        'id': node_id,
        'ok': ok,
        'message': message,
        'checks': checks,
    }
    if latency_values:
        result['latency_ms'] = min(latency_values)

    return result


async def probe_region_nodes(
    nodes: list[dict[str, Any]],
    outbounds: list[dict[str, Any]] | None = None,
    *,
    runner: Runner | None = None,
    on_row: Callable[[dict[str, Any]], Any] | None = None,
) -> dict[str, Any]:
    if not isinstance(nodes, list) or not nodes:
        raise AgentError('VALIDATION_ERROR', 'nodes list is required')

    valid_nodes = [item for item in nodes if isinstance(item, dict) and item.get('id') is not None]
    if not valid_nodes:
        return {
            'ok': True,
            'nodes': [],
            'summary': {'total': 0, 'passed': 0, 'failed': 0},
        }

    async def _one(item: dict[str, Any], index: int) -> dict[str, Any]:
        row = await probe_region_node(
            node_id=item.get('id'),
            outbound_tag=item.get('outbound_tag'),
            exit_interface=item.get('exit_interface'),
            exit_ipv4=item.get('exit_ipv4'),
            outbounds=outbounds,
            runner=runner,
            start_index=index,
        )
        # Publish each node as it finishes so callers are not stuck on the slowest ping.
        if on_row is not None and isinstance(row, dict):
            await maybe_await(on_row(row))
        return row

    # One bulk batch, parallel across nodes. Each node starts on a different probe
    # IP so /32 route locks rarely contend (Table=off Mullvad exits).
    limit = min(MAX_PROBE_WORKERS, len(PROBE_URLS), len(valid_nodes))
    rows = await bounded_gather(
        [lambda item=item, index=index: _one(item, index) for index, item in enumerate(valid_nodes)],
        limit=limit,
    )

    resolved = [row for row in rows if isinstance(row, dict)]
    passed = sum(1 for row in resolved if row.get('ok'))
    return {
        'ok': True,
        'nodes': resolved,
        'summary': {
            'total': len(resolved),
            'passed': passed,
            'failed': len(resolved) - passed,
        },
    }
