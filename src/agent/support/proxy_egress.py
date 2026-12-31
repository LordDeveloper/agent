"""SOCKS5 UDP -> private TUN exits. Never installs host/default routes.

One shared sing-box process owns the TUN interfaces. Existing peer-egress source
policy routing selects these interfaces for WG/Amnezia/OpenVPN/L2TP clients.
"""
from __future__ import annotations

import asyncio
import fcntl
import hashlib
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import struct
import subprocess
import tarfile
import tempfile
from pathlib import Path

from agent.auth_scope import current_scope
from agent.errors import AgentError
from agent.support.process import system_subprocess_env

VERSION = '1.14.13'
ASSETS = {
    'x86_64': ('amd64', '330664c1c5e10594ca2800a92365459afff3edaf1fae23d8231704f9c136bdb6'),
    'aarch64': ('arm64', '7575d2f2cbf7b94a69d3d2d14e7c999eb1f26ead5b8fed0679e3170a0fe70b6b'),
}
SERVICE = 'agent-proxy-egress.service'
UNIT_PATH = Path('/etc/systemd/system') / SERVICE


def identity(scope: str, tag: str) -> str:
    return 'np' + hashlib.sha256(f'{scope}:{tag}'.encode()).hexdigest()[:10]


def validate(value: dict) -> dict:
    if not isinstance(value, dict) or value.get('type') != 'socks5_udp':
        raise ValueError('Only SOCKS5 UDP exits support peer bridging')
    tag = value.get('tag')
    host = value.get('host')
    port = value.get('port')
    if not isinstance(tag, str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}', tag):
        raise ValueError('Invalid proxy tag')
    if not isinstance(host, str) or len(host) > 253 or not re.fullmatch(r'[A-Za-z0-9_.:-]+', host):
        raise ValueError('Invalid proxy host')
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError('Invalid proxy port')
    result = {'type': 'socks5_udp', 'tag': tag, 'host': host, 'port': port}
    for key in ('username', 'password'):
        credential = value.get(key) or ''
        if not isinstance(credential, str) or len(credential.encode()) > 255:
            raise ValueError('SOCKS5 credentials must fit 255 bytes')
        result[key] = credential
    return result


def _recv(sock, size: int) -> bytes:
    data = b''
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise ValueError('SOCKS5 connection closed')
        data += part
    return data


def probe_udp(proxy: dict) -> None:
    """Verify UDP ASSOCIATE and a real DNS reply, not just a TCP CONNECT."""
    with socket.create_connection((proxy['host'], proxy['port']), timeout=6) as control:
        credentials = bool(proxy.get('username'))
        control.sendall(b'\x05\x01' + (b'\x02' if credentials else b'\x00'))
        if _recv(control, 2) != (b'\x05\x02' if credentials else b'\x05\x00'):
            raise ValueError('SOCKS5 authentication method rejected')
        if credentials:
            user, password = proxy['username'].encode(), proxy['password'].encode()
            control.sendall(b'\x01' + bytes([len(user)]) + user + bytes([len(password)]) + password)
            if _recv(control, 2) != b'\x01\x00':
                raise ValueError('SOCKS5 authentication failed')
        control.sendall(b'\x05\x03\x00\x01' + b'\x00' * 6)
        version, status, reserved, atyp = _recv(control, 4)
        if version != 5 or status != 0 or reserved != 0:
            raise ValueError('SOCKS5 UDP ASSOCIATE rejected')
        if atyp == 1:
            host = socket.inet_ntop(socket.AF_INET, _recv(control, 4))
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, _recv(control, 16))
        elif atyp == 3:
            host = _recv(control, _recv(control, 1)[0]).decode('ascii')
        else:
            raise ValueError('Invalid SOCKS5 relay address')
        port = struct.unpack('!H', _recv(control, 2))[0]
        if not port:
            raise ValueError('SOCKS5 relay port is missing')
        try:
            if ipaddress.ip_address(host).is_unspecified:
                host = control.getpeername()[0]
        except ValueError:
            pass
        family, _, _, _, address = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
        with socket.socket(family, socket.SOCK_DGRAM) as udp:
            udp.settimeout(6)
            udp.connect(address)
            txid = os.urandom(2)
            query = txid + b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + b'\x07example\x03com\x00\x00\x01\x00\x01'
            udp.send(b'\x00\x00\x00\x01\x01\x01\x01\x01\x00\x35' + query)
            response = udp.recv(65535)
            if len(response) < 10 or response[:3] != b'\x00\x00\x00':
                raise ValueError('Invalid SOCKS5 UDP response')
            skip = {1: 10, 4: 22}.get(response[3])
            if response[3] == 3 and len(response) >= 5:
                skip = 7 + response[4]
            dns = response[skip:] if skip else b''
            if len(dns) < 12 or dns[:2] != txid or not dns[2] & 0x80 or dns[3] & 15:
                raise ValueError('SOCKS5 UDP DNS test failed')


def guard_route_commands(interface: str, table: int, cidr: str, priority: int) -> list[list[str]]:
    """Only a dedicated proxy table/source rule; never the host main table."""
    if not re.fullmatch(r'np[0-9a-f]{10}', interface):
        return []
    if table <= 255 or table >= 2 ** 31:
        raise ValueError('Proxy routing requires a dedicated table')
    source = str(ipaddress.IPv4Network(cidr, strict=True))
    return [
        ['route', 'replace', 'blackhole', 'default', 'metric', '32760', 'table', str(table)],
        ['rule', 'add', 'from', source, 'lookup', str(table), 'pref', str(max(100, priority - 1))],
    ]


def build_config(rows: dict) -> dict:
    inbounds, outbounds, rules = [], [], []
    for index, (key, row) in enumerate(sorted(rows.items())):
        # Private, local TUN addresses; never advertise them to client configs.
        address = str(ipaddress.IPv4Address(int(ipaddress.IPv4Address('198.18.0.1')) + index * 4))
        inbounds.append({'type': 'tun', 'tag': key, 'interface_name': key,
                         'address': [address + '/30'], 'mtu': 1280,
                         'auto_route': False, 'stack': 'mixed'})
        outbound = {'type': 'socks', 'tag': key, 'server': row['host'], 'server_port': row['port'], 'version': '5'}
        if row.get('username'):
            outbound.update(username=row['username'], password=row.get('password', ''))
        outbounds.append(outbound)
        rules.append({'inbound': [key], 'action': 'route', 'outbound': key})
    rules.append({'action': 'reject'})
    return {'log': {'level': 'warn'}, 'inbounds': inbounds, 'outbounds': outbounds, 'route': {'rules': rules}}


def _run(args: list[str], timeout: int = 20) -> str:
    result = subprocess.run(args, capture_output=True, timeout=timeout, env=system_subprocess_env(args[0]))
    if result.returncode:
        # Never return command output; configuration diagnostics may include secrets.
        raise RuntimeError('Proxy bridge command failed: ' + Path(args[0]).name)
    return result.stdout.decode()


def check_subnets(config: dict, routes: list[dict]) -> None:
    owned = {row['interface_name'] for row in config['inbounds']}
    subnets = [ipaddress.ip_network(row['address'][0], strict=False) for row in config['inbounds']]
    for route in routes:
        destination = route.get('dst')
        if destination in (None, 'default', '0.0.0.0/0') or route.get('dev') in owned:
            continue
        try:
            network = ipaddress.ip_network(destination, strict=False)
        except ValueError:
            continue
        if network.version == 4 and any(network.overlaps(subnet) for subnet in subnets):
            raise ValueError('Proxy TUN address conflicts with an existing host route')


def _write(path: Path, value: str, mode: int = 0o600) -> None:
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix='.proxy-')
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'w') as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _binary(root: Path) -> Path:
    binary = root / 'sing-box'
    if binary.is_file():
        return binary
    arch, digest = ASSETS.get(platform.machine(), (None, None))
    if not arch:
        raise RuntimeError('Proxy bridge supports amd64/arm64 Linux hosts')
    import httpx
    name = f'sing-box-{VERSION}-linux-{arch}'
    with tempfile.TemporaryFile() as archive:
        actual = hashlib.sha256()
        size = 0
        with httpx.stream('GET', f'https://github.com/SagerNet/sing-box/releases/download/v{VERSION}/{name}.tar.gz',
                          follow_redirects=True, timeout=90, trust_env=False) as response:
            response.raise_for_status()
            for block in response.iter_bytes():
                size += len(block)
                if size > 80 * 1024 * 1024:
                    raise RuntimeError('Proxy bridge archive exceeds size limit')
                actual.update(block)
                archive.write(block)
        if actual.hexdigest() != digest:
            raise RuntimeError('Proxy bridge checksum mismatch')
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode='r:gz') as package:
            member = package.getmember(f'{name}/sing-box')
            if not member.isfile() or member.size > 200 * 1024 * 1024:
                raise RuntimeError('Invalid proxy bridge binary')
            fd, temporary = tempfile.mkstemp(dir=root)
            try:
                with os.fdopen(fd, 'wb') as target:
                    shutil.copyfileobj(package.extractfile(member), target)
                os.chmod(temporary, 0o700)
                os.replace(temporary, binary)
            finally:
                Path(temporary).unlink(missing_ok=True)
    return binary


def configure(data_dir: Path, scope: str, proxy: dict) -> dict:
    if platform.system() != 'Linux' or os.geteuid() != 0 or not Path('/dev/net/tun').exists():
        raise RuntimeError('Proxy bridge requires Linux root and /dev/net/tun')
    proxy = validate(proxy)
    root = data_dir / 'proxy-egress'
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    key = identity(scope, proxy['tag'])
    with (root / 'apply.lock').open('a') as lock:
        os.chmod(lock.name, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        rows_path = root / 'nodes.json'
        rows = json.loads(rows_path.read_text()) if rows_path.exists() else {}
        previous = rows.get(key)
        live_path = root / 'config.json'
        try:
            tuning_current = live_path.exists() and json.loads(live_path.read_text()) == build_config(rows)
        except (OSError, ValueError):
            tuning_current = False
        if previous == proxy and tuning_current and Path('/sys/class/net', key).exists() and UNIT_PATH.exists():
            try:
                _run(['systemctl', 'is-active', '--quiet', SERVICE])
                return {'interface': key, 'udp_verified': True, 'ready': True, 'changed': False}
            except RuntimeError:
                pass
        # Verify the real upstream before changing any existing bridge.
        probe_udp(proxy)
        if key not in rows and len(rows) >= 128:
            raise ValueError('Proxy bridge capacity reached')
        rows[key] = proxy
        config_object = build_config(rows)
        check_subnets(config_object, json.loads(_run(['ip', '-j', '-4', 'route', 'show', 'table', 'main']) or '[]'))
        config = json.dumps(config_object, ensure_ascii=False)
        binary = _binary(root)
        candidate = root / 'candidate.json'
        _write(candidate, config)
        try:
            _run([str(binary), 'check', '-c', str(candidate)])
            live = root / 'config.json'
            old = live.read_text() if live.exists() else None
            unit = UNIT_PATH
            unit_text = ('[Unit]\nDescription=Netinja SOCKS5 UDP peer bridges\nAfter=network-online.target\n'
                         'PartOf=agent.service\nBindsTo=agent-worker.service\nAfter=agent-worker.service\n\n'
                         '[Service]\nType=simple\nUMask=0077\n'
                         f'ExecStart={binary} run -c {live}\n'
                         'Restart=on-failure\nRestartSec=2\n\n[Install]\nWantedBy=agent-worker.service\n')
            changed = previous != proxy or old != config or not unit.exists()
            try:
                if changed:
                    _write(live, config)
                    _write(unit, unit_text, 0o644)
                    _run(['systemctl', 'daemon-reload'])
                _run(['systemctl', 'enable', SERVICE])
                _run(['systemctl', 'restart' if changed else 'start', SERVICE])
                import time
                for _ in range(50):
                    if Path('/sys/class/net', key).exists():
                        break
                    time.sleep(.1)
                else:
                    raise RuntimeError('Proxy TUN interface did not become ready')
            except Exception:
                if old is not None:
                    _write(live, old)
                    _run(['systemctl', 'restart', SERVICE])
                else:
                    _run(['systemctl', 'stop', SERVICE])
                raise
            _write(rows_path, json.dumps(rows))
        finally:
            candidate.unlink(missing_ok=True)
    return {'interface': key, 'udp_verified': True, 'ready': True, 'changed': True}


async def ensure(data_dir: str, proxy: dict) -> dict:
    try:
        return await asyncio.to_thread(configure, Path(data_dir).resolve(), current_scope(), proxy)
    except Exception as exc:
        raise AgentError('PROXY_EGRESS_FAILED', 'SOCKS5 UDP bridge could not be prepared; check upstream UDP support and Agent logs', 422) from exc


def remove(data_dir: Path, scope: str, tag: str) -> dict:
    if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}', tag):
        raise ValueError('Invalid proxy tag')
    root = data_dir / 'proxy-egress'
    if not root.exists():
        return {'removed': False}
    with (root / 'apply.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = root / 'nodes.json'
        rows = json.loads(path.read_text()) if path.exists() else {}
        key = identity(scope, tag)
        if key not in rows:
            return {'removed': False}
        del rows[key]
        if rows:
            candidate = root / 'candidate.json'
            _write(candidate, json.dumps(build_config(rows)))
            try:
                _run([str(_binary(root)), 'check', '-c', str(candidate)])
                live = root / 'config.json'
                old = live.read_text()
                _write(live, candidate.read_text())
                try:
                    _run(['systemctl', 'restart', SERVICE])
                except Exception:
                    _write(live, old)
                    _run(['systemctl', 'restart', SERVICE])
                    raise
            finally:
                candidate.unlink(missing_ok=True)
        else:
            _run(['systemctl', 'disable', '--now', SERVICE])
            (root / 'config.json').unlink(missing_ok=True)
        _write(path, json.dumps(rows))
    return {'removed': True}
