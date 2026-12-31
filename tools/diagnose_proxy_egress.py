#!/usr/bin/env python3
"""Read-only, bounded SOCKS bridge comparison; credentials never enter argv/output."""
import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import time

URL = 'https://1.1.1.1/cdn-cgi/trace'
SERVICE = 'agent-proxy-egress.service'


def quote(value):
    # curl config uses quoted values; reject line injection and escape quotes.
    value = str(value)
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError('Unsupported control character in proxy settings')
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'


def service_state():
    try:
        result = subprocess.run(
            ['systemctl', 'show', SERVICE, '--property=ActiveState,NRestarts,MainPID,ExecMainStartTimestampMonotonic'],
            capture_output=True, text=True, timeout=3, check=False)
        if result.returncode:
            return {'available': False}
        return dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
    except (OSError, subprocess.TimeoutExpired):
        return {'available': False}


def sample(proxy=None):
    settings = ['url = ' + quote(URL), 'noproxy = ""']
    if proxy is None:
        settings.append('proxy = ""')
    else:
        host = proxy['host']
        if ':' in host:
            host = '[' + host + ']'
        settings.append('proxy = ' + quote(f"socks5h://{host}:{int(proxy['port'])}"))
        if proxy.get('username'):
            settings.append('proxy-user = ' + quote(proxy['username'] + ':' + proxy.get('password', '')))
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith('_proxy')}
    try:
        result = subprocess.run(
            ['curl', '--disable', '--config', '-', '-4', '--silent', '--output', '/dev/null',
             '--connect-timeout', '4', '--max-time', '8', '--max-filesize', '65536',
             '--write-out', '%{http_code} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}'],
            input='\n'.join(settings) + '\n', capture_output=True, text=True,
            timeout=10, env=env, check=False)
        parts = result.stdout.split()
        if len(parts) != 5:
            return {'ok': False, 'curl_exit': result.returncode}
        return {'ok': result.returncode == 0 and parts[0] == '200',
                'curl_exit': result.returncode, 'http': parts[0],
                **{key: round(float(value) * 1000, 1) for key, value in zip(
                    ('connect_ms', 'tls_ms', 'first_byte_ms', 'total_ms'), parts[1:])}}
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {'ok': False, 'error': 'measurement_unavailable'}


def summarize(rows):
    values = [row['total_ms'] for row in rows if row.get('ok')]
    return {'samples': len(rows), 'failed': len(rows) - len(values),
            'median_ms': round(statistics.median(values), 1) if values else None,
            'max_ms': max(values) if values else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--interface', required=True)
    parser.add_argument('--state', default='/var/lib/agent/proxy-egress/nodes.json')
    parser.add_argument('--samples', type=int, default=6, choices=range(2, 13))
    args = parser.parse_args()
    if not re.fullmatch(r'np[0-9a-f]{10}', args.interface):
        parser.error('Invalid bridge interface')
    try:
        rows = json.loads(Path(args.state).read_text())
        proxy = rows[args.interface]
        # Validate all values before any request; do not print upstream details.
        for field in ('host', 'username', 'password'):
            quote(proxy.get(field, ''))
        if not 1 <= int(proxy['port']) <= 65535:
            raise ValueError()
    except (OSError, ValueError, KeyError, TypeError):
        parser.exit(2, 'Bridge state could not be read; check --state and --interface.\n')
    before = service_state()
    observations = []
    direct, upstream = [], []
    print('Read-only test: 2 small HTTPS requests per round; no routing changes.', flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        for index in range(args.samples):
            a, b = pool.submit(sample), pool.submit(sample, proxy)
            pair = {'round': index + 1, 'direct': a.result(), 'socks': b.result()}
            direct.append(pair['direct'])
            upstream.append(pair['socks'])
            observations.append(service_state())
            print(json.dumps(pair), flush=True)
            if index + 1 < args.samples:
                time.sleep(5)
    after = observations[-1]
    watched = ('NRestarts', 'MainPID', 'ExecMainStartTimestampMonotonic', 'ActiveState')
    changed = any(state.get(key) != before.get(key) for state in observations for key in watched)
    print(json.dumps({'summary': {'direct': summarize(direct), 'socks': summarize(upstream)},
                      'service_changed_during_test': changed,
                      'service_before': before, 'service_after': after,
                      'scope': 'Server direct versus SOCKS TCP CONNECT; excludes client-WireGuard path, TUN forwarding and UDP quality.'}))


if __name__ == '__main__':
    main()
