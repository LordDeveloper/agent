from __future__ import annotations

import ipaddress
from typing import Any

from agent.logutil import get_logger
from agent.support import record_is_enabled
from agent.support.l2tp_ip import l2tp_gateway, l2tp_pool_bounds, normalize_l2tp_subnet

log = get_logger('l2tp-config')

DEFAULT_PPP_OPTIONS = '\n'.join(
    [
        '# Managed by Netinja Agent',
        'ipcp-accept-local',
        'ipcp-accept-remote',
        'noccp',
        'nobsdcomp',
        'novj',
        'novjccomp',
        'nopcomp',
        'noaccomp',
        'auth',
        'mtu 1400',
        'mru 1400',
        'nodefaultroute',
        'proxyarp',
        'connect-delay 5000',
        'require-mschap-v2',
        'ms-dns 1.1.1.1',
        'ms-dns 8.8.8.8',
        'lcp-echo-interval 30',
        'lcp-echo-failure 4',
        'name l2tpd',
        '',
    ]
)

# AES-128 first — Windows RAS L2TP/IPsec is software-crypto; AES-256-first is slow.
DEFAULT_IPSEC_IKE = (
    'aes128-sha256-modp2048,aes128-sha1-modp2048,aes256-sha256-modp2048,'
    'aes256-sha1-modp2048,aes128-sha1-modp1024,aes256-sha1-modp1024,3des-sha1-modp1024!'
)
DEFAULT_IPSEC_ESP = 'aes128-sha256,aes128-sha1,aes256-sha256,aes256-sha1,3des-sha1!'
LEGACY_IPSEC_IKE = (
    'aes256-sha256-modp2048,aes128-sha256-modp2048,aes256-sha1-modp2048,'
    'aes128-sha1-modp2048,aes256-sha1-modp1024,aes128-sha1-modp1024,3des-sha1-modp1024!'
)
LEGACY_IPSEC_ESP = 'aes256-sha256,aes128-sha256,aes256-sha1,aes128-sha1,3des-sha1!'


def sanitize_listen_addr(value: Any) -> str:
    """IPv4/IPv6 only. Blank, 0.0.0.0, and :: mean every interface."""
    text = str(value or '').strip()
    if text.startswith('[') and text.endswith(']'):
        text = text[1:-1].strip()
    if not text or text in {'0.0.0.0', '::', '::0', '*', '%any'}:
        return ''
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return ''
    return text


def sanitize_lns_name(name: str, fallback: str = 'l2tpd') -> str:
    """xl2tpd section titles / pppd name must be simple tokens."""
    cleaned = ''.join(ch if (ch.isalnum() or ch in '-_') else '-' for ch in str(name or '').strip())
    cleaned = cleaned.strip('-_') or fallback
    return cleaned[:48]


def default_templates() -> dict[str, Any]:
    return {
        'ppp_options': DEFAULT_PPP_OPTIONS,
        'ipsec_ike': DEFAULT_IPSEC_IKE,
        'ipsec_esp': DEFAULT_IPSEC_ESP,
        'forceencaps': True,
        'require_authentication': False,
        'access_control': False,
        'lns_name': 'l2tpd',
        # Empty = xl2tpd INADDR_ANY and ipsec left=%any.
        'listen_addr': '',
    }


def _as_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {'1', 'true', 'yes', 'on'}:
        return True
    if text in {'0', 'false', 'no', 'off'}:
        return False
    return default


def normalize_templates(raw: Any) -> dict[str, Any]:
    defaults = default_templates()
    src = raw if isinstance(raw, dict) else {}
    ppp = str(src.get('ppp_options') or '').strip()
    ike = str(src.get('ipsec_ike') or '').strip()
    esp = str(src.get('ipsec_esp') or '').strip()
    # pppd rejects ';' comments — normalize common mistake.
    if ppp.startswith(';'):
        ppp = '#' + ppp[1:]
    ppp = ppp.replace('\n;', '\n#')
    return _upgrade_managed_templates(
        {
            'ppp_options': ppp or defaults['ppp_options'],
            'ipsec_ike': ike or defaults['ipsec_ike'],
            'ipsec_esp': esp or defaults['ipsec_esp'],
            'forceencaps': _as_bool(src.get('forceencaps'), bool(defaults['forceencaps'])),
            'require_authentication': _as_bool(
                src.get('require_authentication'),
                bool(defaults['require_authentication']),
            ),
            'access_control': _as_bool(src.get('access_control'), bool(defaults['access_control'])),
            'lns_name': sanitize_lns_name(str(src.get('lns_name') or ''), str(defaults['lns_name'])),
            'listen_addr': sanitize_listen_addr(src.get('listen_addr')),
        }
    )


def _upgrade_managed_templates(tpl: dict[str, Any]) -> dict[str, Any]:
    """Rewrite stock MTU 1280 / AES-256-first templates that stall Windows RAS."""
    ppp = str(tpl.get('ppp_options') or '')
    if '# Managed by Netinja Agent' in ppp:
        ppp = ppp.replace('mtu 1280', 'mtu 1400').replace('mru 1280', 'mru 1400')
        missing = [
            flag
            for flag in ('nobsdcomp', 'novj', 'novjccomp', 'nopcomp', 'noaccomp')
            if not any(line.strip() == flag for line in ppp.splitlines())
        ]
        if missing:
            lines = ppp.splitlines()
            out: list[str] = []
            injected = False
            for line in lines:
                out.append(line)
                if not injected and line.strip() == 'noccp':
                    out.extend(missing)
                    injected = True
            if not injected:
                out = missing + out
            ppp = '\n'.join(out) + ('\n' if ppp.endswith('\n') else '')
        tpl['ppp_options'] = ppp

    if str(tpl.get('ipsec_ike') or '').strip() == LEGACY_IPSEC_IKE:
        tpl['ipsec_ike'] = DEFAULT_IPSEC_IKE
    if str(tpl.get('ipsec_esp') or '').strip() == LEGACY_IPSEC_ESP:
        tpl['ipsec_esp'] = DEFAULT_IPSEC_ESP

    return tpl


def resolve_templates(servers: list[dict[str, Any]]) -> dict[str, Any]:
    """Use the first explicit template, then the latest non-empty listen address.

    xl2tpd.conf is one file for every L2TP server. A companion created earlier
    often still has an empty listen_addr; that must not hide the address set
    on the server the panel just updated. An empty value does not clear a
    later address.
    """
    chosen: dict[str, Any] | None = None
    listen = ''
    for server in servers:
        if not isinstance(server, dict):
            continue
        raw = server.get('templates')
        if not isinstance(raw, dict) or not raw:
            continue
        tpl = normalize_templates(raw)
        if chosen is None:
            chosen = dict(tpl)
        addr = str(tpl.get('listen_addr') or '')
        if addr:
            listen = addr
    if chosen is None:
        return default_templates()
    chosen['listen_addr'] = listen
    return chosen


def _append_lns_default(
    lines: list[str],
    *,
    ranges: list[tuple[str, str]],
    gateway: str,
    auth_name: str = 'l2tpd',
    require_authentication: bool = False,
) -> None:
    """
    Incoming L2TP/IPsec clients are accepted only via [lns default].

    xl2tpd get_lns() ignores named [lns foo] sections unless the peer matches a
    lac= IP ACL; with access control=no it returns deflns. Without [lns default],
    every client gets "Denied connection to unauthorized peer" / No Authorization.
    """
    lines.append('[lns default]')
    for start, end in ranges:
        lines.append(f'ip range = {start}-{end}')
    lines.extend(
        [
            f'local ip = {gateway}',
            'require chap = yes',
            'refuse pap = yes',
            # Tunnel-layer auth rejects phone/Windows L2TP clients before PPP.
            f'require authentication = {"yes" if require_authentication else "no"}',
            # Must match options.xl2tpd "name …" / chap-secrets server "*".
            f'name = {auth_name}',
            'ppp debug = no',
            'pppoptfile = /etc/ppp/options.xl2tpd',
            'length bit = yes',
            '',
        ]
    )


def render_xl2tpd_conf(
    servers: list[dict[str, Any]],
    *,
    templates: dict[str, Any] | None = None,
) -> str:
    tpl = normalize_templates(templates) if templates is not None else resolve_templates(servers)
    access = 'yes' if tpl['access_control'] else 'no'
    lines = [
        '; Managed by Netinja Agent — do not edit manually',
        '[global]',
        'port = 1701',
    ]
    listen = str(tpl.get('listen_addr') or '').strip()
    if listen:
        lines.append(f'listen-addr = {listen}')
    lines.extend(
        [
            'auth file = /etc/ppp/chap-secrets',
            f'access control = {access}',
            '',
        ]
    )

    ranges: list[tuple[str, str]] = []
    gateways: list[str] = []
    seen_subnets: set[str] = set()
    for server in servers:
        try:
            subnet = normalize_l2tp_subnet(str(server.get('subnet') or ''))
            if subnet in seen_subnets:
                continue
            seen_subnets.add(subnet)
            start, end = l2tp_pool_bounds(subnet)
            gateway = l2tp_gateway(subnet)
        except Exception as exc:
            log.warning('skip L2TP server %s in xl2tpd.conf: %s', server.get('id'), exc)
            continue
        ranges.append((start, end))
        gateways.append(gateway)

    if ranges:
        _append_lns_default(
            lines,
            ranges=ranges,
            gateway=gateways[0],
            auth_name=str(tpl['lns_name']),
            require_authentication=bool(tpl['require_authentication']),
        )
    else:
        _append_lns_default(
            lines,
            ranges=[('10.255.255.10', '10.255.255.20')],
            gateway='10.255.255.1',
            auth_name=str(tpl['lns_name']),
            require_authentication=bool(tpl['require_authentication']),
        )

    return '\n'.join(lines).rstrip() + '\n'


def render_ppp_options(
    *,
    templates: dict[str, Any] | None = None,
    dns_servers: list[str] | None = None,
) -> str:
    tpl = normalize_templates(templates) if templates is not None else default_templates()
    text = str(tpl['ppp_options']).replace('\r\n', '\n').strip() + '\n'
    try:
        from agent.dns_leak import rewrite_ms_dns_options

        if dns_servers is None:
            from agent.dns_leak import sync_preferred_client_dns

            dns_servers = sync_preferred_client_dns()
        text = rewrite_ms_dns_options(text, list(dns_servers))
    except Exception:
        pass
    return text


def render_chap_secrets(servers: list[dict[str, Any]]) -> str:
    lines = ['# Managed by Netinja Agent — client server secret IP']
    for server in servers:
        for user in server.get('users') or []:
            if not isinstance(user, dict):
                continue
            username = str(user.get('username') or '').strip()
            password = str(user.get('password') or '').strip()
            address = str(user.get('address') or '*').strip() or '*'
            if not username or not password:
                continue
            if not record_is_enabled(user):
                continue
            username = username.replace('\t', '').replace(' ', '')
            password = password.replace('\t', '').replace(' ', '')
            lines.append(f'{username}\t*\t{password}\t{address}')
    return '\n'.join(lines) + '\n'


def render_ipsec_conf(
    servers: list[dict[str, Any]],
    *,
    templates: dict[str, Any] | None = None,
) -> str:
    tpl = normalize_templates(templates) if templates is not None else resolve_templates(servers)
    force = 'yes' if tpl['forceencaps'] else 'no'
    left = str(tpl.get('listen_addr') or '').strip() or '%any'
    lines = [
        '# Managed by Netinja Agent',
        'config setup',
        # Same PSK / same NAT must not replace the first IKE SA.
        '    uniqueids=never',
        '    charondebug="ike 0, knl 0, cfg 0"',
        '',
        'conn L2TP-PSK',
        '    auto=add',
        '    keyexchange=ikev1',
        '    authby=secret',
        '    type=transport',
        f'    left={left}',
        '    leftprotoport=17/%any',
        '    right=%any',
        '    rightprotoport=17/%any',
        f'    forceencaps={force}',
        '    mobike=no',
        f'    ike={tpl["ipsec_ike"]}',
        f'    esp={tpl["ipsec_esp"]}',
        '    rekey=no',
        '    dpddelay=30',
        '    dpdtimeout=120',
        '    dpdaction=clear',
        '',
    ]
    return '\n'.join(lines)


def render_ipsec_secrets(servers: list[dict[str, Any]]) -> str:
    lines = ['# Managed by Netinja Agent — PSK']
    seen: set[str] = set()
    for server in servers:
        psk = str(server.get('ipsec_psk') or '').strip() or '12345678'
        if psk in seen:
            continue
        seen.add(psk)
        lines.append(f'%any %any : PSK "{psk}"')
    if not seen:
        lines.append('%any %any : PSK "12345678"')
    return '\n'.join(lines) + '\n'
