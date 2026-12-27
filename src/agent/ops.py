from __future__ import annotations

import os
import secrets
import shutil
from pathlib import Path
from typing import Any

from agent.errors import AgentError
from agent.support.process import run as async_run

KNOWN_CORES = ("xray", "wireguard", "amnezia", "l2tp", "openvpn")


def which(cmd: str) -> str | None:
    return shutil.which(cmd)


async def run_cmd(
    args: list[str],
    check: bool = True,
    *,
    timeout: float = 300,
    env: dict[str, str] | None = None,
) -> Any:
    return await async_run(args, check=check, timeout=timeout, env=env)


async def _prepare_xray_service(result: dict) -> dict:
    try:
        from agent.xray_service import ensure_xray_running

        # Keep-alive semantics: start only when inactive (never bounce a live unit).
        result["service"] = await ensure_xray_running(
            binary=str(result.get("binary") or os.environ.get("XRAY_BINARY", "/usr/local/bin/xray")),
            api_base=str(result.get("api_base") or os.environ.get("XRAY_API_BASE", "http://127.0.0.1:8080")),
        )
    except AgentError as exc:
        result["service_error"] = exc.message
    return result


async def install_xray(
    *,
    github_token: str | None = None,
    force: bool = False,
    tag: str | None = None,
) -> dict:
    """
    Install customized Xray from LordDeveloper/xray GitHub Releases
    (host-matched Xray-linux-*.zip). Optional tag installs that release instead of latest.
    """
    from agent.xray_release import install_xray_binary
    from agent.xray_service import binary_has_httpapi, stop_xray_service

    binary = os.environ.get("XRAY_BINARY", "/usr/local/bin/xray")
    dest = Path(binary)
    ready = dest.is_file() and binary_has_httpapi(dest)
    had_stock = dest.is_file() and not ready
    if ready and not force and not tag:
        return await _prepare_xray_service({
            "core": "xray",
            "installed": True,
            "downloaded": False,
            "httpapi_capable": True,
            "message": "customized xray binary present",
            "binary": str(dest),
            "api_base": os.environ.get("XRAY_API_BASE", "http://127.0.0.1:8080"),
        })

    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise AgentError(
            "VALIDATION_ERROR",
            f"Cannot create directory for XRAY_BINARY [{dest.parent}]: {exc}",
        ) from exc

    if dest.is_file():
        try:
            await stop_xray_service()
        except AgentError:
            pass

    result = await install_xray_binary(dest, token=github_token, tag=tag)
    result["replaced_stock"] = had_stock
    result["httpapi_capable"] = binary_has_httpapi(dest)
    if dest.is_file() and not result["httpapi_capable"]:
        raise AgentError(
            "UNSUPPORTED_CAPABILITY",
            "Downloaded Xray binary still has no HTTP API. "
            "Confirm LordDeveloper/xray release zip is the customized fork "
            "(not stock XTLS), and GITHUB_TOKEN can read that repo if private.",
        )
    result = await _prepare_xray_service(result)
    return result


async def install_wireguard() -> dict:
    if which("wg"):
        return {"core": "wireguard", "installed": True, "message": "already installed"}
    if which("apt-get"):
        await run_cmd(["apt-get", "update", "-y"], check=False)
        await run_cmd(["apt-get", "install", "-y", "wireguard"], check=False)
    if not which("wg"):
        raise AgentError("VALIDATION_ERROR", "wireguard tools (wg) not available after install")
    return {"core": "wireguard", "installed": True, "message": "installed"}


def _stroke_plugin_paths() -> tuple[Path, ...]:
    # Ubuntu/Debian ship libstrongswan-stroke.so via strongswan-starter.
    # Some builds may still use the shorter stroke.so name.
    roots = (
        Path('/usr/lib/ipsec/plugins'),
        Path('/usr/lib/x86_64-linux-gnu/ipsec/plugins'),
        Path('/usr/lib64/ipsec/plugins'),
        Path('/usr/lib/aarch64-linux-gnu/ipsec/plugins'),
    )
    names = ('libstrongswan-stroke.so', 'stroke.so')
    return tuple(root / name for root in roots for name in names)


def stroke_plugin_present() -> bool:
    """stroke provides charon.ctl; without it ipsec.conf conns never load."""
    return any(path.is_file() for path in _stroke_plugin_paths())


def find_stroke_plugin() -> Path | None:
    for path in _stroke_plugin_paths():
        if path.is_file():
            return path
    return None


def charon_ctl_ready() -> bool:
    return any(
        path.exists()
        for path in (
            Path('/var/run/charon.ctl'),
            Path('/run/charon.ctl'),
        )
    )


def ensure_stroke_plugin_enabled() -> None:
    """Make sure stroke plugin is present on disk and load=yes in strongswan.d."""
    conf = Path('/etc/strongswan.d/charon/stroke.conf')
    try:
        conf.parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass

    desired = (
        '# Managed by Netinja Agent — required for ipsec.conf / charon.ctl\n'
        'stroke {\n'
        '    load = yes\n'
        '}\n'
    )
    existing = ''
    if conf.is_file():
        try:
            existing = conf.read_text(encoding='utf-8')
        except OSError:
            existing = ''
    normalized = existing.replace('load=yes', 'load = yes').replace('load=no', 'load = no')
    # Force-enable even if a package shipped load = no.
    if 'load = yes' not in normalized or 'load = no' in normalized:
        try:
            conf.write_text(desired, encoding='utf-8')
        except OSError as exc:
            raise AgentError(
                'VALIDATION_ERROR',
                f'cannot enable strongSwan stroke plugin config: {exc}',
            ) from exc


async def _apt_install(packages: list[str]) -> str:
    if not which('apt-get'):
        raise AgentError(
            'VALIDATION_ERROR',
            'apt-get missing; cannot install L2TP/IPsec packages '
            f'(need {", ".join(packages)})',
        )
    # libcharon-extra-plugins is in universe on Ubuntu.
    await run_cmd(['apt-get', 'update', '-y'], check=False)
    proc = await run_cmd(['apt-get', 'install', '-y', *packages], check=False)
    out = ((proc.stdout or '') + '\n' + (proc.stderr or '')).strip()
    if proc.returncode != 0:
        raise AgentError(
            'VALIDATION_ERROR',
            'apt-get install failed for L2TP/IPsec packages: '
            + (out[-1500:] if out else f'exit {proc.returncode}'),
        )
    return out


async def ensure_l2tp_ipsec_runtime(*, force_apt: bool = False) -> dict[str, Any]:
    """
    Ensure xl2tpd + strongSwan starter/stroke are installed and stroke is loadable.

    stroke lives in strongswan-starter as libstrongswan-stroke.so. Without it,
    starter never creates /var/run/charon.ctl and every IKE handshake is answered
    with NO_PROPOSAL_CHOSEN even when ipsec.conf is correct.
    """
    packages = [
        'xl2tpd',
        'ppp',
        'strongswan',
        'strongswan-starter',
        'strongswan-charon',
        'strongswan-pki',
        'libcharon-extra-plugins',
        'libcharon-extauth-plugins',
    ]
    have_bins = bool(which('xl2tpd') and (which('ipsec') or Path('/usr/sbin/ipsec').is_file()))
    need_pkgs = force_apt or not have_bins or not stroke_plugin_present()
    apt_log = ''

    if need_pkgs:
        apt_log = await _apt_install(packages)

    if not which('xl2tpd'):
        raise AgentError('VALIDATION_ERROR', 'xl2tpd not available after install')
    if not which('ipsec') and not Path('/usr/sbin/ipsec').is_file():
        raise AgentError('VALIDATION_ERROR', 'strongSwan (ipsec) not available after install')

    stroke_path = find_stroke_plugin()
    if stroke_path is None:
        searched = ', '.join(str(p) for p in _stroke_plugin_paths())
        raise AgentError(
            'VALIDATION_ERROR',
            'strongSwan stroke plugin still missing after apt install '
            '(expected libstrongswan-stroke.so from package strongswan-starter). '
            f'Searched: {searched}'
            + (f'. apt: {apt_log[-800:]}' if apt_log else ''),
        )

    ensure_stroke_plugin_enabled()

    for path in (
        Path('/etc/xl2tpd'),
        Path('/etc/ppp'),
        Path('/etc/agent/bin/l2tp'),
        Path('/var/run/xl2tpd'),
        Path('/run/xl2tpd'),
        Path('/etc/strongswan.d/charon'),
    ):
        path.mkdir(parents=True, exist_ok=True)

    return {
        'core': 'l2tp',
        'installed': True,
        'stroke_plugin': True,
        'stroke_path': str(stroke_path),
        'packages': packages,
        'message': 'installed' if need_pkgs else 'already installed',
    }


async def install_l2tp() -> dict:
    """Install xl2tpd, ppp, and strongSwan via apt when available."""
    return await ensure_l2tp_ipsec_runtime(force_apt=False)


async def install_openvpn() -> dict:
    """Install OpenVPN via apt when available."""
    packages = ['openvpn', 'openssl']
    have_bin = bool(which('openvpn'))
    apt_log = ''
    if not have_bin:
        if not which('apt-get'):
            raise AgentError(
                'VALIDATION_ERROR',
                'apt-get missing; cannot install OpenVPN package',
            )
        await run_cmd(['apt-get', 'update', '-y'], check=False)
        proc = await run_cmd(['apt-get', 'install', '-y', *packages], check=False)
        apt_log = ((proc.stdout or '') + (proc.stderr or ''))[-800:]
        if proc.returncode != 0 and not which('openvpn'):
            raise AgentError(
                'VALIDATION_ERROR',
                'apt-get install failed for OpenVPN: ' + apt_log,
            )
    if not which('openvpn'):
        raise AgentError('VALIDATION_ERROR', 'openvpn not available after install')

    for path in (
        Path('/etc/openvpn'),
        Path('/etc/openvpn/server'),
        Path('/etc/agent/bin/openvpn'),
        Path('/etc/systemd/system/openvpn-server@.service.d'),
    ):
        path.mkdir(parents=True, exist_ok=True)

    dropin = Path('/etc/systemd/system/openvpn-server@.service.d/netinja.conf')
    body = (
        '[Service]\n'
        '# Auth script forks python3; Debian package LimitNPROC=10 is too low.\n'
        'LimitNPROC=512\n'
    )
    try:
        dropin.write_text(body, encoding='utf-8')
        await run_cmd(['systemctl', 'daemon-reload'], check=False)
    except OSError:
        pass

    return {
        'core': 'openvpn',
        'installed': True,
        'packages': packages,
        'message': 'installed' if not have_bin else 'already installed',
        'apt_log': apt_log or None,
    }


async def install_amnezia(*, github_token: str | None = None, force: bool = False) -> dict:
    from agent.amnezia_release import amnezia_bundle_present, install_amnezia_bundle

    if amnezia_bundle_present() and not force:
        return {
            "core": "amnezia",
            "installed": True,
            "downloaded": False,
            "message": "amneziawg bundle present",
        }

    return await install_amnezia_bundle(token=github_token, force=force)


INSTALLERS = {
    "xray": install_xray,
    "wireguard": install_wireguard,
    "amnezia": install_amnezia,
    "l2tp": install_l2tp,
    "openvpn": install_openvpn,
}


async def install_core(
    name: str,
    *,
    github_token: str | None = None,
    force: bool = False,
    tag: str | None = None,
) -> dict:
    key = name.strip().lower()
    installer = INSTALLERS.get(key)
    if installer is None:
        raise AgentError("CONFIG_NOT_FOUND", f"Unknown core [{name}]. Known: {', '.join(KNOWN_CORES)}")
    if key == "xray":
        return await installer(github_token=github_token, force=force, tag=tag)
    if key == "amnezia":
        return await installer(github_token=github_token, force=force)
    return await installer()


def write_env_file(
    path: Path,
    *,
    listen: str,
    token: str,
    data_dir: str,
    cores: list[str],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(
        [
            f"LISTEN={listen}",
            f"AUTH_TOKEN={token}",
            f"DATA_DIR={data_dir}",
            f"DB_PATH={Path(data_dir) / 'agent.db'}",
            f"ENABLED_CORES={','.join(cores)}",
            "XRAY_API_BASE=http://127.0.0.1:8080",
            "XRAY_BINARY=/usr/local/bin/xray",
            "XRAY_CONFIG=/usr/local/etc/xray/config.json",
            "WIREGUARD_CONFIG_DIR=/etc/wireguard",
            "AMNEZIA_CONFIG_DIR=/etc/amneziawg",
            "L2TP_CONFIG_DIR=/etc/agent/bin/l2tp",
            "OPENVPN_CONFIG_DIR=/etc/agent/bin/openvpn",
            "",
        ]
    )
    path.write_text(content, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass


def generate_token(nbytes: int = 32) -> str:
    if nbytes < 16 or nbytes > 128:
        raise AgentError("VALIDATION_ERROR", "token size must be between 16 and 128 bytes")
    return secrets.token_hex(nbytes)


def set_env_value(path: Path, key: str, value: str) -> dict:
    """Create or update a KEY=value line in an env file. Preserves other lines."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    if path.is_file():
        lines = path.read_text(encoding="utf-8").splitlines()

    prefix = f"{key}="
    replaced = False
    out: list[str] = []
    for line in lines:
        if line.startswith(prefix) or line.startswith(f"export {prefix}"):
            out.append(f"{key}={value}")
            replaced = True
        else:
            out.append(line)
    if not replaced:
        if out and out[-1].strip() != "":
            out.append("")
        out.append(f"{key}={value}")

    text = "\n".join(out).rstrip() + "\n"
    path.write_text(text, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return {"path": str(path), "key": key, "updated": replaced, "created": not replaced}


def systemd_unit_path() -> Path:
    return Path("/etc/systemd/system/agent.service")


def systemd_worker_unit_path() -> Path:
    return Path("/etc/systemd/system/agent-worker.service")


def default_unit_text() -> str:
    return """[Unit]
Description=Netinja node agent API
After=network-online.target agent-worker.service
Wants=network-online.target agent-worker.service
# Migrations run in agent-worker; it must reach READY before this unit starts (Type=notify).
Requires=agent-worker.service

[Service]
Type=simple
EnvironmentFile=/etc/agent/.env
WorkingDirectory=/opt/agent
ExecStart=/opt/agent/bin/agent serve
# Re-apply peer egress without blocking activation. A missing exit interface
# must not hold this unit in start-post.
ExecStartPost=-/bin/systemctl start --no-block agent-peer-egress.service
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
"""


def default_worker_unit_text() -> str:
    return """[Unit]
Description=Netinja node agent background worker
After=network-online.target
Wants=network-online.target
PartOf=agent.service

[Service]
Type=notify
# PyInstaller onefile keeps the bootloader as the main PID and runs Python
# in a child. READY=1 is sent from that child, so main would ignore it and
# systemd would wait until TimeoutStartSec.
NotifyAccess=all
TimeoutStartSec=600
TimeoutStopSec=180
EnvironmentFile=/etc/agent/.env
WorkingDirectory=/opt/agent
ExecStart=/opt/agent/bin/agent work
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
"""


async def relax_agent_start_post(unit_path: Path | None = None, runner=None) -> bool:
    """Stop an already-installed unit from waiting on peer-egress-apply.sh.

    Older units run that script as ExecStartPost. After a server transfer the
    script sleeps for every peer whose exit interface is missing, so the
    service stays in ``activating (start-post)``. Point the post step at the
    separate oneshot and return. The current start is unchanged; the next
    start no longer waits.
    """
    path = unit_path or systemd_unit_path()
    if not path.is_file():
        return False
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return False
    if "peer-egress-apply.sh" not in text or "--no-block" in text:
        return False
    lines: list[str] = []
    changed = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("ExecStartPost=") and "peer-egress-apply" in stripped:
            lines.append("ExecStartPost=-/bin/systemctl start --no-block agent-peer-egress.service")
            changed = True
        else:
            lines.append(line)
    if not changed:
        return False
    try:
        path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    except OSError:
        return False
    from agent.support.process import execute as run_process

    try:
        await run_process(runner, ["systemctl", "daemon-reload"], check=False, timeout=30)
    except (OSError, TimeoutError):
        pass
    return True


async def ensure_worker_unit() -> bool:
    """Write agent-worker.service when an older install only has the API unit."""
    worker = systemd_worker_unit_path()
    try:
        if worker.is_file():
            text = worker.read_text(encoding="utf-8")
            additions = []
            if "PartOf=agent.service" not in text.splitlines():
                additions.append("[Unit]\nPartOf=agent.service\n")
            if not any(line.startswith("TimeoutStopSec=") for line in text.splitlines()):
                additions.append("[Service]\nTimeoutStopSec=180\n")
            if additions:
                with worker.open("a", encoding="utf-8") as unit:
                    unit.write("\n" + "\n".join(additions))
                await run_cmd(["systemctl", "daemon-reload"], check=False)
            return False
        worker.parent.mkdir(parents=True, exist_ok=True)
        worker.write_text(default_worker_unit_text(), encoding="utf-8")
    except OSError:
        return False
    await run_cmd(["systemctl", "daemon-reload"], check=False)
    await run_cmd(["systemctl", "enable", "agent-worker"], check=False)
    return True


async def service_action(action: str) -> dict:
    if not which("systemctl"):
        raise AgentError("UNSUPPORTED_CAPABILITY", "systemctl not found (Linux systemd required)")
    if action == "install":
        unit = systemd_unit_path()
        worker = systemd_worker_unit_path()
        unit.write_text(default_unit_text(), encoding="utf-8")
        worker.write_text(default_worker_unit_text(), encoding="utf-8")
        await run_cmd(["systemctl", "daemon-reload"], check=False)
        await run_cmd(["systemctl", "enable", "agent-worker"], check=False)
        await run_cmd(["systemctl", "enable", "agent"], check=False)
        return {"action": "install", "unit": str(unit), "worker": str(worker), "ok": True}
    if action == "uninstall":
        await run_cmd(["systemctl", "stop", "agent"], check=False)
        await run_cmd(["systemctl", "stop", "agent-worker"], check=False)
        await run_cmd(["systemctl", "disable", "agent"], check=False)
        await run_cmd(["systemctl", "disable", "agent-worker"], check=False)
        unit = systemd_unit_path()
        worker = systemd_worker_unit_path()
        if unit.exists():
            unit.unlink()
        if worker.exists():
            worker.unlink()
        await run_cmd(["systemctl", "daemon-reload"], check=False)
        return {"action": "uninstall", "ok": True}

    allowed = {"start", "stop", "restart", "status", "enable", "disable"}
    if action not in allowed:
        raise AgentError("VALIDATION_ERROR", f"Unknown service action [{action}]")
    # Upgrades restart both units. Nodes installed before the worker split have
    # no agent-worker.service, so create and enable it before systemctl restart.
    worker_installed = False
    if action in {"start", "restart", "enable"}:
        worker_installed = await ensure_worker_unit()
    # The listener must come up even when the worker unit is missing or failing.
    if action in {"start", "stop", "restart"}:
        # Put both units in the same transaction so PartOf cannot restart the worker twice.
        proc = worker_proc = await run_cmd(["systemctl", action, "agent", "agent-worker"], check=False, timeout=900)
    else:
        worker_proc = await run_cmd(["systemctl", action, "agent-worker"], check=False)
        proc = await run_cmd(["systemctl", action, "agent"], check=False)
    return {
        "action": action,
        "ok": proc.returncode == 0,
        "worker_ok": worker_proc.returncode == 0,
        "worker_installed": worker_installed,
        "stdout": (proc.stdout or "").strip(),
        "stderr": (proc.stderr or "").strip(),
        "worker_stdout": (worker_proc.stdout or "").strip(),
        "worker_stderr": (worker_proc.stderr or "").strip(),
        "code": proc.returncode,
    }


async def service_is_active() -> bool:
    if not which("systemctl"):
        return False
    proc = await run_cmd(["systemctl", "is-active", "agent"], check=False)
    return (proc.stdout or "").strip() == "active"


async def service_logs(limit: int = 16) -> list[str]:
    if not which("journalctl"):
        return []
    proc = await run_cmd(
        ["journalctl", "-u", "agent", "-n", str(max(1, limit)), "--no-pager", "-o", "short-iso"],
        check=False,
    )
    return [line.rstrip() for line in (proc.stdout or "").splitlines() if line.strip()]
