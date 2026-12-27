from __future__ import annotations

import shutil
import sys
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Callable

import httpx

from agent import __version__
from agent.asyncutil import run_sync
from agent.errors import AgentError
from agent.ops import (
    KNOWN_CORES,
    generate_token,
    install_core,
    run_cmd,
    service_action,
    service_is_active,
    service_logs,
    which,
    write_env_file,
)
from agent.tui import (
    BOLD,
    BLUE,
    CYAN,
    Choice,
    DIM,
    GREEN,
    MAGENTA,
    RED,
    TAGLINE,
    WHITE,
    YELLOW,
    clear_screen,
    confirm,
    double_line,
    enable_ansi,
    is_interactive,
    kv,
    logo,
    multi_select,
    paint,
    pause,
    prompt_text,
    select,
    show_cursor,
)

GITHUB_REPO = "LordDeveloper/agent"

_host_cache: dict[str, str] | None = None


def _print(text: str = "") -> None:
    print(text)


def _print_block(text: str, *, max_lines: int = 20, color: str = WHITE) -> None:
    lines = [line.rstrip() for line in str(text).splitlines() if line.strip()]
    for line in lines[:max_lines]:
        _print(paint(f"  {line}", color))


def _host_info() -> dict[str, str]:
    global _host_cache
    if _host_cache is not None:
        return _host_cache
    info = {
        "ip": "unavailable",
        "location": "unavailable",
        "org": "unavailable",
    }
    try:
        from agent.asyncutil import run_sync

        async def _fetch() -> dict:
            async with httpx.AsyncClient(timeout=2.5) as client:
                response = await client.get("https://ipinfo.io/json")
                return response.json()

        payload = run_sync(_fetch())
        city = str(payload.get("city") or "").strip()
        country = str(payload.get("country") or "").strip()
        location = ", ".join(part for part in (city, country) if part) or "unavailable"
        info = {
            "ip": str(payload.get("ip") or "unavailable"),
            "location": location,
            "org": str(payload.get("org") or "unavailable"),
        }
    except Exception:
        pass
    _host_cache = info
    return info


def _service_state() -> tuple[str, str]:
    try:
        if run_sync(service_is_active()):
            return "Running", GREEN
        return "Stopped", RED
    except AgentError:
        return "Unavailable", YELLOW


def _core_installed(name: str) -> bool:
    if name == "xray":
        return Path("/usr/local/bin/xray").is_file() or which("xray") is not None
    if name == "wireguard":
        return which("wg") is not None
    if name == "amnezia":
        return which("awg") is not None and which("awg-quick") is not None
    if name == "l2tp":
        return which("xl2tpd") is not None and (
            which("ipsec") is not None or Path("/usr/sbin/ipsec").is_file()
        )
    if name == "openvpn":
        return which("openvpn") is not None
    return False


_CORE_LABELS = {
    "xray": "Xray",
    "wireguard": "WireGuard",
    "amnezia": "Amnezia",
    "l2tp": "L2TP",
    "openvpn": "OpenVPN",
}


def _core_label(name: str) -> str:
    return _CORE_LABELS.get(name, name.capitalize())


def _enabled_cores() -> set[str]:
    try:
        from agent.config import load_settings

        return set(load_settings().cores())
    except Exception:
        return set()


def _core_state(name: str) -> tuple[str, str]:
    enabled = name in _enabled_cores()
    installed = _core_installed(name)
    if enabled and installed:
        return "Enabled", GREEN
    if enabled:
        return "Enabled (missing binary)", YELLOW
    if installed:
        return "Installed (disabled)", YELLOW
    return "Disabled", DIM


def render_header(subtitle: str | None = None) -> None:
    clear_screen()
    _print(paint(logo(), CYAN))
    _print()
    _print(paint(f"  {TAGLINE}", WHITE))
    if subtitle:
        _print(paint(f"  {subtitle}", DIM))
    _print()
    _print(double_line())
    _print(kv("Script Version", f"v{__version__}", GREEN))
    _print(kv("GitHub", GITHUB_REPO, GREEN))
    _print(double_line())

    host = _host_info()
    _print(kv("IP Address", host["ip"], MAGENTA))
    _print(kv("Location", host["location"], WHITE))
    _print(kv("Datacenter", host["org"], WHITE))
    svc, svc_color = _service_state()
    _print(kv("Agent service", svc, svc_color))
    for core in KNOWN_CORES:
        state, color = _core_state(core)
        _print(kv(_core_label(core), state, color))
    _print(double_line())
    _print()


def _run_action(title: str, fn: Callable[[], None]) -> None:
    render_header(title)
    try:
        fn()
    except AgentError as exc:
        _print(paint(f"\n  {exc.message}", RED))
    except KeyboardInterrupt:
        _print(paint("\n  Cancelled.", YELLOW))
    pause()


def _show_agent_status() -> None:
    from agent.runtime import open_runtime

    runtime = open_runtime()
    try:
        enabled = ", ".join(runtime.settings.cores()) or "-"
        _print(kv("Listen", runtime.settings.listen, CYAN))
        _print(kv("Enabled cores", enabled, GREEN))
        _print()
        for info in run_sync(runtime.registry.list_cores()):
            bits = [
                "installed" if info.installed else "missing",
                "running" if info.running else "stopped",
            ]
            version = info.version or "-"
            color = GREEN if info.running else YELLOW
            _print(paint(f"  {info.label:<12} {version}  ({', '.join(bits)})", color))
    finally:
        run_sync(runtime.close())


def _show_core_list() -> None:
    _show_agent_status()


def _factory_reset_action() -> None:
    from agent.factory_reset import RESET_WARNING, confirmation_accepted, factory_reset

    _print()
    for line in RESET_WARNING.splitlines():
        _print(paint(f"  {line}", YELLOW))
    typed = prompt_text("Type CONFIRM to wipe the database and settings")
    if not confirmation_accepted(typed):
        _print(paint("  Reset cancelled.", DIM))
        pause()
        return

    def _run() -> None:
        result = run_sync(factory_reset())
        _print(kv("Result", "ok" if result.get("ok") else "failed", GREEN if result.get("ok") else RED))
        removed = result.get("removed") or []
        _print(kv("Removed", str(len(removed)), CYAN))
        for path in removed[:12]:
            _print(paint(f"  {path}", DIM))
        _print(kv("Service", "restarted" if result.get("service_restarted") else "left stopped", WHITE))

    _run_action("Factory reset", _run)


def _show_service_reload_progress(label: str, done: int, total: int) -> None:
    if total > 0:
        step = min(max(1, done), total)
        _print(paint(f"  [{step}/{total}] {label}", CYAN))
    else:
        _print(paint(f"  {label}", CYAN))


def _show_service_reload() -> None:
    from agent.runtime import open_runtime
    from agent.service_reload import reload_stored_services

    runtime = open_runtime()
    try:
        _print(paint("  Syncing cores from stored data…", DIM))
        report = run_sync(
            reload_stored_services(
                runtime.settings,
                runtime.store,
                runtime.registry,
                progress=_show_service_reload_progress,
            )
        )
    finally:
        run_sync(runtime.close())
    _print()
    _print_reload_report(report)


def _print_reload_report(report: dict) -> None:
    ok = bool(report.get("ok"))
    _print(kv("Result", "ok" if ok else "failed", GREEN if ok else RED))
    for name, row in (report.get("cores") or {}).items():
        if not isinstance(row, dict):
            continue
        if row.get("skipped"):
            color = DIM
            state = "skipped"
        elif row.get("ok"):
            color = GREEN
            state = "ok"
        else:
            color = RED
            state = "failed"
        detail = _reload_detail(row)
        line = f"  {name:<12} {state}"
        if detail:
            line += f"  {detail}"
        _print(paint(line, color))
        error = str(row.get("error") or row.get("detail") or "").strip()
        if error and not row.get("ok"):
            _print(paint(f"    {error}", RED))
        sync = row.get("sync")
        if isinstance(sync, dict):
            for item in sync.get("errors") or []:
                _print(paint(f"    {item}", RED))
        for item in row.get("failed") or []:
            if not isinstance(item, dict):
                continue
            label = item.get("name") or item.get("iface") or item.get("unit") or "item"
            _print(paint(f"    {label}: {item.get('error') or 'failed'}", RED))


def _reload_detail(row: dict) -> str:
    parts: list[str] = []
    if row.get("skipped"):
        reason = str(row.get("reason") or "").strip()
        return reason
    for key in (
        "brought_up",
        "synced",
        "started",
        "kept",
        "rebuilt",
        "restored",
        "persisted",
        "removed_extra",
        "removed_peers",
        "removed_disabled",
        "added_runtime",
        "companions_removed",
    ):
        value = row.get(key)
        if isinstance(value, list) and value:
            parts.append(f"{key}={','.join(str(item) for item in value)}")
        elif key == "started" and value is True:
            parts.append("started")
        elif isinstance(value, int) and value and key.startswith(("removed", "added", "companions")):
            parts.append(f"{key}={value}")
    if row.get("already_running"):
        parts.append("already running")
    if row.get("recovered_from_runtime"):
        parts.append("config recovered from running xray")
    if row.get("imported"):
        parts.append("config imported")
    servers = row.get("servers")
    if isinstance(servers, int) and servers:
        parts.append(f"servers={servers}")
    rules = row.get("rules")
    if isinstance(rules, int):
        parts.append(f"rules={rules}")
    return "  ".join(parts)


def _show_service_action(action: str) -> None:
    if action == "status":
        active = run_sync(service_is_active())
        _print(kv("Active", "running" if active else "stopped", GREEN if active else RED))
        logs = run_sync(service_logs(12))
        if logs:
            _print()
            _print(paint("  Recent logs:", DIM))
            for line in logs:
                _print(paint(f"  {line}", WHITE))
        return

    result = run_sync(service_action(action))
    ok = bool(result.get("ok", True))
    _print(kv("Result", "ok" if ok else "failed", GREEN if ok else RED))
    if result.get("unit"):
        _print(kv("Unit", str(result["unit"]), CYAN))
    if result.get("stdout"):
        _print()
        _print_block(str(result["stdout"]), max_lines=16)
    if result.get("stderr"):
        _print()
        _print_block(str(result["stderr"]), max_lines=8, color=RED)


def _show_install(name: str, *, force: bool = False, tag: str | None = None) -> None:
    result = run_sync(install_core(name, force=force, tag=tag))
    _print(kv("Core", str(result.get("core") or name), CYAN))
    _print(kv("Installed", "yes" if result.get("installed") else "no", GREEN))
    if result.get("release_tag") or result.get("tag"):
        _print(kv("Release", str(result.get("release_tag") or result.get("tag")), CYAN))
    if result.get("asset"):
        _print(kv("Asset", str(result["asset"]), DIM))
    if result.get("version"):
        _print(kv("Version", str(result["version"]), WHITE))
    if result.get("message"):
        _print(kv("Message", str(result["message"]), WHITE))
    if result.get("binary"):
        _print(kv("Binary", str(result["binary"]), DIM))


def _show_xray_status() -> None:
    from agent.xray_service import binary_has_httpapi

    binary = Path(os.environ.get("XRAY_BINARY", "/usr/local/bin/xray"))
    path = binary if binary.is_file() else Path(which("xray") or "")
    if not path.is_file():
        _print(paint("  Xray binary not installed.", YELLOW))
        return

    _print(kv("Binary", str(path), CYAN))
    capable = binary_has_httpapi(path)
    _print(kv("HTTP API", "yes" if capable else "no", GREEN if capable else RED))
    try:
        proc = run_sync(run_cmd([str(path), "version"], check=False, timeout=15))
        version = (proc.stdout or proc.stderr or "").strip().split("\n")[0] or "-"
    except OSError:
        version = "-"
    _print(kv("Version", version, WHITE))
    _show_core_runtime_status("xray")


def _show_core_runtime_status(name: str) -> None:
    from agent.runtime import open_runtime

    label = _core_label(name)
    runtime = open_runtime()
    try:
        enabled = name in set(runtime.settings.cores())
        _print(kv("Enabled in .env", "yes" if enabled else "no", GREEN if enabled else YELLOW))
        try:
            driver = runtime.registry.get(name, require_enabled=False)
        except Exception as exc:
            _print(paint(f"  {label} driver unavailable: {exc}", YELLOW))
            return

        installed = bool(driver.installed())
        running = bool(run_sync(driver.running()))
        version = run_sync(driver.version()) or "-"
        _print(kv("Installed", "yes" if installed else "no", GREEN if installed else RED))
        _print(kv("Running", "yes" if running else "no", GREEN if running else RED))
        _print(kv("Version", version, WHITE))
    finally:
        run_sync(runtime.close())


def _core_waiting_for_server(result: object) -> bool:
    return (
        isinstance(result, dict)
        and result.get("servers") == 0
        and result.get("running") is False
    )


def _print_core_lifecycle(label: str, verb: str, result: object) -> None:
    if _core_waiting_for_server(result):
        _print(paint(
            f"  {label} is installed. No server is stored yet, so nothing was {verb}.",
            YELLOW,
        ))
        _print(paint(
            "  The panel writes the server during transfer; reload starts it after that.",
            DIM,
        ))
        return
    status = result.get("status") if isinstance(result, dict) else None
    if status == "no_interfaces":
        _print(paint(f"  {label}: no interfaces are configured; nothing was {verb}.", YELLOW))
    elif status == "no_op":
        _print(paint(f"  {label}: interfaces are already in the requested state.", YELLOW))
    elif isinstance(result, dict) and result.get("ok") is False:
        message = "partially completed" if status == "partial_failure" else "failed"
        _print(paint(f"  {label} operation {message}.", RED))
    else:
        _print(paint(f"  {label} {verb}.", GREEN))
    if isinstance(result, dict) and result:
        for key, value in result.items():
            if key in {"enabled", "restarted"}:
                continue
            _print(kv(str(key), str(value), DIM))


def _show_core_start(name: str) -> None:
    _show_core_lifecycle(name, restart=False)


def _show_core_restart(name: str) -> None:
    _show_core_lifecycle(name, restart=True)


def _show_core_lifecycle(name: str, *, restart: bool) -> None:
    from agent.config import default_env_paths, load_settings
    from agent.ops import set_env_value
    from agent.runtime import open_runtime

    label = _core_label(name)
    runtime = open_runtime()
    restart_agent = False
    try:
        driver = runtime.registry.get(name, require_enabled=False)
        if not driver.installed():
            _print(paint(f"  {label} is not installed. Use Install first.", YELLOW))
            return
        cores = runtime.settings.cores()
        if name not in cores:
            if name == "amnezia":
                if restart:
                    _print(paint(f"  {label} is disabled. Use Start to enable it.", YELLOW))
                    return
                paths = default_env_paths()
                env_path = next((path for path in paths if path.is_file()), paths[0])
                set_env_value(env_path, "ENABLED_CORES", ",".join([*cores, name]))
                if name not in load_settings(env_path).cores():
                    _print(paint(f"  {label} is saved in {env_path}, but ENABLED_CORES is overridden by the process environment.", RED))
                    return
                restart_agent = run_sync(service_is_active())
                _print(paint(f"  {label} enabled in {env_path}.", GREEN))
            else:
                _print(paint(f"  Warning: {label} is not in ENABLED_CORES — API routes stay off until you add it.", YELLOW))
        result = run_sync(driver.restart() if restart else driver.enable())
        _print_core_lifecycle(label, "restarted" if restart else "started", result)
    finally:
        run_sync(runtime.close())

    if restart_agent:
        result = run_sync(service_action("restart"))
        if not result.get("ok") or not result.get("worker_ok"):
            detail = result.get("stderr") or result.get("worker_stderr") or "unknown error"
            _print(paint(f"  Agent service reload failed: {detail}", RED))


def _openvpn_reset_action() -> None:
    _print()
    _print(paint("  This stops every OpenVPN unit, deletes /etc/openvpn/server,", YELLOW))
    _print(paint("  staging PKI, and stored servers. The panel then syncs from scratch.", YELLOW))
    if not confirm("Wipe OpenVPN on this node?", default=False):
        return
    typed = prompt_text("Type CONFIRM to continue")
    if str(typed or "").strip() != "CONFIRM":
        _print(paint("  Reset cancelled.", DIM))
        pause()
        return
    _run_action("Reset OpenVPN", _show_openvpn_reset)


def _show_openvpn_reset() -> None:
    from agent.runtime import open_runtime

    runtime = open_runtime()
    try:
        driver = runtime.registry.get("openvpn", require_enabled=False)
        result = run_sync(driver.reset_runtime())
        _print(kv("Result", "ok" if result.get("ok") else "failed", GREEN if result.get("ok") else RED))
        removed = result.get("servers_removed") or []
        _print(kv("Servers removed", str(len(removed)), CYAN))
        for sid in removed[:12]:
            _print(paint(f"  server {sid}", DIM))
        files = result.get("removed") or []
        _print(kv("Files removed", str(len(files)), CYAN))
        for path in files[:12]:
            _print(paint(f"  {path}", DIM))
        _print(paint("  Re-run panel server sync to recreate OpenVPN from zero.", WHITE))
    finally:
        run_sync(runtime.close())


def _show_openvpn_create_server() -> None:
    from agent.runtime import open_runtime

    runtime = open_runtime()
    try:
        driver = runtime.registry.get("openvpn", require_enabled=False)
        server = run_sync(driver.create_server({}))
        _print(paint("  OpenVPN server created.", GREEN))
        for key in ("id", "name", "listen_port", "proto", "subnet", "tun_dev"):
            if isinstance(server, dict) and key in server:
                _print(kv(str(key), str(server[key]), DIM))
    finally:
        run_sync(runtime.close())


def _openvpn_certificates_menu() -> None:
    while True:
        render_header("OpenVPN / Certificates")
        picked = select(
            [
                Choice("export", "Export", GREEN, "1"),
                Choice("import", "Import", CYAN, "2"),
                Choice("back", "Back", WHITE, "0"),
            ]
        )
        if picked in {None, "back"}:
            return
        if picked == "export":
            _openvpn_export_certificates()
            continue
        if picked == "import":
            _openvpn_import_certificates()


def _openvpn_export_certificates() -> None:
    from agent.support.openvpn_certificates import export_bundle, resolve_export_path

    raw = prompt_text("Export path", default="~")
    path = resolve_export_path(raw)
    rewrite = False
    if path.exists():
        rewrite = confirm(f"Rewrite {path}?", default=False)
        if not rewrite:
            _print(paint("  Export cancelled.", YELLOW))
            pause()
            return

    def _run() -> None:
        from agent.runtime import open_runtime

        runtime = open_runtime()
        try:
            result = export_bundle(runtime.store, runtime.settings, raw, rewrite=rewrite or not path.exists())
        finally:
            run_sync(runtime.close())
        _print(paint(f"  Wrote {result['servers']} server certificate set(s).", GREEN))
        _print(kv("Path", str(result["path"]), CYAN))

    _run_action("Export OpenVPN certificates", _run)


def _openvpn_import_certificates() -> None:
    raw = prompt_text("Bundle path", default="")
    if not str(raw or "").strip():
        _print(paint("  Path is required.", YELLOW))
        pause()
        return
    rewrite = confirm("Rewrite existing certificates?", default=True)

    def _run() -> None:
        from agent.runtime import open_runtime
        from agent.support.openvpn_certificates import import_bundle

        runtime = open_runtime()
        try:
            result = import_bundle(runtime.store, runtime.settings, raw, rewrite=rewrite)
        finally:
            run_sync(runtime.close())
        _print(paint(f"  Imported {result['servers']} server certificate set(s).", GREEN))
        _print(kv("Written", str(result["written"]), CYAN))
        _print(kv("Skipped", str(result["skipped"]), DIM))
        restarted = result.get("restarted") or []
        if restarted:
            _print(kv("Restarted", ", ".join(restarted), GREEN))

    _run_action("Import OpenVPN certificates", _run)


def _core_ops_menu(name: str) -> None:
    label = _core_label(name)
    while True:
        render_header(label)
        choices = []
        if name == "xray":
            choices.extend(
                [
                    Choice("latest", "Install / update latest release", GREEN, "1"),
                    Choice("tag", "Install custom tag", CYAN, "2"),
                    Choice("start", "Start", GREEN, "3"),
                    Choice("restart", "Restart", YELLOW, "4"),
                    Choice("status", "Status", WHITE, "5"),
                    Choice("back", "Back", WHITE, "0"),
                ]
            )
        elif name == "openvpn":
            choices.extend(
                [
                    Choice("install", f"Install {label}", GREEN, "1"),
                    Choice("create", "Create Server", CYAN, "2"),
                    Choice("start", "Start", GREEN, "3"),
                    Choice("restart", "Restart", YELLOW, "4"),
                    Choice("status", "Status", WHITE, "5"),
                    Choice("reset", "Reset (wipe PKI + resync from scratch)", RED, "r"),
                    Choice("certificates", "Certificates", CYAN, "c"),
                    Choice("back", "Back", WHITE, "0"),
                ]
            )
        else:
            choices.extend(
                [
                    Choice("install", f"Install {label}", GREEN, "1"),
                    Choice("start", "Start", GREEN, "2"),
                    Choice("restart", "Restart", YELLOW, "3"),
                    Choice("status", "Status", WHITE, "4"),
                    Choice("back", "Back", WHITE, "0"),
                ]
            )

        picked = select(choices)
        if picked in {None, "back"}:
            return

        if picked == "status":
            if name == "xray":
                _run_action(f"{label} status", _show_xray_status)
            else:
                _run_action(f"{label} status", lambda n=name: _show_core_runtime_status(n))
            continue

        if picked == "start":
            if not confirm(f"Start {label} now?", default=True):
                continue
            _run_action(f"Start {label}", lambda n=name: _show_core_start(n))
            continue

        if picked == "restart":
            if not confirm(f"Restart {label} now?", default=True):
                continue
            _run_action(f"Restart {label}", lambda n=name: _show_core_restart(n))
            continue

        if picked == "create":
            if not confirm("Create an OpenVPN server?", default=True):
                continue
            _run_action("Create OpenVPN server", _show_openvpn_create_server)
            continue

        if picked == "reset":
            _openvpn_reset_action()
            continue

        if picked == "certificates":
            _openvpn_certificates_menu()
            continue

        if picked == "install":
            if not confirm(f"Install {label} on this host?", default=True):
                continue
            _run_action(f"Install {label}", lambda n=name: _show_install(n))
            continue

        if picked == "latest":
            if not confirm("Download latest LordDeveloper/xray release for this host?", default=True):
                continue
            _run_action(
                "Install Xray (latest)",
                lambda: _show_install("xray", force=True),
            )
            continue

        if picked == "tag":
            tag = prompt_text("Release tag (e.g. v1.0.7)", default="")
            tag = (tag or "").strip()
            if not tag:
                _print(paint("  Tag is required.", YELLOW))
                pause()
                continue
            if not confirm(f"Install Xray release [{tag}]?", default=True):
                continue
            _run_action(
                f"Install Xray ({tag})",
                lambda t=tag: _show_install("xray", force=True, tag=t),
            )


def _xray_menu() -> None:
    _core_ops_menu("xray")


def _cores_menu() -> None:
    while True:
        render_header("Cores")
        picked = select(
            [
                Choice("list", "List cores", CYAN, "1"),
                Choice("xray", "Xray", GREEN, "2"),
                Choice("wireguard", "WireGuard", GREEN, "3"),
                Choice("amnezia", "Amnezia", GREEN, "4"),
                Choice("l2tp", "L2TP", GREEN, "5"),
                Choice("openvpn", "OpenVPN", GREEN, "6"),
                Choice("back", "Back", WHITE, "0"),
            ]
        )
        if picked in {None, "back"}:
            return
        if picked == "list":
            _run_action("Core list", _show_core_list)
            continue
        _core_ops_menu(picked)


def _bytes_label(value: int) -> str:
    size = max(0, int(value))
    if size < 1024:
        return f"{size} B"
    units = ("KiB", "MiB", "GiB", "TiB")
    scaled = float(size)
    for unit in units:
        scaled /= 1024.0
        if scaled < 1024.0 or unit == units[-1]:
            return f"{scaled:.2f} {unit}"
    return f"{size} B"


def _fit(text: str, width: int) -> str:
    flat = " ".join(str(text).split()) or "—"
    if len(flat) <= width:
        return flat
    if width <= 3:
        return flat[:width]
    return flat[: width - 3] + "..."


def _show_stats(*, online_only: bool) -> None:
    from agent.runtime import open_runtime

    runtime = open_runtime()
    try:
        if online_only:
            users = run_sync(runtime.registry.online_traffic())
            _print()
            _print(f"  {paint('ONLINE', BOLD + CYAN)}  {paint(str(len(users)), GREEN)}")
            _print(f"  {paint('─' * 72, DIM)}")
            if not users:
                _print(paint("  No one is online.", DIM))
                return
            _print(
                "  "
                + paint(
                    f"{'user':<36}  {'up':>12}  {'down':>12}  {'sessions':>8}",
                    DIM,
                )
            )
            for email, traffic in sorted(users.items()):
                up = _bytes_label(int(traffic.get("uplink") or 0))
                down = _bytes_label(int(traffic.get("downlink") or 0))
                sessions = traffic.get("sessions")
                session_label = "—" if sessions is None else str(sessions)
                _print(
                    f"  {paint(f'{_fit(email, 36):<36}', WHITE)}  {up:>12}  {down:>12}  {session_label:>8}"
                )
            return

        snapshot = run_sync(runtime.registry.usage_snapshot())
        _print()
        _print(f"  {paint('USAGE', BOLD + CYAN)}")
        _print(f"  {paint('─' * 72, DIM)}")
        if not snapshot.inbounds:
            _print(paint("  No usage data.", DIM))
            return
        for inbound in snapshot.inbounds:
            clients = list(inbound.clients or [])
            _print()
            _print(f"  {paint(_fit(inbound.tag or '—', 24), BOLD + CYAN)}  {paint(f'{len(clients)} clients', DIM)}")
            _print(
                f"    {paint('in', DIM)} {paint(_bytes_label(int(inbound.incoming or 0)), WHITE)}"
                f"    {paint('out', DIM)} {paint(_bytes_label(int(inbound.outgoing or 0)), WHITE)}"
            )
            if not clients:
                continue
            _print(
                "    "
                + paint(f"{'client':<32}  {'in':>12}  {'out':>12}", DIM)
            )
            for client in clients:
                label = client.email or client.id or "—"
                _print(
                    f"    {_fit(label, 32):<32}  "
                    f"{_bytes_label(int(client.incoming or 0)):>12}  "
                    f"{_bytes_label(int(client.outgoing or 0)):>12}"
                )
    finally:
        run_sync(runtime.close())


def _show_update(*, check: bool, force: bool) -> None:
    from agent.update import check_for_update, perform_update

    if check:
        payload = check_for_update()
        _print(kv("Current", f"v{payload.get('current_version')}", CYAN))
        _print(kv("Latest", f"v{payload.get('latest_version')}", GREEN))
        if payload.get("update_available"):
            _print(paint("  A newer release is available.", YELLOW))
        else:
            _print(paint("  Already up to date.", GREEN))
        return

    payload = perform_update(force=force, restart=True)
    _print(kv("Current", f"v{payload.get('previous_version') or payload.get('current_version')}", CYAN))
    _print(kv("Latest", f"v{payload.get('installed_version') or payload.get('latest_version')}", GREEN))
    if payload.get("updated"):
        _print(paint("  Agent binary updated.", GREEN))
    else:
        _print(paint(f"  {payload.get('message') or 'Already up to date.'}", GREEN))


def _show_token(*, write: bool) -> None:
    from agent.ops import set_env_value

    token = generate_token()
    _print(kv("Token", token, YELLOW))
    if not write:
        return
    env_path = Path("/etc/agent/.env")
    written = set_env_value(env_path, "AUTH_TOKEN", token)
    _print(kv("Wrote", str(written.get("path") or env_path), GREEN))
    _print(paint("  Restart service to apply: Service → Restart", DIM))


def _wizard() -> None:
    render_header("Setup wizard")
    env_path = Path(prompt_text("Env file", "/etc/agent/.env") or "/etc/agent/.env")
    listen = prompt_text("Listen", "0.0.0.0:8443")
    data_dir = prompt_text("Data dir", "/var/lib/agent")
    token_in = prompt_text("Auth token (empty = auto)", "")
    token = token_in or generate_token()

    _print(paint("\n  Enable cores (Space to toggle):", WHITE))
    cores = multi_select(
        [
            Choice("xray", "Xray", CYAN),
            Choice("wireguard", "WireGuard", GREEN),
            Choice("amnezia", "Amnezia", BLUE),
            Choice("l2tp", "L2TP", GREEN),
            Choice("openvpn", "OpenVPN", GREEN),
        ],
        selected={"xray"},
    )
    if not cores:
        cores = ["xray"]

    if confirm("Install selected cores now?", default=False):
        for core in cores:
            _print(paint(f"  Installing {core}...", CYAN))
            try:
                result = run_sync(install_core(core))
                _print(paint(f"  ok: {result.get('message')}", GREEN))
            except AgentError as exc:
                _print(paint(f"  failed: {exc.message}", RED))

    write_env_file(env_path, listen=listen, token=token, data_dir=data_dir, cores=cores)
    _print(paint(f"\n  Wrote {env_path}", GREEN))
    _print(kv("Token", token, YELLOW))

    if confirm("Install and restart systemd service?", default=False):
        try:
            run_sync(service_action("install"))
            run_sync(service_action("restart"))
            _print(paint("  Service installed and restarted.", GREEN))
        except AgentError as exc:
            _print(paint(f"  Service setup failed: {exc.message}", RED))


def _service_menu() -> None:
    while True:
        render_header("Service")
        picked = select(
            [
                Choice("status", "Status", CYAN, "1"),
                Choice("install", "Install unit", GREEN, "2"),
                Choice("start", "Start", GREEN, "3"),
                Choice("stop", "Stop", RED, "4"),
                Choice("restart", "Restart", YELLOW, "5"),
                Choice("reload", "Reload", YELLOW, "6"),
                Choice("enable", "Enable on boot", WHITE, "7"),
                Choice("disable", "Disable on boot", WHITE, "8"),
                Choice("uninstall", "Remove unit", RED, "9"),
                Choice("serve", "Start API (foreground)", BLUE, "s"),
                Choice("reset", "Factory reset", RED, "r"),
                Choice("back", "Back", WHITE, "0"),
            ]
        )
        if picked in {None, "back"}:
            return
        if picked == "reload":
            if not confirm(
                "Reload from stored data? Regenerates core configs, syncs runtime, "
                "removes extra peers/users/clients, and starts stopped services.",
                default=True,
            ):
                continue
            _run_action("Service reload", _show_service_reload)
            continue
        if picked == "serve":
            from agent.cli import cmd_serve

            _run_action("API server", lambda: cmd_serve(SimpleNamespace(env_file=None, host=None, port=None)))
            continue
        if picked == "reset":
            _factory_reset_action()
            continue
        if picked in {"uninstall", "stop"} and not confirm(f"{picked.capitalize()} agent service?", default=False):
            continue
        _run_action(f"Service {picked}", lambda action=picked: _show_service_action(action))


def _reset_pending_volume_queue() -> None:
    from agent.runtime import open_runtime
    from agent.support.volume_billing_watch import collect_volume_billing_snapshot, print_pending_queue_summary
    from agent.traffic.service import TrafficService
    from agent.tui import confirm

    runtime = open_runtime()
    try:
        traffic = TrafficService(runtime.store)
        snapshot = run_sync(
            collect_volume_billing_snapshot(
                traffic,
                runtime.settings,
                pending_limit=0,
                registry=runtime.registry,
            )
        )
        chunks = int(snapshot.get("pending_chunks") or 0)
        clients = int(snapshot.get("pending_clients") or 0)
        if chunks <= 0 and clients <= 0:
            _print(paint("  Pending queue is already empty.", GREEN))
            return
        _print(
            kv(
                "Unacked",
                f"{clients} clients · {chunks} chunks · {snapshot.get('pending_bytes_label')}",
                YELLOW,
            )
        )
        _print(paint("  Preview:", DIM))
        print_pending_queue_summary(snapshot, limit=0)
        _print()
        if not confirm(
            "Clear ALL pending volume rows? The panel will not bill this traffic.",
            default=False,
        ):
            _print(paint("  Cancelled.", DIM))
            return
        cleared = run_sync(traffic.clear_pending_queue(runtime.registry))
        _print(
            kv(
                "Cleared",
                f"{cleared.get('chunks_deleted')} chunks · {cleared.get('clients_cleared')} clients",
                GREEN,
            )
        )
    finally:
        run_sync(runtime.close())


def _show_volume_billing_watch() -> None:
    from agent.cli import cmd_stats_volume_watch

    cmd_stats_volume_watch(
        SimpleNamespace(
            env_file=None,
            interval=2.0,
            once=False,
            json=False,
            pending_limit=0,
            all_pending=False,
            log_lines=40,
        )
    )


def _show_total_client_bandwidth() -> None:
    from agent.runtime import open_runtime
    from agent.traffic.service import TrafficService

    runtime = open_runtime()
    try:
        bandwidth = run_sync(TrafficService(runtime.store).client_bandwidth(
            runtime.settings.traffic_sample_interval,
        ))
        if bandwidth is None:
            _print(paint("  Waiting for a fresh traffic sample from the worker.", YELLOW))
            return
        _print(kv("Download", f"{bandwidth['download_mbps']:.2f} Mbps", CYAN))
        _print(kv("Upload", f"{bandwidth['upload_mbps']:.2f} Mbps", GREEN))
    finally:
        run_sync(runtime.close())


def _stats_menu() -> None:
    while True:
        render_header("Stats")
        picked = select(
            [
                Choice("snapshot", "Usage snapshot", CYAN, "1"),
                Choice("online", "Online users", GREEN, "2"),
                Choice("volume_watch", "Volume billing (live)", YELLOW, "3"),
                Choice("pending_reset", "Reset pending volume queue", RED, "4"),
                Choice("bandwidth", "Total client bandwidth", CYAN, "5"),
                Choice("back", "Back", WHITE, "0"),
            ]
        )
        if picked in {None, "back"}:
            return
        if picked == "volume_watch":
            _run_action("Volume billing (live)", _show_volume_billing_watch)
            continue
        if picked == "bandwidth":
            _run_action("Total client bandwidth", _show_total_client_bandwidth)
            continue
        if picked == "pending_reset":
            _run_action("Reset pending queue", _reset_pending_volume_queue)
            continue
        _run_action(
            "Online users" if picked == "online" else "Usage snapshot",
            lambda online=picked == "online": _show_stats(online_only=online),
        )


def _update_menu() -> None:
    while True:
        render_header("Update")
        picked = select(
            [
                Choice("check", "Check for update", CYAN, "1"),
                Choice("update", "Update now", GREEN, "2"),
                Choice("force", "Force reinstall latest", YELLOW, "3"),
                Choice("back", "Back", WHITE, "0"),
            ]
        )
        if picked in {None, "back"}:
            return
        if picked != "check" and not confirm("Download and install the latest agent release?", default=True):
            continue
        _run_action(
            "Update agent",
            lambda check=picked == "check", force=picked == "force": _show_update(check=check, force=force),
        )


def _tls_menu() -> None:
    while True:
        render_header("TLS Certificates")
        picked = select(
            [
                Choice("status", "Status", CYAN, "1"),
                Choice("install_acme", "Install acme.sh", GREEN, "2"),
                Choice("install_certbot", "Install certbot", GREEN, "3"),
                Choice("issue", "Issue certificate", YELLOW, "4"),
                Choice("renew", "Renew certificate", YELLOW, "5"),
                Choice("list", "List certificates", WHITE, "6"),
                Choice("revoke", "Revoke certificate", RED, "7"),
                Choice("back", "Back", WHITE, "0"),
            ]
        )
        if picked in {None, "back"}:
            return
        if picked == "status":
            _run_action("TLS Status", _show_tls_status)
        elif picked == "install_acme":
            _run_action("Install acme.sh", _show_tls_install_acme)
        elif picked == "install_certbot":
            _run_action("Install certbot", _show_tls_install_certbot)
        elif picked == "issue":
            _tls_issue_flow()
        elif picked == "renew":
            _tls_renew_flow()
        elif picked == "list":
            _run_action("Certificates", _show_tls_list)
        elif picked == "revoke":
            _tls_revoke_flow()


def _show_tls_status() -> None:
    from agent.tls import acme_installed, certbot_installed
    _print(kv("acme.sh", "installed" if acme_installed() else "not installed", GREEN if acme_installed() else RED))
    _print(kv("certbot", "installed" if certbot_installed() else "not installed", GREEN if certbot_installed() else RED))


def _show_tls_install_acme() -> None:
    from agent.tls import ensure_acme
    email = prompt_text("Email (optional)", "")
    result = run_sync(ensure_acme(email=email))
    _print(kv("Path", str(result.get('path', '-')), GREEN))
    _print(kv("Downloaded", "yes" if result.get('downloaded') else "already present", CYAN))


def _show_tls_install_certbot() -> None:
    from agent.tls import ensure_certbot
    result = run_sync(ensure_certbot())
    _print(kv("Path", str(result.get('path', '-')), GREEN))
    _print(kv("Downloaded", "yes" if result.get('downloaded') else "already present", CYAN))


def _tls_issue_flow() -> None:
    render_header("Issue TLS Certificate")
    domain = prompt_text("Domain", "")
    if not domain:
        _print(paint("  Domain is required.", RED))
        pause()
        return

    tool = select(
        [
            Choice("acme", "acme.sh", CYAN, "1"),
            Choice("certbot", "certbot", GREEN, "2"),
        ]
    ) or "acme"

    method = select(
        [
            Choice("standalone", "Standalone (port 80)", CYAN, "1"),
            Choice("dns_cloudflare", "DNS Cloudflare", GREEN, "2"),
        ]
    ) or "standalone"

    cf_token = None
    if method == "dns_cloudflare":
        cf_token = prompt_text("Cloudflare API Token", "")

    force = confirm("Force re-issue?", default=False)

    def _do():
        from agent.tls import issue_cert
        result = run_sync(issue_cert(domain=domain, method=method, cf_token=cf_token, force=force, tool=tool))
        _print(kv("Domain", result.get('domain', '-'), CYAN))
        _print(kv("Tool", result.get('tool', '-'), WHITE))
        _print(kv("Issued", "yes" if result.get('issued') else "cached", GREEN))
        _print(kv("Cert", result.get('cert_file', '-'), DIM))
        _print(kv("Key", result.get('key_file', '-'), DIM))

    _run_action("Issue certificate", _do)


def _tls_renew_flow() -> None:
    render_header("Renew TLS Certificate")
    domain = prompt_text("Domain", "")
    if not domain:
        _print(paint("  Domain is required.", RED))
        pause()
        return

    tool = select(
        [
            Choice("acme", "acme.sh", CYAN, "1"),
            Choice("certbot", "certbot", GREEN, "2"),
        ]
    ) or "acme"

    force = confirm("Force renewal?", default=False)

    def _do():
        from agent.tls import renew_cert
        result = run_sync(renew_cert(domain=domain, force=force, tool=tool))
        _print(kv("Domain", result.get('domain', '-'), CYAN))
        _print(kv("Renewed", "yes" if result.get('renewed') else "no", GREEN))

    _run_action("Renew certificate", _do)


def _show_tls_list() -> None:
    from agent.tls import list_certs
    certs = list_certs()
    if not certs:
        _print(paint("  No certificates found.", DIM))
        return
    for cert in certs:
        _print(paint(f"  {cert['domain']}", CYAN))
        _print(paint(f"    cert: {cert['cert_file']}", DIM))
        if cert.get('modified_at'):
            _print(paint(f"    modified: {cert['modified_at']}", DIM))


def _tls_revoke_flow() -> None:
    render_header("Revoke TLS Certificate")
    domain = prompt_text("Domain", "")
    if not domain:
        _print(paint("  Domain is required.", RED))
        pause()
        return
    if not confirm(f"Revoke certificate for {domain}?", default=False):
        return

    def _do():
        from agent.tls import revoke_cert
        result = run_sync(revoke_cert(domain=domain))
        _print(kv("Revoked", "yes" if result.get('revoked') else "no", GREEN if result.get('revoked') else RED))
        _print(kv("Files removed", "yes" if result.get('removed') else "no", DIM))

    _run_action("Revoke certificate", _do)


def _optimization_menu() -> None:
    while True:
        render_header("Optimization")
        picked = select([
            Choice("bbr", "BBR Optimization", MAGENTA, "1"),
            Choice("quic", "QUIC Management", CYAN, "2"),
            Choice("mss", "MSS Optimization", GREEN, "3"),
            Choice("back", "Back", WHITE, "0"),
        ])
        if picked in {None, "back"}:
            return
        if picked == "bbr":
            _bbr_menu()
        else:
            _firewall_optimization_menu(picked)


def _firewall_optimization_menu(kind: str) -> None:
    from agent.config import load_settings
    from agent.optimization import configure, optimization_status, validate_mss

    data_dir = load_settings().data_dir
    title = "QUIC Management" if kind == "quic" else "MSS Optimization"

    def action(picked: str) -> None:
        if picked == "status":
            result = run_sync(optimization_status(data_dir))
        elif kind == "quic":
            result = run_sync(configure(data_dir, quic_blocked=picked == "disable"))
        elif picked == "custom":
            value = validate_mss(prompt_text("TCP MSS (536-65495)", "1360"))
            result = run_sync(configure(data_dir, mss_enabled=True, mss=value))
        else:
            result = run_sync(configure(data_dir, mss_enabled=picked == "enable", **({"mss": None} if picked == "enable" else {})))
        _print(kv("Supported", "yes" if result['supported'] else "no", CYAN))
        _print(kv("QUIC traffic", "blocked (v1/v2 Initial)" if result['quic_blocked'] else "allowed by Agent", WHITE))
        _print(kv("MSS enabled", "yes" if result['mss_enabled'] else "no", WHITE))
        _print(kv("MSS value", str(result['mss']) if result['mss'] else "automatic (path MTU)", WHITE))
        _print(kv("Saved settings applied", "yes" if result['in_sync'] else "no", YELLOW))
        if result.get('error'):
            _print(paint(result['error'], RED))

    while True:
        render_header(title)
        choices = [
            Choice("status", "Status", CYAN, "1"),
            Choice("enable", "Enable QUIC traffic" if kind == "quic" else "Enable path MTU clamping", GREEN, "2"),
            Choice("disable", "Disable QUIC traffic" if kind == "quic" else "Disable MSS clamping", YELLOW, "3"),
        ]
        if kind == "mss":
            choices.append(Choice("custom", "Set custom TCP MSS", WHITE, "4"))
        choices.append(Choice("back", "Back", WHITE, "0"))
        picked = select(choices)
        if picked in {None, "back"}:
            return
        _run_action(title, lambda: action(picked))


def _bbr_menu() -> None:
    while True:
        render_header("BBR")
        picked = select(
            [
                Choice("status", "Status", CYAN, "1"),
                Choice("install", "Install (module + sysctl)", GREEN, "2"),
                Choice("enable", "Enable BBR", GREEN, "3"),
                Choice("disable", "Disable BBR", YELLOW, "4"),
                Choice("back", "Back", WHITE, "0"),
            ]
        )
        if picked in {None, "back"}:
            return
        if picked == "status":
            _run_action("BBR Status", _show_bbr_status)
        elif picked == "install":
            apply = confirm("Apply BBR settings immediately after install?", default=True)
            _run_action("Install BBR", lambda: _show_bbr_install(apply=apply))
        elif picked == "enable":
            if confirm("Enable BBR on this host?", default=True):
                _run_action("Enable BBR", _show_bbr_enable)
        elif picked == "disable":
            remove = confirm("Remove persisted sysctl/module files?", default=False)
            if confirm("Disable BBR and restore previous TCP settings?", default=True):
                _run_action("Disable BBR", lambda: _show_bbr_disable(remove_persistence=remove))


def _show_bbr_status() -> None:
    from agent.bbr import bbr_status

    payload = run_sync(bbr_status())
    supported = bool(payload.get("supported"))
    enabled = bool(payload.get("enabled"))
    _print(kv("Supported", "yes" if supported else "no", GREEN if supported else RED))
    _print(kv("Enabled", "yes" if enabled else "no", GREEN if enabled else YELLOW))
    _print(kv("Module loaded", "yes" if payload.get("module_loaded") else "no", CYAN))
    current = payload.get("current") or {}
    _print(kv("Congestion control", str(current.get("tcp_congestion_control") or "-"), WHITE))
    _print(kv("Default qdisc", str(current.get("default_qdisc") or "-"), WHITE))


def _show_bbr_install(*, apply: bool) -> None:
    from agent.bbr import bbr_install

    result = run_sync(bbr_install(apply=apply))
    _print(kv("Installed", "yes", GREEN))
    if result.get("applied"):
        _print(kv("Applied", "yes", GREEN))
    module = result.get("module") or {}
    _print(kv("Module loaded", "yes" if module.get("loaded") else "no", CYAN))


def _show_bbr_enable() -> None:
    from agent.bbr import bbr_enable

    result = run_sync(bbr_enable())
    _print(kv("Enabled", "yes" if result.get("enabled") else "no", GREEN if result.get("enabled") else YELLOW))


def _show_bbr_disable(*, remove_persistence: bool) -> None:
    from agent.bbr import bbr_disable

    result = run_sync(bbr_disable(remove_persistence=remove_persistence))
    _print(kv("Enabled", "yes" if result.get("enabled") else "no", GREEN if result.get("enabled") else YELLOW))
    _print(kv("Congestion control", str(result.get("tcp_congestion_control") or "-"), WHITE))


def _dns_leak_menu() -> None:
    while True:
        render_header("DNS leak & ads blocker")
        picked = select(
            [
                Choice("dns_status", "DNS leak — status", CYAN, "1"),
                Choice("dns_apply", "DNS leak — apply", GREEN, "2"),
                Choice("dns_remove", "DNS leak — remove", RED, "3"),
                Choice("ads_prereq", "Ads blocker — prerequisites", CYAN, "4"),
                Choice("ads_install", "Ads blocker — install packages", GREEN, "5"),
                Choice("ads_status", "Ads blocker — status", CYAN, "6"),
                Choice("ads_enable", "Ads blocker — enable", GREEN, "7"),
                Choice("ads_repair", "Ads blocker — start AdGuard", YELLOW, "8"),
                Choice("ads_disable", "Ads blocker — disable", RED, "9"),
                Choice("ads_test", "Ads blocker — test query", YELLOW, "10"),
                Choice("back", "Back", WHITE, "0"),
            ]
        )
        if picked in {None, "back"}:
            return
        if picked == "dns_status":
            _run_action("DNS leak status", _show_dns_leak_status)
        elif picked == "dns_apply":
            if confirm("Apply DNS leak protection for VPN interfaces?", default=True):
                _run_action("Apply DNS leak protection", _show_dns_leak_apply)
        elif picked == "dns_remove":
            if confirm("Remove DNS leak protection rules?", default=False):
                _run_action("Remove DNS leak protection", _show_dns_leak_remove)
        elif picked == "ads_prereq":
            _run_action("Ads blocker prerequisites", _show_ads_block_prerequisites)
        elif picked == "ads_install":
            if confirm("Install AdGuard Home and dnsutils (apt)?", default=True):
                _run_action("Install ads blocker prerequisites", _show_ads_block_install)
        elif picked == "ads_status":
            _run_action("Ads blocker status", _show_ads_block_status)
        elif picked == "ads_enable":
            if confirm("Enable ads DNS filter for WireGuard/Amnezia clients?", default=True):
                _run_action("Enable ads blocker", _show_ads_block_enable)
        elif picked == "ads_repair":
            if confirm("Start AdGuard Home and fix port-53 conflicts?", default=True):
                _run_action("Repair ads blocker AdGuard", _show_ads_block_repair)
        elif picked == "ads_disable":
            if confirm("Disable ads DNS filter?", default=False):
                _run_action("Disable ads blocker", _show_ads_block_disable)
        elif picked == "ads_test":
            domain = prompt_text("Domain to test", default="doubleclick.net")
            if str(domain or "").strip():
                _run_action(
                    "Ads blocker test",
                    lambda host=str(domain).strip(): _show_ads_block_test(host),
                )


def _show_dns_leak_status() -> None:
    from agent.dns_leak import dns_leak_status

    payload = run_sync(dns_leak_status())
    active = bool(payload.get("active"))
    _print(kv("Active", "yes" if active else "no", GREEN if active else YELLOW))
    _print(kv("Backend", str(payload.get("backend") or "-"), CYAN))
    interfaces = payload.get("interfaces") or []
    _print(kv("VPN interfaces", str(len(interfaces)), WHITE))
    for row in interfaces:
        _print(paint(f"  • {row.get('name')}  gateway={row.get('gateway')}", DIM))


def _show_dns_leak_apply() -> None:
    from agent.dns_leak import dns_leak_apply

    result = run_sync(dns_leak_apply())
    _print(kv("Applied", "yes" if result.get("applied") else "no", GREEN if result.get("applied") else RED))
    _print(kv("Backend", str(result.get("backend") or "-"), CYAN))
    for row in result.get("interfaces") or []:
        _print(paint(f"  • {row.get('name')}  gateway={row.get('gateway')}", WHITE))


def _show_dns_leak_remove() -> None:
    from agent.dns_leak import dns_leak_remove

    result = run_sync(dns_leak_remove())
    _print(kv("Removed", "yes" if result.get("removed") else "no", GREEN))


def _show_ads_block_prerequisites() -> None:
    from agent.ads_block import ads_block_prerequisites

    payload = run_sync(ads_block_prerequisites())
    _print(kv("Linux", "yes" if payload.get("linux") else "no", GREEN if payload.get("linux") else RED))
    _print(kv("Root", "yes" if payload.get("root") else "no", GREEN if payload.get("root") else YELLOW))
    _print(kv("AdGuard installed", "yes" if payload.get("adguard_installed") else "no", GREEN if payload.get("adguard_installed") else RED))
    _print(kv("AdGuard active", "yes" if payload.get("adguard_active") else "no", GREEN if payload.get("adguard_active") else YELLOW))
    _print(kv("Firewall backend", str(payload.get("firewall_backend") or "-"), CYAN))
    _print(kv("AdGuard configured", "yes" if payload.get("adguard_configured") else "no", GREEN if payload.get("adguard_configured") else YELLOW))
    _print(kv("Ads enabled", "yes" if payload.get("ads_enabled") else "no", GREEN if payload.get("ads_enabled") else YELLOW))
    _print(kv("VPN interfaces", str(payload.get("vpn_interface_count") or 0), WHITE))
    _print(kv("Ready", "yes" if payload.get("ready") else "no", GREEN if payload.get("ready") else RED))
    error = str(payload.get("adguard_error") or "").strip()
    if error:
        _print(paint("  AdGuard: " + error.splitlines()[0], RED))


def _show_ads_block_repair() -> None:
    from agent.ads_block import ads_block_repair_service

    result = run_sync(ads_block_repair_service())
    service = result.get("service") or {}
    _print(kv("AdGuard active", "yes" if result.get("adguard_active") else "no", GREEN if result.get("adguard_active") else RED))
    actions = service.get("actions") or []
    if actions:
        _print(kv("Actions", ", ".join(str(item) for item in actions), CYAN))
    _print(kv("Ready", "yes" if result.get("ready") else "no", GREEN if result.get("ready") else RED))


def _show_ads_block_install() -> None:
    from agent.ads_block import ads_block_install_prerequisites

    result = run_sync(ads_block_install_prerequisites())
    installed = result.get("installed") or []
    _print(kv("Installed", ", ".join(installed) if installed else "already present", GREEN))
    _print(kv("AdGuard active", "yes" if result.get("adguard_active") else "no", GREEN if result.get("adguard_active") else YELLOW))
    _print(kv("Ready", "yes" if result.get("ready") else "no", GREEN if result.get("ready") else RED))


def _show_ads_block_status() -> None:
    from agent.ads_block import ads_block_status

    payload = run_sync(ads_block_status())
    enabled = bool(payload.get("enabled"))
    _print(kv("Enabled", "yes" if enabled else "no", GREEN if enabled else YELLOW))
    _print(kv("Custom rules", str(payload.get("custom_rules") or 0), WHITE))
    _print(kv("Client DNS", str(payload.get("dns") or "-"), CYAN))
    _print(kv("AdGuard", "yes" if payload.get("adguard") else "no", GREEN if payload.get("adguard") else RED))
    _print(kv("AdGuard active", "yes" if payload.get("adguard_active") else "no", GREEN if payload.get("adguard_active") else YELLOW))
    _print(kv("AdGuard configured", "yes" if payload.get("adguard_configured") else "no", GREEN if payload.get("adguard_configured") else YELLOW))
    _print(kv("Ready", "yes" if payload.get("ready") else "no", GREEN if payload.get("ready") else RED))
    for row in payload.get("dns_candidates") or []:
        _print(paint(f"  • candidate DNS {row}", DIM))


def _show_ads_block_enable() -> None:
    from agent.ads_block import ads_block_ensure

    result = run_sync(ads_block_ensure())
    _print(kv("Enabled", "yes" if result.get("enabled") else "no", GREEN if result.get("enabled") else YELLOW))
    _print(kv("Custom rules", str(result.get("custom_rules") or 0), WHITE))
    _print(kv("Client DNS", str(result.get("dns") or "-"), CYAN))
    resolver = result.get("resolver") or {}
    if resolver:
        listen = ((resolver.get("resolver") or {}).get("listen_addresses") or [])
        if listen:
            _print(kv("Resolver listen", ", ".join(str(item) for item in listen), WHITE))


def _show_ads_block_disable() -> None:
    from agent.ads_block import ads_block_disable

    result = run_sync(ads_block_disable())
    _print(kv("Removed", "yes" if result.get("removed") else "no", GREEN))


def _show_ads_block_test(domain: str) -> None:
    from agent.ads_block import ads_block_test

    result = run_sync(ads_block_test(domain))
    blocked = bool(result.get("blocked"))
    _print(kv("Domain", str(result.get("domain") or domain), WHITE))
    _print(kv("DNS", str(result.get("dns") or "-"), CYAN))
    _print(kv("Answer", str(result.get("answer") or "-"), WHITE))
    _print(kv("Blocked", "yes" if blocked else "no", GREEN if blocked else RED))


def _peer_diagnose_menu() -> None:
    while True:
        render_header("Peer / client diagnose")
        picked = select(
            [
                Choice("wireguard", "WireGuard peer", CYAN, "1"),
                Choice("amnezia", "Amnezia peer", BLUE, "2"),
                Choice("l2tp", "L2TP user", GREEN, "3"),
                Choice("openvpn", "OpenVPN user", CYAN, "4"),
                Choice("xray", "Xray client (email)", GREEN, "5"),
                Choice("back", "Back", WHITE, "0"),
            ]
        )
        if picked in {None, "back"}:
            return
        action = select(
            [
                Choice("diagnose", "Diagnose", CYAN, "1"),
                Choice("trace", "Trace", GREEN, "2"),
                Choice("back", "Back", WHITE, "0"),
            ]
        )
        if action in {None, "back"}:
            continue
        if picked == "xray":
            email = prompt_text("Client email (searches all inbounds)")
            if not str(email or "").strip():
                continue
            inbound_id = prompt_text("Inbound id (optional, Enter = all inbounds)", default="")
            inbound_id = str(inbound_id or "").strip() or None
            if action == "trace":
                _run_action(
                    "Trace Xray client",
                    lambda addr=str(email).strip(), scope=inbound_id: _show_client_trace(addr, scope),
                )
            else:
                _run_action(
                    "Diagnose Xray client",
                    lambda addr=str(email).strip(), scope=inbound_id: _show_client_diagnose(addr, scope),
                )
            continue
        address = prompt_text("Peer address (e.g. 10.80.0.5)")
        if not str(address or "").strip():
            continue
        core = picked if picked in {"wireguard", "amnezia", "l2tp", "openvpn"} else "wireguard"
        if action == "trace":
            _run_action(
                f"Trace {core} peer",
                lambda addr=str(address).strip(), selected_core=core: _show_peer_trace(selected_core, addr),
            )
        else:
            _run_action(
                f"Diagnose {core} peer",
                lambda addr=str(address).strip(), selected_core=core: _show_peer_diagnose(selected_core, addr),
            )


def _show_client_diagnose(email: str, inbound_id: str | None) -> None:
    from agent.cli import cmd_client_diagnose

    code = cmd_client_diagnose(
        SimpleNamespace(
            env_file=None,
            email=email,
            key=None,
            client_id=None,
            inbound_id=inbound_id,
            json=False,
        )
    )
    if code == 0:
        _print(paint("  ✓ healthy", GREEN))
    elif code == 2:
        _print(paint("  ✗ client not found", YELLOW))
    else:
        _print(paint("  ✗ issues detected — see table above", RED))


def _show_client_trace(email: str, inbound_id: str | None) -> None:
    from agent.cli import cmd_client_trace

    code = cmd_client_trace(
        SimpleNamespace(
            env_file=None,
            email=email,
            key=None,
            client_id=None,
            inbound_id=inbound_id,
            json=False,
        )
    )
    if code == 2:
        _print(paint("  ✗ client not found", YELLOW))
    elif code != 0:
        _print(paint("  ✗ trace failed", RED))


def _show_peer_trace(core: str, address: str) -> None:
    from agent.cli import cmd_peer_trace

    code = cmd_peer_trace(SimpleNamespace(env_file=None, core=core, address=address, json=False))
    if code == 2:
        _print(paint("  ✗ peer not found", YELLOW))
    elif code != 0:
        _print(paint("  ✗ trace failed", RED))


def _show_peer_diagnose(core: str, address: str) -> None:
    from agent.cli import cmd_peer_diagnose

    code = cmd_peer_diagnose(SimpleNamespace(env_file=None, core=core, address=address, json=False))
    if code == 0:
        _print(paint("  ✓ healthy", GREEN))
    elif code == 2:
        _print(paint("  ✗ peer not found", YELLOW))
    else:
        _print(paint("  ✗ issues detected — see table above", RED))


def _mullvad_menu() -> None:
    while True:
        render_header("Mullvad")
        picked = select(
            [
                Choice("account", "Account (private key / Address)", GREEN, "1"),
                Choice("status", "Status", CYAN, "2"),
                Choice("service", "Service (start / stop / restart)", MAGENTA, "3"),
                Choice("auto", "Auto fallback on/off", YELLOW, "4"),
                Choice("metric", "Relay pick metric (ping/speed)", WHITE, "5"),
                Choice("fallback", "Run fallback now", YELLOW, "6"),
                Choice("optimize", "Optimize to best relay", YELLOW, "7"),
                Choice("switch", "Switch relay manually", GREEN, "8"),
                Choice("refresh", "Refresh catalog / adopt interfaces", WHITE, "9"),
                Choice("back", "Back", WHITE, "0"),
            ]
        )
        if picked in {None, "back"}:
            return
        if picked == "account":
            _run_action("Mullvad account", _show_mullvad_set_account)
        elif picked == "status":
            _run_action("Mullvad status", _show_mullvad_status)
        elif picked == "service":
            _mullvad_service_menu()
        elif picked == "auto":
            _run_action("Mullvad auto fallback", _show_mullvad_auto_fallback)
        elif picked == "metric":
            _run_action("Mullvad relay metric", _show_mullvad_relay_metric)
        elif picked == "fallback":
            _run_action("Mullvad fallback", _show_mullvad_fallback)
        elif picked == "optimize":
            _run_action("Mullvad optimize", lambda: _show_mullvad_fallback(optimize=True))
        elif picked == "switch":
            _run_action("Mullvad switch relay", _show_mullvad_switch_relay)
        elif picked == "refresh":
            _run_action("Mullvad catalog", _show_mullvad_refresh)


def _mullvad_runtime_service():
    from agent.runtime import open_runtime
    from agent.support.mullvad import MullvadService

    runtime = open_runtime()
    service = MullvadService(runtime.store, config_dir=runtime.settings.wireguard_config_dir)
    return runtime, service


def _show_mullvad_set_account() -> None:
    from agent.support.mullvad import mask_key

    runtime, service = _mullvad_runtime_service()
    try:
        current = run_sync(service.settings())
        preview = current.get("key_preview") or "not set"
        current_addr = str(current.get("address") or "").strip()
        _print(kv("Current key", preview, CYAN))
        _print(kv("Current Address", current_addr or "not set", WHITE))
        _print(kv("Auto fallback", "on" if current.get("auto_fallback", True) else "off", GREEN if current.get("auto_fallback", True) else YELLOW))
        value = prompt_text("Private key (Enter to keep)")
        address = prompt_text("Address (Enter to keep)", default=current_addr or "")
        kwargs = {}
        if value:
            kwargs["private_key"] = value
        if address and address.strip() != current_addr:
            kwargs["address"] = address.strip()
        elif address and not current_addr:
            kwargs["address"] = address.strip()
        if not kwargs:
            _print(paint("  Nothing changed.", YELLOW))
            return
        saved = run_sync(service.save_settings(**kwargs))
        prop = saved.get("propagated") or {}
        _print(paint("  Account saved.", GREEN))
        _print(kv("Key", mask_key(saved.get("private_key") or ""), WHITE))
        _print(kv("Address", saved.get("address") or "-", WHITE))
        if prop:
            _print(kv("Updated ifaces", str(prop.get("updated_count") or 0), CYAN))
    finally:
        run_sync(runtime.close())


def _show_mullvad_status() -> None:
    runtime, service = _mullvad_runtime_service()
    try:
        payload = run_sync(service.status())
        settings = payload.get("settings") or {}
        _print(kv("Private key", "set" if settings.get("has_private_key") else "missing", GREEN if settings.get("has_private_key") else YELLOW))
        _print(kv("Address", settings.get("address") or "-", WHITE))
        _print(kv("Relay metric", settings.get("relay_metric") or "ping", CYAN))
        auto = bool(settings.get("auto_fallback", True))
        _print(kv("Auto fallback", "on" if auto else "off", GREEN if auto else YELLOW))
        tunnels = payload.get("tunnels") or []
        if not tunnels:
            _print(paint("  No adopted/created Mullvad exits yet.", DIM))
            return
        for row in tunnels:
            tone = GREEN if row.get("healthy") or row.get("handshake") else (YELLOW if row.get("up") else RED)
            host = row.get("hostname") or "-"
            state = row.get("service_state") or ("up" if row.get("up") else "down")
            _print(paint(
                f"  {row.get('iface') or '-'}  {row.get('country_code')}  {host}  "
                f"{state}  {row.get('message') or ''}",
                tone,
            ))
    finally:
        run_sync(runtime.close())


def _mullvad_service_menu() -> None:
    while True:
        render_header("Mullvad · Service (parallel for all interfaces)")
        picked = select(
            [
                Choice("status", "Refresh status", CYAN, "1"),
                Choice("start", "Start all", GREEN, "2"),
                Choice("restart", "Restart all", YELLOW, "3"),
                Choice("stop", "Stop all", RED, "4"),
                Choice("one", "Control one iface", MAGENTA, "5"),
                Choice("back", "Back", WHITE, "0"),
            ]
        )
        if picked in {None, "back"}:
            return
        if picked == "status":
            _run_action("Mullvad status", _show_mullvad_status)
        elif picked in {"start", "stop", "restart"}:
            _run_action(f"Mullvad service {picked}", lambda action=picked: _show_mullvad_service_bulk(action))
        elif picked == "one":
            _run_action("Mullvad service iface", _show_mullvad_service_one)


def _show_mullvad_service_bulk(action: str) -> None:
    runtime, service = _mullvad_runtime_service()
    try:
        result = run_sync(service.control_tunnels(action))
        _print(kv("Action", action, CYAN))
        _print(kv("OK", str(result.get("count") or 0), GREEN))
        _print(kv("Failed", str(result.get("failed_count") or 0), RED if result.get("failed_count") else WHITE))
        for row in result.get("results") or []:
            _print(paint(f"  {row.get('iface')}: {row.get('message')}", GREEN if row.get("ok") else RED))
        for row in result.get("errors") or []:
            _print(paint(f"  {row.get('iface')}: {row.get('error')}", RED))
    finally:
        run_sync(runtime.close())


def _show_mullvad_service_one() -> None:
    runtime, service = _mullvad_runtime_service()
    try:
        tunnels = (run_sync(service.status()).get("tunnels") or [])
        if not tunnels:
            _print(paint("  No Mullvad tunnels.", YELLOW))
            return
        choices = []
        for index, row in enumerate(tunnels, start=1):
            iface = str(row.get("iface") or "")
            label = f"{iface}  {row.get('country_code') or '-'}  {row.get('service_state') or '-'}"
            choices.append(Choice(iface, label, WHITE, str(index)))
        choices.append(Choice("back", "Cancel", WHITE, "0"))
        iface = select(choices)
        if iface in {None, "back"}:
            _print(paint("  Cancelled.", YELLOW))
            return
        action = select(
            [
                Choice("start", "Start", GREEN, "1"),
                Choice("restart", "Restart", YELLOW, "2"),
                Choice("stop", "Stop", RED, "3"),
                Choice("back", "Cancel", WHITE, "0"),
            ]
        )
        if action in {None, "back"}:
            _print(paint("  Cancelled.", YELLOW))
            return
        result = run_sync(service.control_tunnel(iface, action))
        _print(paint(f"  {result.get('message')}", GREEN if result.get("ok") else RED))
    finally:
        run_sync(runtime.close())


def _show_mullvad_auto_fallback() -> None:
    runtime, service = _mullvad_runtime_service()
    try:
        current = bool(run_sync(service.settings()).get("auto_fallback", True))
        _print(kv("Current", "on" if current else "off", GREEN if current else YELLOW))
        picked = select(
            [
                Choice("on", "Enable automatic fallback", GREEN if current else WHITE, "1"),
                Choice("off", "Disable automatic fallback", YELLOW if not current else WHITE, "2"),
                Choice("back", "Cancel", WHITE, "0"),
            ]
        )
        if picked in {None, "back"}:
            _print(paint("  Cancelled.", YELLOW))
            return
        saved = run_sync(service.save_settings(auto_fallback=(picked == "on")))
        enabled = bool(saved.get("auto_fallback"))
        _print(paint(
            "  Auto fallback enabled — worker may switch unhealthy relays."
            if enabled
            else "  Auto fallback disabled — worker only restores downed interfaces.",
            GREEN if enabled else YELLOW,
        ))
    finally:
        run_sync(runtime.close())


def _show_mullvad_relay_metric() -> None:
    runtime, service = _mullvad_runtime_service()
    try:
        current = run_sync(service.relay_metric())
        _print(kv("Current", current, CYAN))
        picked = select(
            [
                Choice("ping", "Ping (lowest latency)", GREEN if current == "ping" else WHITE, "1"),
                Choice("speed", "Speed (curl via interface)", GREEN if current == "speed" else WHITE, "2"),
                Choice("back", "Cancel", WHITE, "0"),
            ]
        )
        if picked in {None, "back"}:
            _print(paint("  Cancelled.", YELLOW))
            return
        saved = run_sync(service.save_settings(relay_metric=picked))
        _print(paint(f"  Relay metric set to {saved.get('relay_metric')}.", GREEN))
        if picked == "speed":
            _print(paint("  Speed ranking uses curl --interface <iface> (shared tunnel IP is ignored).", CYAN))
    finally:
        run_sync(runtime.close())


def _show_mullvad_fallback(optimize: bool = False) -> None:
    runtime, service = _mullvad_runtime_service()
    try:
        result = run_sync(service.fallback(optimize=optimize))
        changed = result.get("changed") or []
        failed = result.get("failed") or []
        skipped = result.get("skipped") or []
        _print(kv("Mode", "optimize by curl speed" if optimize else "unhealthy only", CYAN))
        _print(kv("Changed", str(len(changed)), GREEN if changed else WHITE))
        _print(kv("Failed", str(len(failed)), RED if failed else WHITE))
        _print(kv("Healthy", str(len(skipped)), WHITE))
        for row in changed:
            _print(paint(f"  {row.get('iface')} → {row.get('hostname')} ({row.get('message')})", GREEN))
        for row in failed:
            _print(paint(f"  {row.get('iface')}: {row.get('message')}", RED))
    finally:
        run_sync(runtime.close())


def _show_mullvad_switch_relay() -> None:
    runtime, service = _mullvad_runtime_service()
    try:
        tunnels = (run_sync(service.status()).get("tunnels") or [])
        if not tunnels:
            _print(paint("  No Mullvad tunnels bound yet.", YELLOW))
            return
        country = prompt_text(
            "Country code",
            default=str(tunnels[0].get("country_code") or "").strip().lower(),
        )
        if not country:
            _print(paint("  Cancelled.", YELLOW))
            return
        payload = run_sync(service.country_relays(country, ping=True))
        relays = payload.get("relays") or []
        if not relays:
            _print(paint("  No relays found.", YELLOW))
            return
        current = str(payload.get("current_hostname") or "")
        _print(kv("Current", current or "-", CYAN))
        choices = []
        for index, row in enumerate(relays[:24], start=1):
            ping = row.get("ping_ms")
            ping_label = f"{ping}ms" if ping is not None else "n/a"
            ipv4 = str(row.get("ipv4") or "").strip() or "-"
            mark = " *" if row.get("current") else ""
            label = (
                f"{row.get('hostname')}  {ipv4}  "
                f"{row.get('city_name') or row.get('city_code') or '-'}  "
                f"{ping_label}{mark}"
            )
            choices.append(Choice(str(row.get("hostname") or ""), label, GREEN if row.get("current") else WHITE, str(index)))
        choices.append(Choice("back", "Cancel", WHITE, "0"))
        picked = select(choices)
        if picked in {None, "back"}:
            _print(paint("  Cancelled.", YELLOW))
            return
        result = run_sync(service.switch_relay(country, picked))
        tone = GREEN if result.get("status") == "changed" else WHITE
        _print(paint(f"  {result.get('message')}", tone))
        _print(kv("Hostname", result.get("hostname") or "-", WHITE))
        _print(kv("Iface", result.get("iface") or "-", WHITE))
    finally:
        run_sync(runtime.close())


def _show_mullvad_refresh() -> None:
    runtime, service = _mullvad_runtime_service()
    try:
        payload = run_sync(service.locations(force=True))
        locations = payload.get("locations") or []
        bound = [row for row in locations if row.get("bound")]
        _print(kv("Countries", str(len(locations)), WHITE))
        _print(kv("Bound exits", str(len(bound)), GREEN))
        for row in bound:
            _print(paint(
                f"  {row.get('iface')}  {row.get('country_code')}  {row.get('hostname') or '-'}"
                f"{'  adopted' if row.get('adopted') else ''}",
                CYAN,
            ))
    finally:
        run_sync(runtime.close())


def _bandwidth_menu() -> None:
    while True:
        render_header("Speed limits (bandwidth)")
        picked = select(
            [
                Choice("status", "Status & last reconcile", CYAN, "1"),
                Choice("clients", "List limited subscriptions", WHITE, "2"),
                Choice("install", "Install dependencies (tc, IFB, modules)", GREEN, "3"),
                Choice("reconcile", "Reconcile shaping rules now", YELLOW, "4"),
                Choice("back", "Back", WHITE, "0"),
            ]
        )
        if picked in {None, "back"}:
            return
        if picked == "status":
            _run_action("Bandwidth status", _show_bandwidth_status)
        elif picked == "clients":
            _run_action("Limited subscriptions", _show_bandwidth_clients)
        elif picked == "install":
            if confirm("Install iproute2 and load kernel modules (requires root)?", default=True):
                _run_action("Bandwidth dependencies", _show_bandwidth_install)
        elif picked == "reconcile":
            if confirm(
                "Rebuild HTB/IFB rules from stored clients? WireGuard, Amnezia, OpenVPN, and L2TP only.",
                default=True,
            ):
                _run_action("Bandwidth reconcile", _show_bandwidth_reconcile)


def _show_bandwidth_status() -> None:
    from agent.runtime import open_runtime
    from agent.support.bandwidth import read_status

    runtime = open_runtime()
    try:
        payload = read_status(runtime.settings.data_dir)
    finally:
        run_sync(runtime.close())

    state = str(payload.get("state") or "unknown")
    state_color = GREEN if state == "active" else (YELLOW if state in {"pending", "idle"} else RED)
    _print(kv("State", state, state_color))
    deps = payload.get("dependencies") if isinstance(payload.get("dependencies"), dict) else {}
    _print(kv("tc", "yes" if deps.get("tc") else "no", GREEN if deps.get("tc") else RED))
    _print(kv("IFB", "yes" if deps.get("ifb") else "no", GREEN if deps.get("ifb") else RED))
    _print(kv("HTB", "yes" if deps.get("htb") else "no", GREEN if deps.get("htb") else RED))
    _print(kv("Download mode", str(payload.get("download_mode") or "-"), CYAN))
    _print(kv("Upload mode", str(payload.get("upload_mode") or "-"), CYAN))
    clients = payload.get("clients") if isinstance(payload.get("clients"), dict) else {}
    _print(kv("Limited clients", str(len(clients)), WHITE))
    if payload.get("last_reconcile_at"):
        _print(kv("Last reconcile", str(payload.get("last_reconcile_at")), DIM))
    error = str(payload.get("last_error") or "").strip()
    if error:
        _print_block(error, max_lines=8, color=RED)


def _show_bandwidth_clients() -> None:
    from agent.runtime import open_runtime
    from agent.support.bandwidth import read_status

    runtime = open_runtime()
    try:
        payload = read_status(runtime.settings.data_dir)
    finally:
        run_sync(runtime.close())

    clients = payload.get("clients") if isinstance(payload.get("clients"), dict) else {}
    if not clients:
        _print(paint("  No limited subscriptions in the last reconcile snapshot.", DIM))
        _print(paint("  Limits are set in the panel (plan/subscription Mbps).", DIM))
        return
    for key, row in sorted(clients.items()):
        if not isinstance(row, dict):
            continue
        down = row.get("download_mbps")
        up = row.get("upload_mbps")
        rate = f"{down or '-'}↓ / {up or '-'}↑ Mbps"
        verified = row.get("verified")
        tone = GREEN if verified else (YELLOW if row.get("state") == "pending" else RED)
        iface = str(row.get("interface") or "-")
        _print(paint(f"  {key}  {rate}  {row.get('state') or '-'}  {iface}", tone))
        addresses = row.get("addresses") or []
        if addresses:
            _print(paint(f"    {', '.join(str(item) for item in addresses)}", DIM))
        err = str(row.get("last_error") or "").strip()
        if err and not verified:
            _print(paint(f"    {err[:120]}", RED))


def _show_bandwidth_install() -> None:
    from agent.support.bandwidth import ensure_dependencies

    result = run_sync(ensure_dependencies(install=True))
    state = str(result.get("state") or "error")
    _print(kv("State", state, GREEN if state == "active" else RED))
    _print(kv("tc", "yes" if result.get("tc") else "no", GREEN if result.get("tc") else RED))
    _print(kv("IFB", "yes" if result.get("ifb") else "no", GREEN if result.get("ifb") else RED))
    _print(kv("HTB", "yes" if result.get("htb") else "no", GREEN if result.get("htb") else RED))
    error = str(result.get("error") or "").strip()
    if error:
        _print_block(error, max_lines=6, color=RED)


def _show_bandwidth_reconcile() -> None:
    from agent.runtime import open_runtime
    from agent.support.bandwidth import configure_runtime, reconcile_enabled

    runtime = open_runtime()
    try:
        configure_runtime(runtime.registry, runtime.settings.data_dir)
        result = run_sync(reconcile_enabled(runtime.registry, runtime.settings.data_dir))
    finally:
        run_sync(runtime.close())

    state = str(result.get("state") or "unknown")
    _print(kv("State", state, GREEN if state == "active" else RED))
    clients = result.get("clients") if isinstance(result.get("clients"), dict) else {}
    _print(kv("Clients", str(len(clients)), CYAN))
    verified = sum(1 for row in clients.values() if isinstance(row, dict) and row.get("verified"))
    _print(kv("Kernel verified", str(verified), GREEN if verified else YELLOW))
    error = str(result.get("last_error") or "").strip()
    if error:
        _print_block(error, max_lines=10, color=RED)


def _token_call(action):
    from agent.config import load_settings
    from agent.database.config import database_config_from_settings
    from agent.db import Store

    store = Store(database_config_from_settings(load_settings()))

    async def run():
        await store.open(migrate=True)
        try:
            return await action(store)
        finally:
            await store.close()

    return run_sync(run())


def _list_auth_tokens() -> None:
    from agent.config import load_settings

    settings = load_settings()
    primary = str(settings.auth_token or "").strip()
    _print(kv("Primary (.env)", "scope default", CYAN))
    _print(kv("Token", primary or "(not set)", YELLOW if primary else RED))
    _print(paint("  Clients already on this agent stay on the primary token.", DIM))
    rows = _token_call(lambda store: store.list_auth_tokens())
    if not rows:
        _print(paint("  No extra server tokens.", DIM))
        return
    for row in rows:
        _print("")
        _print(kv("Name", str(row.get("name") or ""), GREEN))
        _print(kv("Scope", str(row.get("id") or ""), CYAN))
        _print(kv("Token", str(row.get("token") or ""), YELLOW))


def _create_server_token() -> None:
    name = prompt_text("Server name", "")
    if not str(name or "").strip():
        _print(paint("  A name is required.", RED))
        return
    secret = generate_token()

    async def create(store):
        return await store.create_auth_token(name.strip(), secret)

    created = _token_call(create)
    _print(kv("Name", str(created.get("name") or name), GREEN))
    _print(kv("Scope", str(created.get("id") or ""), CYAN))
    _print(kv("Token", str(created.get("token") or secret), YELLOW))
    _print(paint("  Put this token on that server in the panel.", DIM))
    _print(paint("  Existing clients and inbounds stay on the .env token.", DIM))
    _print(paint("  Mullvad exits stay one shared set and are not stored per token.", DIM))
    _print(paint("  Restart is not required.", DIM))


def _revoke_server_token() -> None:
    rows = _token_call(lambda store: store.list_auth_tokens())
    if not rows:
        _print(paint("  No extra server tokens.", DIM))
        return
    picked = select(
        [
            Choice(str(row.get("id") or ""), f"{row.get('name')}  {row.get('id')}", YELLOW, str(index + 1))
            for index, row in enumerate(rows)
        ]
        + [Choice("back", "Back", WHITE, "0")]
    )
    if picked in {None, "back"}:
        return
    if not confirm(f"Revoke token {picked}?"):
        return
    removed = _token_call(lambda store: store.delete_auth_token(picked))
    _print(paint("  Revoked." if removed else "  Token was already gone.", GREEN if removed else YELLOW))


def _token_menu() -> None:
    while True:
        render_header("Auth tokens")
        picked = select(
            [
                Choice("list", "List tokens", CYAN, "1"),
                Choice("create", "Create server token", GREEN, "2"),
                Choice("revoke", "Revoke server token", RED, "3"),
                Choice("write", "Rotate primary token in .env", YELLOW, "4"),
                Choice("back", "Back", WHITE, "0"),
            ]
        )
        if picked in {None, "back"}:
            return
        if picked == "list":
            _run_action("Auth tokens", _list_auth_tokens)
        elif picked == "create":
            _run_action("Create server token", _create_server_token)
        elif picked == "revoke":
            _run_action("Revoke server token", _revoke_server_token)
        elif picked == "write":
            _run_action("Primary token", lambda: _show_token(write=True))


def _status() -> None:
    _run_action("Status", _show_agent_status)


def run_interactive() -> int:
    if not is_interactive():
        print("Interactive menu needs a TTY. Use: agent -h", file=sys.stderr)
        return 2

    enable_ansi()
    columns = shutil.get_terminal_size((80, 24)).columns
    if columns < 48:
        print("Widen the terminal a bit, then run agent again.", file=sys.stderr)
        return 2

    try:
        while True:
            render_header()
            picked = select(
                [
                    Choice("wizard", "Setup wizard", GREEN, "1"),
                    Choice("cores", "Cores", RED, "2"),
                    Choice("service", "Service", CYAN, "3"),
                    Choice("tls", "TLS Certificates", YELLOW, "4"),
                    Choice("optimization", "Optimization", MAGENTA, "5"),
                    Choice("dns_leak", "DNS leak & ads blocker", MAGENTA, "6"),
                    Choice("peer_diagnose", "Peer / client diagnose", CYAN, "7"),
                    Choice("bandwidth", "Speed limits (bandwidth)", MAGENTA, "8"),
                    Choice("status", "Check status", WHITE, "9"),
                    Choice("stats", "Stats", WHITE, "10"),
                    Choice("update", "Update agent", WHITE, "11"),
                    Choice("token", "Auth tokens", WHITE, "12"),
                    Choice("mullvad", "Mullvad", GREEN, "13"),
                    Choice("exit", "Exit", WHITE, "0"),
                ]
            )
            if picked in {None, "exit"}:
                clear_screen()
                _print(paint(logo(), CYAN))
                _print(paint("\n  Goodbye.\n", DIM))
                return 0
            if picked == "wizard":
                render_header("Setup wizard")
                _wizard()
                pause()
            elif picked == "cores":
                _cores_menu()
            elif picked == "service":
                _service_menu()
            elif picked == "tls":
                _tls_menu()
            elif picked == "optimization":
                _optimization_menu()
            elif picked == "dns_leak":
                _dns_leak_menu()
            elif picked == "peer_diagnose":
                _peer_diagnose_menu()
            elif picked == "bandwidth":
                _bandwidth_menu()
            elif picked == "status":
                _status()
            elif picked == "stats":
                _stats_menu()
            elif picked == "update":
                _update_menu()
            elif picked == "token":
                _token_menu()
            elif picked == "mullvad":
                _mullvad_menu()
    except KeyboardInterrupt:
        show_cursor()
        _print(paint("\n  Goodbye.\n", DIM))
        return 130
    finally:
        show_cursor()
