import sys
import re

from agent import __version__
from agent.cli import build_parser, main
from agent.tui import LOGO, LOGO_ASCII, TAGLINE, decode_key


def test_logo_and_tagline():
    assert "█" in LOGO
    assert LOGO.count("\n") >= 5
    assert LOGO_ASCII.count("\n") >= 4
    assert "Netinja" in TAGLINE
    assert re.fullmatch(r"\d+\.\d+\.\d+", __version__)


def test_decode_key_arrows_and_enter():
    assert decode_key("\x1b[A") == "up"
    assert decode_key("\x1b[B") == "down"
    assert decode_key("\x1b[C") == "right"
    assert decode_key("\x1b[D") == "left"
    assert decode_key("\r") == "enter"
    assert decode_key("\n") == "enter"
    assert decode_key("\x1b") == "esc"
    assert decode_key(" ") == "space"
    assert decode_key("1") == "1"


def test_parser_has_nested_menu_command():
    parser = build_parser()
    args = parser.parse_args(["menu"])
    assert args.command == "menu"
    assert callable(args.func)


def test_main_without_args_on_non_tty_prints_help(capsys, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    assert main([]) == 0
    out = capsys.readouterr().out
    assert "serve" in out
    assert "menu" in out


def test_menu_command_requires_tty(capsys, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    assert main(["menu"]) == 2
    err = capsys.readouterr().err
    assert "TTY" in err


def test_optimization_menu_routes_all_sections(monkeypatch):
    from agent import menu

    choices = iter(['bbr', 'quic', 'mss', 'back'])
    seen = []
    monkeypatch.setattr(menu, 'render_header', lambda *args: None)
    monkeypatch.setattr(menu, 'select', lambda options: next(choices))
    monkeypatch.setattr(menu, '_bbr_menu', lambda: seen.append('bbr'))
    monkeypatch.setattr(menu, '_firewall_optimization_menu', seen.append)
    menu._optimization_menu()
    assert seen == ['bbr', 'quic', 'mss']


def test_optimization_menu_controls_and_custom_mss(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from agent import config, menu, optimization

    status = {'supported': True, 'quic_blocked': False, 'mss_enabled': True, 'mss': 1360, 'in_sync': True}
    configure = AsyncMock(return_value=status)
    monkeypatch.setattr(config, 'load_settings', lambda: SimpleNamespace(data_dir=str(tmp_path)))
    monkeypatch.setattr(optimization, 'configure', configure)
    monkeypatch.setattr(optimization, 'optimization_status', AsyncMock(return_value=status))
    monkeypatch.setattr(menu, '_run_action', lambda title, action: action())
    monkeypatch.setattr(menu, 'render_header', lambda *args: None)
    monkeypatch.setattr(menu, '_print', lambda *args: None)
    monkeypatch.setattr(menu, 'prompt_text', lambda *args: '1360')
    for kind, actions in [('quic', ['status', 'enable', 'disable', 'back']),
                           ('mss', ['status', 'enable', 'custom', 'disable', 'back'])]:
        selected = iter(actions)
        monkeypatch.setattr(menu, 'select', lambda options: next(selected))
        menu._firewall_optimization_menu(kind)
    kwargs = [call.kwargs for call in configure.call_args_list]
    assert kwargs == [{'quic_blocked': False}, {'quic_blocked': True},
                      {'mss_enabled': True, 'mss': None}, {'mss_enabled': True, 'mss': 1360}, {'mss_enabled': False}]
