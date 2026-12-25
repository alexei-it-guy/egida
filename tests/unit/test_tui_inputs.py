from pathlib import Path

import pytest
from textual import events
from textual._xterm_parser import XTermParser
from textual.pilot import Pilot
from textual.widgets import Input

from egida.tui import inputs
from egida.tui.app import EgidaApp
from egida.tui.session import RecentStore

ROOT = Path(__file__).parents[2]

#: What a terminal speaking the kitty keyboard protocol sends for the keypad keys.
KP = {
    "0": "\x1b[57399u",
    "1": "\x1b[57400u",
    "2": "\x1b[57401u",
    "9": "\x1b[57408u",
    "8": "\x1b[57407u",
    "6": "\x1b[57405u",
    ".": "\x1b[57409u",
    "-": "\x1b[57412u",
}


def _keys(text: str) -> list[events.Key]:
    parser = XTermParser()
    keys = [event for char in text for event in parser.feed(KP[char])]
    assert all(isinstance(key, events.Key) for key in keys)
    return [key for key in keys if isinstance(key, events.Key)]


async def _type_on_keypad(app: EgidaApp, pilot: Pilot[None], text: str) -> None:
    for key in _keys(text):
        app.post_message(key)
        await pilot.pause()


def test_the_terminal_reports_the_keypad_decimal_without_text() -> None:
    # The reason for TextInput: Textual's own Input drops a key with no character.
    (key,) = _keys(".")
    assert key.key == "decimal"
    assert key.character is None


@pytest.fixture
def dot_layout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(inputs, "keypad_decimal", lambda: ".")


@pytest.mark.usefixtures("dot_layout")
async def test_an_ip_can_be_typed_on_the_keypad() -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(120, 40)) as pilot:
        host = app.screen.query_one("#host", Input)
        host.focus()
        await pilot.pause()
        await _type_on_keypad(app, pilot, "192.168.0.10")
        assert host.value == "192.168.0.10"


async def test_a_comma_decimal_key_still_types_a_dot_in_the_host_field(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(inputs, "keypad_decimal", lambda: ",")
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(120, 40)) as pilot:
        host = app.screen.query_one("#host", Input)
        host.focus()
        await pilot.pause()
        await _type_on_keypad(app, pilot, "10.0.0.1")
        assert host.value == "10.0.0.1"
        user = app.screen.query_one("#user", Input)
        user.focus()
        await pilot.pause()
        await _type_on_keypad(app, pilot, "1.-")
        assert user.value == "1,-"


@pytest.mark.usefixtures("dot_layout")
async def test_the_keypad_replaces_a_selection_and_other_keys_are_untouched() -> None:
    app = EgidaApp(root=ROOT, recents=RecentStore(None))
    async with app.run_test(size=(120, 40)) as pilot:
        host = app.screen.query_one("#host", Input)
        host.focus()
        await pilot.pause()
        await pilot.press("a", "b", "c")
        host.select_all()
        await _type_on_keypad(app, pilot, "1.2")
        assert host.value == "1.2"
        await pilot.press("backspace", "f5")
        assert host.value == "1."


def test_the_decimal_key_follows_the_windows_layout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(inputs, "_layout_char", lambda virtual_key: ",")
    inputs.keypad_decimal.cache_clear()
    assert inputs.keypad_decimal("win32") == ","
    assert inputs.keypad_decimal("linux") == "."
    monkeypatch.setattr(inputs, "_layout_char", lambda virtual_key: "")
    inputs.keypad_decimal.cache_clear()
    assert inputs.keypad_decimal("win32") == "."
    assert inputs.keypad_character("subtract") == "-"
    assert inputs.keypad_character("f5") is None
    inputs.keypad_decimal.cache_clear()
