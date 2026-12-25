"""Text fields that accept the numeric keypad's symbol keys.

Textual turns on the kitty keyboard protocol (``CSI > 1 u``), and terminals that support
it, such as recent Windows Terminal builds, report the keypad's symbol keys as named keys
with no text: the decimal key arrives as ``decimal`` and Textual's ``Input`` drops it, so
an IP address cannot be typed on the keypad. The keypad's digits are unaffected.
"""

import sys
from functools import cache

from textual import events
from textual.widgets import Input

_VK_DECIMAL = 0x6E
_MAPVK_VK_TO_CHAR = 2

#: Keypad keys the kitty protocol reports without text, and the character each types.
_KEYPAD = {"divide": "/", "multiply": "*", "subtract": "-", "add": "+", "equal": "="}


@cache
def keypad_decimal(system: str = sys.platform) -> str:
    """The character the keypad's decimal key types with the current keyboard layout.

    Windows knows it ("." on a Spanish layout, "," on a German one); elsewhere the
    terminal does not say, so it is ".".
    """
    if system == "win32":
        char = _layout_char(_VK_DECIMAL)
        if char:
            return char
    return "."


def keypad_character(key: str) -> str | None:
    """The character a keypad key named by the kitty protocol types, if it types one."""
    if key == "decimal":
        return keypad_decimal()
    return _KEYPAD.get(key)


class TextInput(Input):
    """An ``Input`` that also takes the keypad's decimal and operator keys."""

    async def _on_key(self, event: events.Key) -> None:
        if event.character is not None:
            return
        char = keypad_character(event.key)
        if char is None:
            return
        event.stop()
        event.prevent_default()
        selection = self.selection
        if selection.is_empty:
            self.insert_text_at_cursor(char)
        else:
            self.replace(char, *selection)


if sys.platform == "win32":
    import ctypes

    _map_virtual_key = ctypes.WinDLL("user32").MapVirtualKeyW
    _map_virtual_key.argtypes = [ctypes.c_uint, ctypes.c_uint]
    _map_virtual_key.restype = ctypes.c_uint

    def _layout_char(virtual_key: int) -> str:
        # The high bit marks a dead key; the low word is the character.
        code = _map_virtual_key(virtual_key, _MAPVK_VK_TO_CHAR) & 0xFFFF
        return chr(code) if code and chr(code).isprintable() else ""

else:

    def _layout_char(virtual_key: int) -> str:
        return ""
