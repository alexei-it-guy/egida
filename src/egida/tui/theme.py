"""Palette, shared CSS and small renderers for the EGIDA terminal interface."""

from rich.text import Text
from textual.containers import Horizontal
from textual.widgets import Static

from egida import __version__
from egida.core.models import PrivilegeLevel, ResultStatus, Severity
from egida.remediation.models import ChangeStatus

GOLD = "#D6B15F"
GREEN = "#328942"
GREEN_T = "#5CC06F"
BLUE = "#388BFD"
BLUE_BTN = "#1F6FEB"
RED = "#E5534B"
ORANGE = "#F0883E"
GREY = "#8b949e"
MUTED = "#9a9ca5"

BASE_CSS = f"""
Screen {{ background: #16171b; }}
* {{ scrollbar-background: #1e1f24; scrollbar-color: #3a3b42; scrollbar-size-vertical: 1; }}
.brand {{ height: 1; background: #1e1f24; color: #c9cbd1; padding: 0 1; }}
.brand Static {{ width: 1fr; }}
.brand .brand-right {{ text-align: right; }}
.panel {{
    border: round #34353c;
    border-title-color: {GOLD};
    border-title-style: bold;
    background: #1e1f24;
}}
.panel:focus, .panel:focus-within {{ border: round {BLUE}; }}
.lbl {{ color: {MUTED}; margin-top: 1; }}
.hint {{ color: {GREY}; }}
.error {{ color: {RED}; }}
Button {{ margin: 0 1; min-width: 14; height: 1; border: none; padding: 0 2; }}
Button.-primary {{ background: {BLUE_BTN}; color: white; }}
Button.-success {{ background: {GREEN}; color: white; }}
Button.-warning {{ background: #9a6b16; color: white; }}
Button.-default {{ background: #2c2d33; }}
Button:disabled {{ color: #6e7078; }}
/* Box-drawing borders, not Textual's "tall" block-element border: block glyphs (▊▔▁▎)
   are drawn with gaps or shifted by several Windows terminals and SSH clients. */
Input {{ background: #1e1f24; border: round #34353c; }}
Input:focus {{ background-tint: transparent; border: round {BLUE}; }}
Select {{ background: transparent; border: none; }}
Select > SelectCurrent {{ background: #1e1f24; border: round #34353c; }}
Select:focus > SelectCurrent {{ background-tint: transparent; border: round {BLUE}; }}
DataTable {{ background: #1e1f24; }}
DataTable > .datatable--header {{ background: #26272d; color: {GOLD}; text-style: bold; }}
DataTable > .datatable--cursor {{ background: {BLUE_BTN}; }}
Tree > .tree--cursor {{ background: #2a3a55; }}
Footer {{ background: #1e1f24; }}
Checkbox, RadioButton {{ background: transparent; border: none; }}
RadioSet {{ background: transparent; border: none; }}
TabbedContent Tabs {{ background: #1e1f24; }}
Tab.-active {{ color: {GOLD}; }}
Underline > .underline--bar {{ color: {BLUE}; }}
.dialog-screen {{ align: center middle; background: #000000 60%; }}
.dialog {{
    width: 96;
    max-width: 100%;
    height: auto;
    max-height: 100%;
    padding: 1 2;
    border: round {GOLD};
    background: #1e1f24;
    border-title-color: {GOLD};
    border-title-style: bold;
}}
.dialog-buttons {{ height: 1; align: right middle; margin-top: 1; }}
"""

SEVERITY_STYLE: dict[Severity, tuple[str, str]] = {
    Severity.CRITICAL: ("Crítica", RED),
    Severity.HIGH: ("Alta", ORANGE),
    Severity.MEDIUM: ("Media", GOLD),
    Severity.LOW: ("Baja", GREY),
    Severity.INFO: ("Info", "dim"),
}

STATUS_STYLE: dict[ResultStatus, tuple[str, str]] = {
    ResultStatus.PASS: ("✔ PASA", f"bold {GREEN_T}"),
    ResultStatus.FAIL: ("✖ FALLA", f"bold {RED}"),
    ResultStatus.MANUAL: ("? MANUAL", f"bold {BLUE}"),
    ResultStatus.WARNING: ("▲ AVISO", f"bold {GOLD}"),
    ResultStatus.ERROR: ("! ERROR", f"bold {ORANGE}"),
    ResultStatus.NOT_CHECKED: ("○ SIN COMPROBAR", GOLD),
    ResultStatus.NOT_APPLICABLE: ("– NO APLICA", "dim"),
}

PRIVILEGE_LABEL: dict[PrivilegeLevel, str] = {
    PrivilegeLevel.NONE: "ninguno",
    PrivilegeLevel.USER: "usuario",
    PrivilegeLevel.SUDO: "sudo",
    PrivilegeLevel.ROOT: "root",
}

CATEGORY_LABEL = {
    "ssh": "SSH",
    "users": "Usuarios y PAM",
    "network": "Red y firewall",
    "kernel": "Kernel (sysctl)",
    "filesystem": "Sistema de archivos",
    "logging": "Logs y auditd",
    "services": "Servicios",
    "updates": "Actualizaciones",
}


def category_label(category: str) -> str:
    return CATEGORY_LABEL.get(category, category.replace("-", " ").capitalize())


def severity_text(severity: Severity) -> Text:
    label, style = SEVERITY_STYLE[severity]
    return Text(f"■ {label}", style=style)


#: Apply-mode change states, as the plan and the results show them.
CHANGE_STYLE: dict[ChangeStatus, tuple[str, str]] = {
    ChangeStatus.READY: ("● listo", f"bold {BLUE}"),
    ChangeStatus.NOOP: ("✔ ya cumple", GREEN_T),
    ChangeStatus.BLOCKED: ("⊘ bloqueado", ORANGE),
    ChangeStatus.UNSUPPORTED: ("– sin fix automático", "dim"),
    ChangeStatus.APPLIED: ("✔ aplicado", f"bold {GREEN_T}"),
    ChangeStatus.ROLLED_BACK: ("↺ revertido", GOLD),
    ChangeStatus.FAILED: ("✖ falló, deshecho", RED),
    ChangeStatus.UNDO_FAILED: ("‼ deshacer falló", f"bold {RED}"),
}


def agree(count: int, singular: str, plural: str) -> str:
    """The word that agrees with ``count``: ``cambio`` for 1, ``cambios`` otherwise."""
    return singular if count == 1 else plural


def counted(count: int, singular: str, plural: str) -> str:
    """``1 cambio``, ``2 cambios``."""
    return f"{count} {agree(count, singular, plural)}"


def change_text(status: ChangeStatus) -> Text:
    label, style = CHANGE_STYLE[status]
    return Text(label, style=style)


def status_text(status: ResultStatus | None) -> Text:
    if status is None:
        return Text("… pendiente", style="dim")
    label, style = STATUS_STYLE[status]
    return Text(label, style=style)


def brand() -> Horizontal:
    left = Text.assemble(
        ("◆ EGIDA", f"bold {GOLD}"),
        (f" v{__version__} · auditor y hardening Linux", "dim"),
    )
    right = Text.assemble(("by ", "dim"), ("Alexei-IT", "bold"), (" · MIT", "dim"))
    return Horizontal(Static(left), Static(right, classes="brand-right"), classes="brand")
