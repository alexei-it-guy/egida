"""The passphrase of an encrypted ``--key``, asked once before EGIDA connects."""

import getpass
import sys
from pathlib import Path
from typing import NoReturn

import typer

from egida.core.exceptions import KeyPassphraseError, TargetConnectionError
from egida.execution.ssh import key_is_encrypted, load_client_key

ATTEMPTS = 3


def can_prompt() -> bool:
    """A person can type a passphrase: both stdin and stdout are terminals."""
    return sys.stdin.isatty() and sys.stdout.isatty()


def key_passphrase(key: Path | None, *, non_interactive: bool = False) -> str | None:
    """The passphrase for ``key`` if it is encrypted, checked against the local file.

    None when there is no key or it is not encrypted. The passphrase is read without
    echo, at most three times, and checked by decrypting the key here: a wrong one never
    reaches a server. It is held only in memory, for the connections of this command
    (the anti-lockout new-connection test opens one more). Without a terminal, or with
    --non-interactive, an encrypted key ends the command with exit code 2.
    """
    if key is None:
        return None
    path = str(key)
    try:
        if not key_is_encrypted(path):
            return None
    except TargetConnectionError as exc:
        _fail(str(exc))
    if non_interactive or not can_prompt():
        _fail(
            f"the key {path} is encrypted and its passphrase cannot be asked here "
            "(no terminal, or --non-interactive): run egida in a terminal, or add the key "
            "to ssh-agent and leave out --key"
        )
    for _attempt in range(ATTEMPTS):
        passphrase = getpass.getpass(f"Passphrase for {path}: ")
        try:
            load_client_key(path, passphrase)
        except KeyPassphraseError:
            typer.echo("Incorrect passphrase.", err=True)
            continue
        except TargetConnectionError as exc:
            _fail(str(exc))
        return passphrase
    _fail(f"no correct passphrase for {path} after {ATTEMPTS} attempts")


def _fail(message: str) -> NoReturn:
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(code=2)
