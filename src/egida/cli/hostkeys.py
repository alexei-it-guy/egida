"""``egida hostkeys add``: trust a new server's host key after the user checks it.

The key is fetched without offering any credentials and saved only when the user types
``yes`` at a terminal, or when it matches a fingerprint given with ``--fingerprint``. A
key that differs from the stored one is never replaced here.
"""

import asyncio
import sys
from pathlib import Path
from typing import Annotated

import typer

from egida.cli.keys import key_passphrase
from egida.core.exceptions import EgidaError
from egida.execution.ssh import (
    DEFAULT_KNOWN_HOSTS,
    HostKeyProbe,
    enroll_unknown_host_keys,
    split_host_port,
)

hostkeys_app = typer.Typer(help="Trust SSH host keys in EGIDA's store.")

# Where the server keeps each key type, to compare the fingerprint at its console.
_SERVER_KEY_FILES = {
    "ssh-ed25519": "/etc/ssh/ssh_host_ed25519_key.pub",
    "ssh-rsa": "/etc/ssh/ssh_host_rsa_key.pub",
    "ecdsa-sha2-nistp256": "/etc/ssh/ssh_host_ecdsa_key.pub",
    "ecdsa-sha2-nistp384": "/etc/ssh/ssh_host_ecdsa_key.pub",
    "ecdsa-sha2-nistp521": "/etc/ssh/ssh_host_ecdsa_key.pub",
}


def _interactive() -> bool:
    """A person can read the fingerprint and answer: both stdin and stdout are terminals.

    stdin alone is not enough: on Windows it is a "terminal" when redirected from NUL.
    """
    return sys.stdin.isatty() and sys.stdout.isatty()


def _digest(value: str) -> str:
    """``SHA256:abc`` from ``abc``, ``SHA256:abc`` or ``ssh-ed25519 SHA256:abc``."""
    value = value.strip().split()[-1] if value.strip() else ""
    return value if value.startswith("SHA256:") else f"SHA256:{value}"


def _describe(probe: HostKeyProbe) -> str:
    algorithm = probe.key.get_algorithm()
    where = probe.host if probe.port == 22 else f"{probe.host} port {probe.port}"
    if probe.address and probe.address != probe.host:
        where += f" ({probe.address})"
    lines = [f"Host:        {where}", f"Fingerprint: {probe.fingerprint}"]
    key_file = _SERVER_KEY_FILES.get(algorithm)
    if key_file:
        lines.append(f"Compare it on the server's console: ssh-keygen -lf {key_file}")
    return "\n".join(lines)


@hostkeys_app.command("add")
def hostkeys_add(
    target: Annotated[
        str,
        typer.Argument(help="USER@HOST[:PORT], or HOST[:PORT], of the new server."),
    ],
    port: Annotated[
        int | None,
        typer.Option(min=1, max=65535, help="SSH port: 22 unless the target gives one."),
    ] = None,
    known_hosts: Annotated[
        Path, typer.Option(help="EGIDA's persistent host-key store.")
    ] = DEFAULT_KNOWN_HOSTS,
    fingerprint: Annotated[
        str | None,
        typer.Option(
            help="Expected SHA256 fingerprint, checked out of band: trust the key only if "
            "it matches, without asking (for scripts)."
        ),
    ] = None,
    proxy_jump: Annotated[
        str | None,
        typer.Option(help="USER@HOST[:PORT] jump host; its key is checked first."),
    ] = None,
    key: Annotated[Path | None, typer.Option(help="Key for the jump host login.")] = None,
    no_agent: Annotated[
        bool, typer.Option("--no-agent", help="Do not use keys from the SSH agent.")
    ] = False,
    timeout: Annotated[float, typer.Option(min=1, max=300)] = 10.0,
) -> None:
    """Show a server's host key fingerprint and trust it once you confirm it.

    No credentials are sent to the server. Exit code: 0 trusted (or already trusted),
    1 declined, 2 refused (changed or revoked key, wrong fingerprint, no terminal).
    """
    try:
        host, target_port = split_host_port(target.rpartition("@")[2])
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from None
    if port is not None and target_port is not None and port != target_port:
        raise typer.BadParameter(
            f"the target names port {target_port} but --port is {port}; give only one"
        )
    port = port or target_port or 22
    if fingerprint is None and not _interactive():
        typer.echo(
            "error: confirming a host key needs an interactive terminal; "
            "pass --fingerprint with the expected SHA256 fingerprint instead",
            err=True,
        )
        raise typer.Exit(code=2)
    expected = _digest(fingerprint) if fingerprint is not None else None
    asked: list[HostKeyProbe] = []
    mismatched: list[HostKeyProbe] = []
    unknown_jump: list[HostKeyProbe] = []

    async def confirm(probe: HostKeyProbe) -> bool:
        asked.append(probe)
        typer.echo(_describe(probe))
        if expected is not None:
            if proxy_jump and probe.host != host:
                # --fingerprint vouches for the target only, never for its jump host.
                unknown_jump.append(probe)
                return False
            if probe.key.get_fingerprint("sha256") != expected:
                mismatched.append(probe)
                return False
            return True
        answer = typer.prompt(
            "Trust this key? Type 'yes' to confirm", default="", show_default=False
        )
        return str(answer).strip().lower() == "yes"

    try:
        accepted = asyncio.run(
            enroll_unknown_host_keys(
                host=host,
                port=port,
                known_hosts=str(known_hosts),
                timeout=timeout,
                confirm=confirm,
                key_filename=str(key) if key else None,
                allow_agent=not no_agent,
                proxy_jump=proxy_jump,
                # The key logs in to the jump host only; without one it is never read.
                passphrase=key_passphrase(key) if proxy_jump else None,
            )
        )
    except EgidaError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    if unknown_jump:
        typer.echo(
            f"error: the jump host {unknown_jump[0].host} is not trusted yet; add it first "
            "(--fingerprint applies to the target only); nothing was saved",
            err=True,
        )
        raise typer.Exit(code=2)
    if mismatched:
        typer.echo(
            f"error: the fingerprint of {mismatched[0].host} does not match --fingerprint; "
            "nothing was saved",
            err=True,
        )
        raise typer.Exit(code=2)
    if not accepted:
        typer.echo("Not trusted; nothing was saved.", err=True)
        raise typer.Exit(code=1)
    if asked:
        typer.echo(f"Trusted and saved to {known_hosts}")
    else:
        typer.echo(f"{host} is already trusted in {known_hosts}")
