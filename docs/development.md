# Development

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy src && pytest
```

CI (`.github/workflows/ci.yml`) runs on every pull request and on pushes to `main`:
- ruff and mypy;
- pytest on Linux, macOS and Windows with Python 3.12 and 3.13 (`tests/system` skips
  itself there, with no lab hosts);
- a build of the sdist and wheel, then a clean install of the wheel that loads the
  catalogue from outside the checkout.

Tests use pytest-asyncio in auto mode, so `async def test_...` works without markers.
`tests/fakes.py` provides `FakeHost` (a scripted remote host behind the `Executor`
interface) and `make_rule`. SSH protocol tests run an in-process AsyncSSH server; no
network or real host is needed.

New rules need a catalogue test on each family they support (`tests/unit/test_catalogue.py`).
New whitelist templates need cases in `tests/security/test_whitelist.py` for what they must
reject.

CLI exit codes: `0` no FAIL/ERROR, `1` a control failed, `2` an execution or configuration
error prevented verification. `audit inventory` returns the worst code of its hosts, and
an unreachable host counts as `2`.

## Releases

The version lives only in `src/egida/__init__.py` (hatch reads it for the package). To
release, bump it on a branch, merge it, then tag `main`:

```bash
git tag v0.2.0 && git push origin v0.2.0
```

`.github/workflows/release.yml` then:
- builds the sdist and wheel, installs the wheel clean and checks that the tag matches
  `egida version`;
- builds a PyInstaller binary (`packaging/egida.spec`, steps in
  `.github/actions/binary`) on Linux (Ubuntu 22.04, for an older glibc), macOS arm64 and
  Windows, and runs each one outside the checkout;
- publishes the wheel, the sdist, the Linux and Windows binaries and `SHA256SUMS` as a
  GitHub Release with generated notes, without waiting for macOS;
- adds the macOS binary and its checksum to that release once its runner finishes.
  macOS runners can queue for a long time or be cancelled for lack of capacity: then
  re-run the failed jobs (`gh run rerun <run id> --failed`); the upload replaces any
  earlier macOS file and line.

Pull requests that touch `packaging/`, `pyproject.toml`, `.github/actions/` or the
workflow run the same builds without publishing. To build the binary locally:
`pip install -e ".[dev]" && pyinstaller packaging/egida.spec` (output in `dist/`).

## Without GitHub Actions

When Actions cannot run, two scripts do the same work on a Windows machine with
[uv](https://docs.astral.sh/uv/), using WSL for Linux. They keep their environments in
`.local-ci/` (git-ignored) and in `~/.cache/egida-local-ci/` inside WSL. uv must be
installed in each WSL distribution they use
(`curl -LsSf https://astral.sh/uv/install.sh | sh`).

```bash
python scripts/check.py              # CI checks: Windows and WSL, Python 3.12 and 3.13
python scripts/check.py --no-wsl     # this machine only
python scripts/release.py            # build the release into .local-ci/release-<version>/
python scripts/release.py --publish --notes notes.md
```

- `check.py` runs ruff, `ruff format --check`, mypy and pytest for each Python version,
  here and in WSL `Ubuntu-24.04` (`--distro`), on the working tree as it is. It then
  builds the wheel and installs it in a clean environment. macOS is not covered.
- `release.py` builds from the committed tree (`git archive` of `--ref`, default `HEAD`),
  never from the working tree. The sdist, the wheel and the Linux binary come from WSL
  `Ubuntu-22.04`, the glibc the CI builds on (`wsl --install Ubuntu-22.04` once), and the
  Windows binary from this machine. Every binary gets the CI's smoke test, then
  `SHA256SUMS` is written. There is no macOS binary without a Mac.
- `--publish` needs the tag `v<version>` already pushed and pointing at `--ref`, and no
  release for it yet. It runs `gh release create` with generated notes, puts `--notes`
  and a line saying the macOS binary is missing at the top, and uploads every file.
  Pushing the tag also starts `release.yml`; when Actions cannot run, that run fails
  without publishing anything.

## System tests on lab hosts

`tests/system/` runs EGIDA against real servers and is skipped unless `EGIDA_LAB` names
the targets. Settings come from the environment or the git-ignored `.env`
(`.env.example` lists them): `NAME_IP`, optional `NAME_PORT` and `NAME_KEY`, and a login.
`NAME_ADMIN_USER`/`NAME_ADMIN_PASSWORD` (an administrator with sudo) is preferred over
`NAME_USER`/`NAME_PASSWORD`; the password also answers sudo. The host key must already be
trusted in EGIDA's store (enroll it from the TUI): the tests never accept a key.

```bash
EGIDA_LAB=FEDORA,ALPINE pytest tests/system                      # read-only: strict audit
EGIDA_LAB=FEDORA EGIDA_LAB_CHANGES=1 pytest tests/system -v      # also apply/undo
```

With `EGIDA_LAB_CHANGES=1` the tests apply reversible fixes and undo them, roll back an
SSH change after a refused new connection, and let a 30 s watchdog restore `sshd_config`
on its own. Each snapshots the files and kernel values it may touch and asserts the host
ends as it began. Use disposable VMs with a snapshot anyway, and keep a console open.
Runs leave their record in `/var/backups/egida/<run id>/` on the host; delete old ones by
hand when no longer needed. In containers kernel fixes end `failed` (the host owns
`/proc/sys`); the suite accepts that only when `systemd-detect-virt` names a container or
is missing (Alpine), never `undo-failed` or `rolled-back`. On a VM or bare metal every
reversible fix must apply.

On systemd hosts the watchdog runs as a transient unit (`egida-watchdog-<run>-NN`, see
`systemctl list-units 'egida-watchdog-*'` while a test runs) and sshd reloads through the
`ssh` unit (Debian, Ubuntu) or `sshd` (Fedora, RHEL). Prepare the host first:

- Debian: install `sudo` and add the admin user to the `sudo` group; a minimal install
  with a root password has neither, and root may not log in over SSH with a password.
- Fedora: create an admin user in `wheel` and set `FEDORA_ADMIN_USER` and
  `FEDORA_ADMIN_PASSWORD` (or `FEDORA_KEY`): stock Fedora refuses root over SSH with a
  password. The Cloud Edition also refuses passwords for every user
  (`sshd_config.d/50-cloud-init.conf`): use `FEDORA_KEY`, or for a lab VM put
  `PasswordAuthentication yes` in a drop-in that sorts first (`01-lab-password.conf`, since
  sshd keeps the first value) and expect `ssh.password-authentication-disabled` to FAIL.
  SELinux stays enforcing: the backups and staging copies keep their labels
  (`cp -a`, next to the target). For the `service_state` fixes install the services
  (`dnf install avahi cups`; Workstation ships both). `/tmp` is a `tmp.mount` tmpfs with no
  `/etc/fstab` entry, so `mount_options` is blocked there, as it should be. To exercise
  it, give both mounts an entry with the options they already have, then
  `systemctl daemon-reload`, and remove the lines afterwards (or restore the snapshot):

  ```text
  tmpfs /tmp     tmpfs mode=1777,strictatime,nosuid,nodev,size=50%,nr_inodes=1m 0 0
  tmpfs /dev/shm tmpfs nosuid,nodev 0 0
  ```

- Point `NAME_IP` at the VM, not at the hypervisor (often the lab network's `.1`). Tests
  that change the host fail on bare metal (`systemd-detect-virt` says `none`) unless
  `EGIDA_LAB_BARE_METAL=1`.
- Take a VM snapshot before `EGIDA_LAB_CHANGES=1`, and keep a console open.

```bash
EGIDA_LAB=DEBIAN,FEDORA EGIDA_LAB_CHANGES=1 pytest tests/system -v
```
