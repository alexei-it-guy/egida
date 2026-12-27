"""Apply mode: write operations, planning, apply/verify/undo and the local run record."""

import json
from pathlib import Path

import pytest

from egida.execution.base import ENVIRONMENT_PREFIX
from egida.privileges.sudo import NONINTERACTIVE_PREFIX, PASSWORD_PREFIX
from egida.remediation import operations as ops
from egida.remediation.artifacts import RunRecorder, load_manifest, rollback_script
from egida.remediation.engine import ANTI_LOCKOUT_REASON, check_undo_steps
from egida.remediation.handlers import HANDLERS, FixError, set_login_defs, set_sysctl
from egida.remediation.models import ChangeStatus, PlannedChange
from egida.remediation.session import ApplyError, remediate, undo
from egida.rules.loader import load_rules
from egida.rules.whitelist import WHITELIST
from tests.fake_linux import FakeLinux, File
from tests.fakes import make_rule

ROOT = Path(__file__).parents[2]
CATALOGUE = {rule.id: rule for rule in load_rules(ROOT / "data" / "rules")}
RUN = "20261218T101500Z"
LOGIN_DEFS = "MAIL_DIR /var/mail\nPASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\n"
SELECTED = [
    CATALOGUE[rule_id]
    for rule_id in (
        "filesystem.crontab-permissions",
        "kernel.kptr-restricted",
        "users.password-max-days",
        "users.password-min-days",
        "kernel.dmesg-restricted",
    )
]


def debian_host(**options: object) -> FakeLinux:
    return FakeLinux(
        {
            "/etc/crontab": File("SHELL=/bin/sh\n", "644"),
            "/etc/login.defs": File(LOGIN_DEFS, "644"),
            "/tmp": File("", "777"),
        },
        {"kernel.kptr_restrict": "0", "kernel.dmesg_restrict": "1"},
        **options,  # type: ignore[arg-type]
    )


def writes(host: FakeLinux) -> list[str]:
    return [command for command in host.commands if ops.is_allowed(_bare(command))]


def _bare(command: str) -> str:
    bare = command.removeprefix(ENVIRONMENT_PREFIX + " ")
    return bare.removeprefix(NONINTERACTIVE_PREFIX).removeprefix(PASSWORD_PREFIX)


# --- write operations -------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        f"mkdir -p -m 0700 -- /var/backups/egida/{RUN}",
        f"cp -a -- /etc/login.defs /var/backups/egida/{RUN}/01-etc_login.defs",
        "cp -a -- /etc/login.defs /etc/login.defs.egida-new",
        f"cp -a -- /var/backups/egida/{RUN}/01-etc_login.defs /etc/login.defs.egida-new",
        "tee -- /etc/sysctl.d/99-zz-egida-hardening.conf.egida-new",
        "mv -f -- /etc/login.defs.egida-new /etc/login.defs",
        "rm -f -- /etc/sysctl.d/99-zz-egida-hardening.conf",
        "chmod 0600 -- /etc/crontab",
        "chmod 1777 -- /tmp",
        "sysctl -w kernel.kptr_restrict=1",
        "sysctl -w net.ipv4.conf.all.accept_redirects=0",
    ],
)
def test_apply_operations_accept_their_templates(command: str) -> None:
    assert ops.is_allowed(command)


@pytest.mark.parametrize(
    "command",
    [
        "rm -rf /",
        "rm -f -- /etc/passwd",
        "rm -f -- /etc/login.defs",
        "tee -- /etc/shadow",
        "tee -- /etc/sudoers",
        "tee -a -- /etc/login.defs.egida-new",
        "tee -- /etc/login.defs",
        "mv -f -- /tmp/evil /etc/login.defs",
        "mv -f -- /etc/login.defs.egida-new /etc/shadow",
        "cp -a -- /etc/shadow /var/backups/egida/20261218T101500Z/01-shadow",
        "cp -a -- /etc/login.defs /tmp/copy",
        f"cp -a -- /etc/login.defs /var/backups/egida/{RUN}/../../../etc/cron.d/x",
        "cp -a -- /etc/login.defs /var/backups/egida/latest/01-x",
        "mkdir -p -m 0777 -- /var/backups/egida/20261218T101500Z",
        "mkdir -p -m 0700 -- /etc/egida",
        "chmod 777 -- /",
        "chmod u+s -- /bin/sh",
        "chmod -R 0600 -- /etc",
        "chmod 0600 -- /etc/../root",
        "sysctl -w kernel.kptr_restrict=1;reboot",
        "sysctl -w kernel.modules_disabled=1",
        "chmod 4755 -- /bin/sh",
        "chmod 2755 -- /usr/bin/x",
        "chmod 06755 -- /bin/sh",
        "sysctl -w kernel.*=0",
        "sysctl -w kernel.core_pattern=|/tmp/x",
        "sysctl -p /tmp/evil.conf",
        "chmod 0600 -- /etc/crontab; rm -rf /",
        "sh -c 'chmod 600 /etc/crontab'",
    ],
)
def test_apply_operations_reject_everything_else(command: str) -> None:
    assert not ops.is_allowed(command)


def test_audit_whitelist_never_gains_a_writing_program() -> None:
    writers = {"tee", "mv", "cp", "chmod", "rm", "mkdir"}
    assert not writers & {spec.program for spec in WHITELIST}
    assert not any(spec.template.startswith("sysctl -w") for spec in WHITELIST)


def test_operation_builder_refuses_unlisted_commands() -> None:
    assert ops.operation("chmod", "0600", "--", "/etc/crontab") == "chmod 0600 -- /etc/crontab"
    with pytest.raises(ValueError, match="not an allowed"):
        ops.operation("rm", "-f", "--", "/etc/passwd")


# --- catalogue fixes ----------------------------------------------------------------------


def test_every_catalogue_fix_with_a_handler_has_valid_parameters() -> None:
    for rule in CATALOGUE.values():
        fix = rule.fix or {}
        handler = HANDLERS.get(str(fix.get("type")))
        if handler is None:
            continue
        change = PlannedChange(
            index=1,
            rule_id=rule.id,
            title=rule.title,
            fix_type=handler.fix_type,
            target="",
            params=dict(fix.get("params") or {}),
            status=ChangeStatus.READY,
        )
        handler._params(change)  # type: ignore[attr-defined]


def test_every_sshd_option_fix_goes_through_anti_lockout() -> None:
    for rule in CATALOGUE.values():
        if (rule.fix or {}).get("type") == "sshd_option":
            assert rule.flags.get("affects_ssh"), rule.id


def test_config_editors_replace_the_first_active_setting() -> None:
    assert set_login_defs("# PASS_MAX_DAYS 1\nPASS_MAX_DAYS 99999\n", "PASS_MAX_DAYS", "365") == (
        "# PASS_MAX_DAYS 1\nPASS_MAX_DAYS\t365\n"
    )
    assert set_login_defs("UMASK 022", "PASS_MIN_DAYS", "1") == "UMASK 022\nPASS_MIN_DAYS\t1\n"
    assert set_login_defs("PASS_MAX_DAYSX 1\n", "PASS_MAX_DAYS", "9").endswith("PASS_MAX_DAYS\t9\n")
    created = set_sysctl(None, "kernel.kptr_restrict", "1")
    assert created.startswith("# Managed by EGIDA")
    assert set_sysctl(created, "kernel.kptr_restrict", "2").count("kptr_restrict") == 1


# --- plan ---------------------------------------------------------------------------------


async def test_plan_previews_without_writing() -> None:
    host = debian_host()
    session = await remediate(host, SELECTED, host="web01")
    plan = {change.rule_id: change for change in session.plan}
    assert session.run is None
    assert writes(host) == []
    assert "kernel.dmesg-restricted" not in plan  # passes already
    assert plan["filesystem.crontab-permissions"].diff == "/etc/crontab: 644 -> 0600"
    assert plan["kernel.kptr-restricted"].status == ChangeStatus.READY
    assert "+kernel.kptr_restrict = 1" in plan["kernel.kptr-restricted"].diff
    # Both login.defs changes stack in the preview.
    assert "+PASS_MAX_DAYS\t365" in plan["users.password-max-days"].diff
    assert "+PASS_MIN_DAYS\t1" in plan["users.password-min-days"].diff
    assert "PASS_MAX_DAYS\t365" in plan["users.password-min-days"].diff


async def test_changes_affecting_ssh_are_blocked_before_any_handler() -> None:
    rule = make_rule(
        "ssh.config",
        command="stat -c %a -- /etc/crontab",
        expect={"operator": "mode_within", "value": "600"},
        fix={"type": "file_permissions", "params": {"path": "/etc/crontab", "mode": "0600"}},
        flags={"affects_ssh": True},
    )
    host = debian_host()
    session = await remediate(host, [rule], host="web01", apply=True)
    (change,) = session.plan
    assert change.status == ChangeStatus.BLOCKED
    assert change.reason == ANTI_LOCKOUT_REASON
    assert writes(host) == []
    assert host.files["/etc/crontab"].mode == "644"


async def test_fixes_never_loosen_a_mode_but_may_add_the_sticky_bit() -> None:
    loosen = make_rule(
        "x.loosen",
        command="stat -c %a -- /etc/crontab",
        expect={"operator": "equals", "value": "666"},
        fix={"type": "file_permissions", "params": {"path": "/etc/crontab", "mode": "0666"}},
    )
    session = await remediate(
        debian_host(), [loosen, CATALOGUE["filesystem.tmp-sticky"]], host="web01"
    )
    blocked, sticky = session.plan
    assert blocked.status == ChangeStatus.BLOCKED
    assert "only tighten" in (blocked.reason or "")
    assert sticky.status == ChangeStatus.READY
    assert sticky.diff == "/tmp: 777 -> 1777"


async def test_rules_without_a_handler_are_listed_as_unsupported() -> None:
    rule = make_rule(
        "x.future",
        expect={"operator": "equals", "value": "never"},
        fix={"type": "package_removed", "params": {"package": "telnetd"}},
    )
    no_fix = make_rule("x.nofix", expect={"operator": "equals", "value": "never"})
    host = FakeLinux(sysctl={"kernel.randomize_va_space": "2"})
    session = await remediate(host, [rule, no_fix], host="web01")
    assert [change.status for change in session.plan] == [ChangeStatus.UNSUPPORTED] * 2


async def test_missing_kernel_parameter_is_blocked() -> None:
    host = FakeLinux({}, {"kernel.kptr_restrict": "0"})
    rule = CATALOGUE["kernel.unprivileged-bpf-disabled"].model_copy(
        update={"check": CATALOGUE["kernel.kptr-restricted"].check}
    )
    (change,) = (await remediate(host, [rule], host="web01")).plan
    assert change.status == ChangeStatus.BLOCKED
    assert "no parameter kernel.unprivileged_bpf_disabled" in (change.reason or "")


async def test_apply_needs_root_or_sudo() -> None:
    with pytest.raises(ApplyError, match="root, sudo or doas"):
        await remediate(FakeLinux(uid=1000), SELECTED, host="web01")


# --- apply, verify, undo ------------------------------------------------------------------


async def test_apply_backs_up_applies_verifies_and_records(tmp_path: Path) -> None:
    host = debian_host()
    recorder = RunRecorder(tmp_path / "run")
    session = await remediate(host, SELECTED, host="web01", apply=True, recorder=recorder.record)
    assert session.run is not None
    statuses = {change.rule_id: change.status for change in session.run.changes}
    assert set(statuses.values()) == {ChangeStatus.APPLIED}
    assert host.files["/etc/crontab"].mode == "600"
    assert host.sysctl["kernel.kptr_restrict"] == "1"
    assert host.files[ops.SYSCTL_FILE].content.endswith("kernel.kptr_restrict = 1\n")
    assert host.files[ops.SYSCTL_FILE].mode == "644"
    login = host.files["/etc/login.defs"].content
    assert "PASS_MAX_DAYS\t365" in login and "PASS_MIN_DAYS\t1" in login
    assert not any(path.endswith(ops.STAGING_SUFFIX) for path in host.files)
    # Server-side backups of each rewritten file, one per change.
    backup_dir = session.run.backup_dir
    assert host.files[f"{backup_dir}/03-etc_login.defs"].content == LOGIN_DEFS
    assert "PASS_MAX_DAYS\t365" in host.files[f"{backup_dir}/04-etc_login.defs"].content
    # Local record.
    manifest = load_manifest(tmp_path / "run" / "manifest.json")
    assert [change.status for change in manifest.applied] == [ChangeStatus.APPLIED] * 4
    assert (tmp_path / "run" / "backups" / "03-etc_login.defs").read_text() == LOGIN_DEFS
    changes = (tmp_path / "run" / "CHANGES.md").read_text()
    assert "applied and verified" in changes and "```diff" in changes
    rollback = (tmp_path / "run" / "rollback.sh").read_text()
    assert rollback.startswith("#!/bin/sh") and "set -eu" in rollback
    assert rollback.index("# 4.") < rollback.index("# 1.")  # newest first
    # File content travels on stdin, never in the manifest.
    assert "PASS_MIN_DAYS\t1" not in json.dumps(json.loads(manifest.model_dump_json()))


async def test_failed_verification_rolls_the_change_back() -> None:
    host = debian_host(frozen_sysctl=("kernel.kptr_restrict",))
    session = await remediate(host, [CATALOGUE["kernel.kptr-restricted"]], host="web01", apply=True)
    assert session.run is not None
    (change,) = session.run.changes
    assert change.status == ChangeStatus.ROLLED_BACK
    assert change.verification == "FAIL"
    assert ops.SYSCTL_FILE not in host.files
    assert host.sysctl["kernel.kptr_restrict"] == "0"


async def test_a_failed_step_is_undone_and_later_changes_still_run() -> None:
    host = debian_host(failing=("tee -- /etc/login.defs.egida-new",))
    rules = [CATALOGUE["users.password-max-days"], CATALOGUE["filesystem.crontab-permissions"]]
    session = await remediate(host, rules, host="web01", apply=True)
    assert session.run is not None
    login, crontab = session.run.changes
    assert login.status == ChangeStatus.FAILED
    assert "simulated failure" in (login.error or "")
    assert host.files["/etc/login.defs"].content == LOGIN_DEFS
    assert "/etc/login.defs.egida-new" not in host.files
    assert crontab.status == ChangeStatus.APPLIED


async def test_undo_failure_is_reported_loudly() -> None:
    host = debian_host(
        failing=("tee -- /etc/login.defs.egida-new", "mv -f -- /etc/login.defs.egida-new")
    )
    session = await remediate(
        host, [CATALOGUE["users.password-max-days"]], host="web01", apply=True
    )
    assert session.run is not None
    assert session.run.changes[0].status == ChangeStatus.UNDO_FAILED


async def test_undo_restores_an_earlier_run(tmp_path: Path) -> None:
    host = debian_host()
    recorder = RunRecorder(tmp_path)
    await remediate(host, SELECTED, host="web01", apply=True, recorder=recorder.record)
    run = load_manifest(tmp_path / "manifest.json")
    undone = await undo(host, run)
    assert all(change.status == ChangeStatus.ROLLED_BACK for change in undone.changes)
    assert host.files["/etc/crontab"].mode == "644"
    assert host.files["/etc/login.defs"].content == LOGIN_DEFS
    assert host.sysctl["kernel.kptr_restrict"] == "0"
    assert ops.SYSCTL_FILE not in host.files


async def test_undo_refuses_another_host_and_tampered_manifests(tmp_path: Path) -> None:
    host = debian_host()
    recorder = RunRecorder(tmp_path)
    await remediate(host, SELECTED, host="web01", apply=True, recorder=recorder.record)
    run = load_manifest(tmp_path / "manifest.json")
    other = debian_host()
    other.host_key_fingerprint = "ssh-ed25519 SHA256:other"
    with pytest.raises(ApplyError, match="different host key"):
        await undo(other, run)
    tampered = run.model_copy(deep=True)
    tampered.applied[0].undo[0].command = "rm -rf /"
    with pytest.raises(ValueError, match="not an allowed"):
        check_undo_steps(tampered)
    retargeted = run.model_copy(deep=True)
    retargeted.applied[0].undo[0].command = "chmod 0777 -- /etc/passwd"
    with pytest.raises(ValueError, match="another file"):
        check_undo_steps(retargeted)
    emptied = run.model_copy(deep=True)
    emptied.applied[-1].undo[0].command = "tee -- /etc/login.defs.egida-new"
    with pytest.raises(ValueError, match="not an undo operation"):
        check_undo_steps(emptied)
    foreign = run.model_copy(deep=True)
    step = next(
        step for change in foreign.applied for step in change.undo if "backups" in step.command
    )
    step.command = step.command.replace(run.run_id, "20200101T000000Z")
    with pytest.raises(ValueError, match="another run"):
        check_undo_steps(foreign)
    assert rollback_script(run).count("chmod 644 -- /etc/crontab") == 1


async def test_sudo_password_and_file_content_share_stdin() -> None:
    host = debian_host(uid=1000, sudo="password", sudo_password="s3cret")
    session = await remediate(
        host,
        [CATALOGUE["users.password-max-days"]],
        host="web01",
        apply=True,
        prompt=True,
        password_reader=lambda _prompt: "s3cret",
    )
    assert session.run is not None
    assert session.run.changes[0].status == ChangeStatus.APPLIED
    assert "PASS_MAX_DAYS\t365" in host.files["/etc/login.defs"].content
    assert all("s3cret" not in command for command in host.commands)
    assert all("s3cret" not in content for content in host.stdins.values())


async def test_a_reused_sudo_ticket_never_hands_the_password_to_a_command() -> None:
    """Fedora's sudo reuses its ticket within one SSH connection and then reads no password
    from stdin: sent ahead of the data, it reached ``tee`` and was written into
    /etc/login.defs and the sysctl file (found by the lab suite)."""
    host = debian_host(uid=1000, sudo="password", sudo_password="s3cret", sudo_ticket=True)
    session = await remediate(
        host,
        [CATALOGUE["users.password-max-days"], CATALOGUE["kernel.kptr-restricted"]],
        host="web01",
        apply=True,
        prompt=True,
        password_reader=lambda _prompt: "s3cret",
    )
    assert session.run is not None
    assert {change.status for change in session.run.changes} == {ChangeStatus.APPLIED}
    assert all("s3cret" not in file.content for file in host.files.values())
    assert all("s3cret" not in content for content in host.stdins.values())
    assert all("s3cret" not in command for command in host.commands)


async def test_confirmation_can_refuse_the_plan() -> None:
    host = debian_host(sudo="nopasswd", uid=1000)
    session = await remediate(host, SELECTED, host="web01", apply=True, confirm=lambda plan: False)
    assert session.run is None
    assert writes(host) == []


def test_handler_parameters_are_validated() -> None:
    change = PlannedChange(
        index=1,
        rule_id="x",
        title="x",
        fix_type="sysctl",
        target="",
        params={"key": "kernel.core_pattern", "value": "|/tmp/x"},
        status=ChangeStatus.READY,
    )
    with pytest.raises(FixError):
        HANDLERS["sysctl"]._params(change)  # type: ignore[attr-defined]


async def test_setuid_files_are_never_changed() -> None:
    host = FakeLinux({"/usr/bin/tool": File("", "4755")})
    rule = make_rule(
        "x.setuid",
        command="stat -c %a -- /usr/bin/tool",
        expect={"operator": "mode_within", "value": "755"},
        fix={"type": "file_permissions", "params": {"path": "/usr/bin/tool", "mode": "0755"}},
    )
    (change,) = (await remediate(host, [rule], host="web01", apply=True)).plan
    assert change.status == ChangeStatus.BLOCKED
    assert "setuid" in (change.reason or "")
    assert host.files["/usr/bin/tool"].mode == "4755"


def test_a_fix_can_never_set_setuid_bits() -> None:
    change = PlannedChange(
        index=1,
        rule_id="x",
        title="x",
        fix_type="file_permissions",
        target="",
        params={"path": "/usr/bin/tool", "mode": "4755"},
        status=ChangeStatus.READY,
    )
    with pytest.raises(FixError, match="setuid"):
        HANDLERS["file_permissions"]._params(change)  # type: ignore[attr-defined]


async def test_read_only_kernel_parameters_fail_cleanly() -> None:
    # Unprivileged containers: /proc/sys belongs to the host and refuses writes.
    host = debian_host(failing=("sysctl -w kernel.kptr_restrict",))
    session = await remediate(host, [CATALOGUE["kernel.kptr-restricted"]], host="web01", apply=True)
    assert session.run is not None
    (change,) = session.run.changes
    assert change.status == ChangeStatus.FAILED
    assert ops.SYSCTL_FILE not in host.files
    assert not any(path.endswith(ops.STAGING_SUFFIX) for path in host.files)
    assert host.sysctl["kernel.kptr_restrict"] == "0"
    assert not any(command.endswith("kernel.kptr_restrict=0") for command in host.commands)
