"""mount_options fixes: remount /tmp or /dev/shm now and keep the flags in /etc/fstab."""

from pathlib import Path

import pytest

from egida.remediation import operations as ops
from egida.remediation.artifacts import RunRecorder, load_manifest
from egida.remediation.engine import check_undo_steps
from egida.remediation.handlers import HANDLERS, FixError, set_mount_options
from egida.remediation.models import ChangeStatus, PlannedChange
from egida.remediation.session import Login, authorized_context, remediate, undo
from egida.rules.loader import load_rules
from tests.fake_linux import FakeLinux, File

ROOT = Path(__file__).parents[2]
CATALOGUE = {rule.id: rule for rule in load_rules(ROOT / "data" / "rules")}
TMP = CATALOGUE["filesystem.tmp-nosuid-nodev"]
TMP_NOEXEC = CATALOGUE["filesystem.tmp-noexec"]
SHM = CATALOGUE["filesystem.dev-shm-nosuid-nodev"]
FSTAB = (
    "# /etc/fstab: static file system information.\n"
    "UUID=1234-abcd  /      ext4   errors=remount-ro  0 1\n"
    "tmpfs           /tmp   tmpfs  defaults,size=2G   0 0\n"
)


def tmp_host(fstab: str = FSTAB, **options: object) -> FakeLinux:
    return FakeLinux(
        {ops.FSTAB: File(fstab, "644")},
        mounts={"/tmp": ["rw", "relatime", "size=2097152k"]},
        **options,  # type: ignore[arg-type]
    )


def change(params: dict[str, object]) -> PlannedChange:
    return PlannedChange(
        index=1,
        rule_id="x",
        title="x",
        fix_type="mount_options",
        target="",
        params=params,
        status=ChangeStatus.READY,
    )


# --- operations -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "mount -o remount,rw,nosuid,nodev tmpfs /tmp",
        "mount -o remount,rw,nosuid,nodev,noexec,nosymfollow shm /dev/shm",
        "mount -o remount,rw tmpfs /tmp",
        "mount -o remount,rw,noexec /dev/sda3 /tmp",
        # The form 0.2.x recorded in undo steps, which an undo of such a run still runs.
        "mount -o remount,nosuid,nodev /tmp",
        "mount -o remount,suid,dev /tmp",
        "tee -- /etc/fstab.egida-new",
        "mv -f -- /etc/fstab.egida-new /etc/fstab",
    ],
)
def test_mount_operations_accept_their_templates(command: str) -> None:
    assert ops.is_allowed(command)


@pytest.mark.parametrize(
    "command",
    [
        "mount -o remount,nosuid /",
        "mount -o remount,nosuid /home",
        "mount -o remount,ro /tmp",
        "mount -o remount,rw /tmp",
        "mount -o remount /tmp",
        "mount -o remount, /tmp",
        "mount -o remount,nosuid,nosuid /tmp",
        "mount -o remount,nosuid,bind /tmp",
        "mount -o nosuid /tmp",
        "mount -t tmpfs tmpfs /tmp",
        "mount --bind /etc /tmp",
        "mount -o remount,nosuid /tmp/../etc",
        "mount -o remount,rw,nosuid tmpfs /home",
        "mount -o remount,ro,nosuid tmpfs /tmp",
        "mount -o remount,nosuid tmpfs /tmp",
        "mount -o remount,rw,rw tmpfs /tmp",
        "mount -o remount,rw,nosuid,nosuid tmpfs /tmp",
        "mount -o remount,rw,suid tmpfs /tmp",
        "mount -o remount,rw,bind tmpfs /tmp",
        "mount -o remount,rw,size=1G tmpfs /tmp",
        "mount -o remount,rw -o /tmp",
        "mount -o remount,rw ../etc /tmp",
        "mount -o remount,rw /dev/../etc /tmp",
        "mount -o remount,rw 'a;b' /tmp",
        "mount -o remount,rw tmpfs /tmp /dev/shm",
        "umount /tmp",
        "rm -f -- /etc/fstab",
        "tee -- /etc/fstab",
    ],
)
def test_mount_operations_reject_everything_else(command: str) -> None:
    assert not ops.is_allowed(command)


@pytest.mark.parametrize(
    "params",
    [
        {"path": "/", "add": ["nosuid"]},
        {"path": "/home", "add": ["nodev"]},
        {"path": "/tmp", "add": ["ro"]},
        {"path": "/tmp", "add": ["suid"]},
        {"path": "/tmp", "add": []},
        {"path": "/tmp", "add": "nosuid"},
        {"path": "/tmp", "add": ["nosuid", "nosuid"]},
    ],
)
def test_handler_refuses_other_paths_and_options(params: dict[str, object]) -> None:
    with pytest.raises(FixError):
        HANDLERS["mount_options"]._params(change(params))  # type: ignore[attr-defined]


# --- fstab editing ----------------------------------------------------------------------


def test_fstab_edit_changes_only_the_options_field() -> None:
    after = set_mount_options(FSTAB, "/tmp", ["nosuid", "nodev"])
    assert after.splitlines()[:2] == FSTAB.splitlines()[:2]
    expected = "tmpfs           /tmp   tmpfs  defaults,size=2G,nosuid,nodev   0 0"
    assert after.splitlines()[2] == expected


def test_fstab_edit_replaces_opposite_flags_and_keeps_present_ones() -> None:
    fstab = "tmpfs /dev/shm tmpfs rw,suid,nodev 0 0\n"
    assert set_mount_options(fstab, "/dev/shm", ["nosuid", "nodev"]) == (
        "tmpfs /dev/shm tmpfs rw,nodev,nosuid 0 0\n"
    )


@pytest.mark.parametrize(
    ("fstab", "message"),
    [
        ("UUID=1 / ext4 defaults 0 1\n", "no entry for /tmp"),
        ("# tmpfs /tmp tmpfs defaults 0 0\n", "no entry for /tmp"),
        ("tmpfs /tmp tmpfs defaults 0 0\ntmpfs /tmp tmpfs size=1G 0 0\n", "2 entries"),
        ("tmpfs /tmp tmpfs\n", "no options field"),
    ],
)
def test_fstab_edit_refuses_what_it_cannot_change_safely(fstab: str, message: str) -> None:
    with pytest.raises(FixError, match=message):
        set_mount_options(fstab, "/tmp", ["nosuid"])


# --- plan, apply, undo ----------------------------------------------------------------


async def test_plan_previews_the_remount_and_the_fstab_diff() -> None:
    host = tmp_host()
    (planned,) = (await remediate(host, [TMP], host="web01")).plan
    assert planned.status == ChangeStatus.READY
    assert planned.target == "/tmp"
    assert planned.diff.startswith("/tmp: rw,relatime,size=2097152k + nosuid,nodev (now)\n")
    assert "+tmpfs           /tmp   tmpfs  defaults,size=2G,nosuid,nodev   0 0" in planned.diff
    assert host.files[ops.FSTAB].content == FSTAB
    assert host.mounts["/tmp"] == ["rw", "relatime", "size=2097152k"]


async def test_apply_remounts_then_rewrites_fstab_and_undo_restores(tmp_path: Path) -> None:
    host = tmp_host()
    recorder = RunRecorder(tmp_path)
    session = await remediate(host, [TMP], host="web01", apply=True, recorder=recorder.record)
    assert session.run is not None
    (applied,) = session.run.changes
    assert applied.status == ChangeStatus.APPLIED, applied.error
    assert applied.verification == "PASS"
    assert {"nosuid", "nodev"} <= set(host.mounts["/tmp"])
    assert "defaults,size=2G,nosuid,nodev" in host.files[ops.FSTAB].content
    assert host.files[f"{session.run.backup_dir}/01-etc_fstab"].content == FSTAB
    assert not any(path.endswith(ops.STAGING_SUFFIX) for path in host.files)
    undone = await undo(host, load_manifest(tmp_path / "manifest.json"))
    assert [c.status for c in undone.changes] == [ChangeStatus.ROLLED_BACK]
    assert host.files[ops.FSTAB].content == FSTAB
    assert host.mounts["/tmp"] == ["rw", "relatime", "size=2097152k"]


async def test_undo_takes_away_only_the_flags_the_fix_added(tmp_path: Path) -> None:
    host = tmp_host()
    host.mounts["/tmp"].append("nosuid")
    recorder = RunRecorder(tmp_path)
    await remediate(host, [TMP], host="web01", apply=True, recorder=recorder.record)
    (applied,) = load_manifest(tmp_path / "manifest.json").applied
    assert applied.undo[-1].command == "mount -o remount,rw,nosuid tmpfs /tmp"
    await undo(host, load_manifest(tmp_path / "manifest.json"))
    assert "nosuid" in host.mounts["/tmp"] and "nodev" not in host.mounts["/tmp"]


async def test_the_remount_changes_only_the_added_flags_not_the_fstab_options(
    tmp_path: Path,
) -> None:
    # Found on Fedora: "mount -o remount,noexec /tmp" also applied the fstab entry's
    # size=50 (a typo there), and /tmp shrank to 4k. Naming the source keeps fstab out.
    host = tmp_host("tmpfs /tmp tmpfs nosuid,size=50 0 0\n")
    host.mounts["/tmp"].append("nosuid")
    before = list(host.mounts["/tmp"])
    recorder = RunRecorder(tmp_path)
    session = await remediate(
        host, [TMP_NOEXEC], host="web01", apply=True, recorder=recorder.record
    )
    assert session.run is not None
    (applied,) = session.run.changes
    assert applied.status == ChangeStatus.APPLIED, applied.error
    remount = "mount -o remount,rw,nosuid,noexec tmpfs /tmp"
    assert any(command.endswith(remount) for command in host.commands)
    assert host.mounts["/tmp"] == [*before, "noexec"]
    await undo(host, load_manifest(tmp_path / "manifest.json"))
    assert host.mounts["/tmp"] == before


async def test_an_undo_recorded_by_0_2_still_runs(tmp_path: Path) -> None:
    host = tmp_host()
    recorder = RunRecorder(tmp_path)
    await remediate(host, [TMP], host="web01", apply=True, recorder=recorder.record)
    run = load_manifest(tmp_path / "manifest.json")
    run.applied[0].undo[-1].command = "mount -o remount,suid,dev /tmp"
    check_undo_steps(run)
    undone = await undo(host, run)
    assert [c.status for c in undone.changes] == [ChangeStatus.ROLLED_BACK]
    assert not {"nosuid", "nodev"} & set(host.mounts["/tmp"])


@pytest.mark.parametrize(
    ("source", "options", "reason"),
    [
        ("tmpfs", ["ro", "relatime"], "read-only"),
        ("a\\040b", ["rw"], "source EGIDA does not pass"),
    ],
)
async def test_a_read_only_or_oddly_named_mount_is_blocked(
    source: str, options: list[str], reason: str
) -> None:
    host = tmp_host()
    host.mounts["/tmp"] = options
    original = host._program

    def program(argv: list[str], stdin: str | None) -> object:
        result = original(argv, stdin)
        if argv == ["cat", "--", "/proc/mounts"]:
            result.stdout = result.stdout.replace("tmpfs /tmp", f"{source} /tmp")
        return result

    host._program = program  # type: ignore[method-assign,assignment]
    (planned,) = (await remediate(host, [TMP], host="web01")).plan
    assert planned.status == ChangeStatus.BLOCKED
    assert reason in (planned.reason or "")


async def test_live_flags_already_set_only_fstab_changes() -> None:
    # nosuid,nodev are live (mounted by hand) but missing from /etc/fstab: no remount.
    host = tmp_host()
    host.mounts["/tmp"] += ["nosuid", "nodev"]
    ctx, manager, _level = await authorized_context(host, "web01", False, None, Login())
    manager.close()
    planned = change({"path": "/tmp", "add": ["nosuid", "nodev"]})
    prepared = await HANDLERS["mount_options"].prepare(ctx, planned)
    assert not any(step.command.startswith("mount ") for step in prepared.steps + prepared.undo)
    assert prepared.steps[-1].command == "mv -f -- /etc/fstab.egida-new /etc/fstab"


async def test_a_refused_remount_fails_before_fstab_changes() -> None:
    host = tmp_host(failing=("mount -o",))
    session = await remediate(host, [TMP], host="web01", apply=True)
    assert session.run is not None
    (applied,) = session.run.changes
    assert applied.status == ChangeStatus.FAILED
    assert host.files[ops.FSTAB].content == FSTAB
    assert not [command for command in host.commands if "etc_fstab" in command]


@pytest.mark.parametrize(
    ("fstab", "mounts", "reason"),
    [
        (FSTAB, {}, "not a separate mount"),
        ("UUID=1 / ext4 defaults 0 1\n", {"/tmp": ["rw"]}, "no entry for /tmp"),
    ],
)
async def test_missing_mount_or_fstab_entry_is_blocked(
    fstab: str, mounts: dict[str, list[str]], reason: str
) -> None:
    host = FakeLinux({ops.FSTAB: File(fstab)}, mounts=mounts)
    (planned,) = (await remediate(host, [TMP], host="web01")).plan
    assert planned.status == ChangeStatus.BLOCKED
    assert reason in (planned.reason or "")


async def test_dev_shm_without_an_fstab_entry_is_blocked() -> None:
    host = FakeLinux({ops.FSTAB: File(FSTAB)}, mounts={"/dev/shm": ["rw", "nosuid"]})
    (planned,) = (await remediate(host, [SHM], host="web01")).plan
    assert planned.status == ChangeStatus.BLOCKED
    assert "no entry for /dev/shm" in (planned.reason or "")


async def test_undo_manifest_may_only_remount_its_own_path(tmp_path: Path) -> None:
    host = tmp_host()
    recorder = RunRecorder(tmp_path)
    await remediate(host, [TMP], host="web01", apply=True, recorder=recorder.record)
    run = load_manifest(tmp_path / "manifest.json")
    check_undo_steps(run)
    other = run.model_copy(deep=True)
    other.applied[0].undo[-1].command = "mount -o remount,rw tmpfs /dev/shm"
    with pytest.raises(ValueError, match="another path"):
        check_undo_steps(other)
    retyped = run.model_copy(deep=True)
    retyped.applied[0].fix_type = "file_permissions"
    with pytest.raises(ValueError, match="another path"):
        check_undo_steps(retyped)
