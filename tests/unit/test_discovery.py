from egida.execution.base import ExecutionResult
from egida.execution.command import DISCOVERY_COMMANDS
from egida.platform.discovery import discover, parse_os_release, parse_tool_inventory
from tests.fakes import FakeHost


async def test_discovery_describes_the_remote_host() -> None:
    facts = await discover(FakeHost(uid=1000))
    assert facts.uid == 1000
    assert facts.user == "auditor"
    assert facts.distribution_id == "debian"
    assert facts.distribution_version == "12"
    assert facts.distribution_name == "Debian GNU/Linux 12 (bookworm)"
    assert facts.kernel == "6.1.0-18-amd64"
    assert facts.init_system == "systemd"
    assert facts.virtualization == "kvm"
    assert facts.host_key_fingerprint == "ssh-ed25519 SHA256:fake"
    assert facts.discovery_errors == []


async def test_tool_inventory_tolerates_missing_directories_and_keeps_known_tools() -> None:
    facts = await discover(FakeHost())
    assert facts.tools_probed is True
    assert "systemctl" in facts.available_tools
    assert "sshd" not in facts.available_tools
    assert facts.package_manager is None


def test_tool_inventory_includes_netstat_fallback() -> None:
    assert parse_tool_inventory("/bin:\nnetstat\nunrelated\n") == ["netstat"]


async def test_tool_inventory_tolerates_partial_ls_output_with_exit_one() -> None:
    inventory = ExecutionResult(
        command="",
        stdout="/bin:\napk\nnetstat\n",
        stderr="some directories were not found",
        return_code=1,
    )
    facts = await discover(
        FakeHost(
            {DISCOVERY_COMMANDS["tool_inventory"]: inventory},
            os_release="ID=alpine\nID_LIKE=alpine\n",
        )
    )

    assert facts.tools_probed is True
    assert facts.available_tools == ["apk", "netstat"]
    assert facts.package_manager == "apk"


async def test_package_manager_is_derived_from_tools() -> None:
    assert parse_tool_inventory("/usr/bin:\nrpm\nunrelated\n") == ["rpm"]
    facts = await discover(FakeHost(tools="/usr/bin:\ndpkg-query\nrpm\n"))
    assert facts.package_manager == "dpkg"


async def test_rpm_package_manager_is_discovered() -> None:
    facts = await discover(
        FakeHost(
            os_release='ID="rocky"\nID_LIKE="rhel centos fedora"\n',
            tools="/usr/bin:\nrpm\ndnf\n",
        )
    )
    assert facts.distribution_id == "rocky"
    assert facts.distribution_like == ["rhel", "centos", "fedora"]
    assert facts.package_manager == "rpm"


async def test_apk_package_manager_is_discovered() -> None:
    facts = await discover(
        FakeHost(
            os_release='ID="alpine"\nID_LIKE="alpine"\n',
            tools="/usr/bin:\napk\n",
        )
    )

    assert facts.distribution_id == "alpine"
    assert facts.package_manager == "apk"


def test_os_release_parsing_handles_quotes_comments_and_id_like() -> None:
    values = parse_os_release('# comment\nID="rocky"\nID_LIKE="rhel centos fedora"\n')
    assert values == {"ID": "rocky", "ID_LIKE": "rhel centos fedora"}


async def test_discovery_failures_are_recorded_not_guessed() -> None:
    broken = FakeHost(
        {
            "id -u": ExecutionResult(command="", transport_error="SSH channel error"),
            "cat -- /etc/os-release": ExecutionResult(command="", return_code=1),
        }
    )
    facts = await discover(broken)
    assert facts.uid is None
    assert facts.distribution_id is None
    assert any("uid" in error for error in facts.discovery_errors)
    assert any("os_release" in error for error in facts.discovery_errors)


async def test_distribution_matching_uses_id_like() -> None:
    facts = await discover(FakeHost(os_release='ID=linuxmint\nID_LIKE="ubuntu debian"\n'))
    assert facts.matches_distribution(["debian"]) is True
    assert facts.matches_distribution(["rhel"]) is False
    assert facts.matches_distribution([]) is True


def test_tool_paths_follow_fixed_path_order_not_ls_order() -> None:
    from egida.platform.discovery import parse_tool_paths

    listing = "/bin:\ncat\nss\n\n/usr/bin:\ncat\n\n/usr/sbin:\nsysctl\n"
    assert parse_tool_paths(listing) == {
        "cat": "/usr/bin/cat",
        "ss": "/bin/ss",
        "sysctl": "/usr/sbin/sysctl",
    }


async def test_discovery_records_tool_paths() -> None:
    facts = await discover(FakeHost())
    assert facts.tool_paths["sysctl"] == "/usr/sbin/sysctl"
    assert facts.tool_paths["systemctl"] == "/usr/bin/systemctl"
