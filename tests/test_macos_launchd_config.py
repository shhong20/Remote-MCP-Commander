import sys

import pytest

from remote_mcp_commander.agent import macos_launchd as launchd


def parse(body):
    return launchd._parse_configuration(
        ("system/com.example.fixture = {\n" + body + "}\n").encode(),
        "system/com.example.fixture", "com.example.fixture", "system",
    )


def test_sanitized_configuration():
    result = parse(
        "\ttype = LaunchDaemon\n"
        "\tprogram = /private/path\n"
        "\targuments = {\n\t\t--token=private-token\n\t}\n"
        "\tproperties = keepalive | runatload | inferred program\n"
        "\tenvironment = {\n\t\tSECRET => private-value\n\t}\n"
    )
    assert result.service_type == "launch_daemon"
    assert result.run_at_load is True and result.keep_alive is True
    assert result.binary_configured is True and result.arguments_configured is True
    assert "private" not in repr(result)


def test_missing_flags_are_not_false():
    result = parse("\ttype = LaunchAgent\n\tproperties = inferred program\n")
    assert result.service_type == "launch_agent"
    assert result.binary_configured is True
    assert result.run_at_load is None and result.keep_alive is None
    assert result.arguments_configured is None


@pytest.mark.parametrize("body", [
    "\ttype = FutureType\n",
    "\ttype = LaunchAgent\n\ttype = LaunchDaemon\n",
    "\tproperties = keepalive\n\tproperties = runatload\n",
    "\tproperties = keepalive | invalid/path\n",
    "\tenvironment = {\n\t\ttype = LaunchDaemon\n\t\tproperties = keepalive\n\t}\n",
])
def test_unknown_or_ambiguous_projection(body):
    result = parse(body)
    assert result.service_type == "unknown"
    assert result.keep_alive is None and result.run_at_load is None


@pytest.mark.parametrize("raw", [
    b"system/other = {\n}\n",
    b"system/com.example.fixture = {\n",
    b"system/com.example.fixture = {\n\xff\n}\n",
    pytest.param(b"x" * (256 * 1024 + 1), id="oversized-output"),
])
def test_invalid_output_rejected(raw):
    with pytest.raises(launchd.LaunchdQueryError):
        launchd._parse_configuration(
            raw, "system/com.example.fixture", "com.example.fixture", "system",
        )


def test_fixed_query_and_domain_bounds(monkeypatch):
    monkeypatch.setattr(launchd, "_local_uid", lambda: 501)
    calls = []

    def capture(argv, timeout):
        calls.append((argv, timeout))
        return b"gui/501/fixture = {\n\ttype = LaunchAgent\n}\n"

    monkeypatch.setattr(launchd, "_capture", capture)
    result = launchd.query_service_configuration("fixture", "gui")
    assert result.service_type == "launch_agent"
    assert calls == [(["/bin/launchctl", "print", "gui/501/fixture"], 5)]
    with pytest.raises(ValueError):
        launchd.query_service_configuration("fixture", "gui/502")
    with pytest.raises(ValueError):
        launchd.query_service_configuration("fixture", timeout=16)
    assert len(calls) == 1


@pytest.mark.skipif(sys.platform != "darwin", reason="native macOS launchctl")
def test_real_service_configuration():
    result = launchd.query_service_configuration("com.apple.logd", timeout=10)
    assert result.label == "com.apple.logd" and result.domain == "system"
    assert result.service_type == "launch_daemon", result
    assert result.binary_configured is True, result
