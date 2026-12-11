import os
import sys

import pytest

from remote_mcp_commander.agent import macos_launchd as launchd


@pytest.mark.parametrize("label", [
    "", "-help", "a/b", "a b", "a\nb", "a;b", "a" * 257, "../a", "한글",
])
def test_label_restrictions(label):
    with pytest.raises(ValueError):
        launchd.validate_label(label)


def test_domain_target_restrictions():
    assert launchd._target("com.example.fixture", "system") == "system/com.example.fixture"
    assert launchd._target("com.example.fixture", "user", uid=501) == (
        "user/501/com.example.fixture"
    )
    assert launchd._target("com.example.fixture", "gui", uid=502) == (
        "gui/502/com.example.fixture"
    )
    for domain, uid in (("gui/501", 501), ("pid", 501), ("gui", 0), ("user", None)):
        with pytest.raises(ValueError):
            launchd._target("com.example.fixture", domain, uid=uid)


def parse(text):
    return launchd._parse(
        text.encode(), "system/com.example.fixture", "com.example.fixture", "system",
    )


def test_parse_sanitized_running_state():
    result = parse(
        "system/com.example.fixture = {\n"
        "\tstate = running\n"
        "\tprogram = /private/secret-program\n"
        "\targuments = {\n\t\t--token=private-token\n\t\tpid = 999\n\t}\n"
        "\tpid = 1234\n"
        "\tenvironment = {\n\t\tSECRET => private-value\n\t}\n"
        "}\n"
    )
    assert result.state == "running" and result.pid == 1234
    assert "private" not in repr(result)


@pytest.mark.parametrize("body,state,pid", [
    ("\tstate = not running\n", "not_running", None),
    ("\tstate = waiting\n\tpid = 42\n", "waiting", None),
    ("\tstate = running\n", "unknown", None),
    ("\tstate = running\n\tpid = 0\n", "unknown", None),
    ("\tstate = running\n\tpid = 1\n\tpid = 2\n", "unknown", None),
    ("\tstate = running\n\tstate = waiting\n\tpid = 5\n", "unknown", None),
    ("\tstate = future state\n", "unknown", None),
    ("\targuments = {\n\t\tstate = running\n\t\tpid = 2\n\t}\n", "unknown", None),
    ("\tstate = running\n\tpid = 123oops\n", "unknown", None),
])
def test_parse_strict_fields(body, state, pid):
    result = parse("system/com.example.fixture = {\n" + body + "}\n")
    assert (result.state, result.pid) == (state, pid)


def test_parse_wrong_target_and_incomplete_output():
    assert parse("system/other = {\n\tstate = running\n\tpid = 7\n}\n").state == "unknown"
    assert parse("system/com.example.fixture = {\n\tstate = running\n").state == "unknown"


@pytest.mark.skipif(os.name != "posix", reason="POSIX pipe selector")
def test_bounded_capture():
    assert launchd._capture([sys.executable, "-c", "print('ok')"], 5) == b"ok\n"
    with pytest.raises(launchd.LaunchdQueryError, match="exceeds limit"):
        launchd._capture([sys.executable, "-c", "print('x' * 4096)"], 5, limit=128)
    with pytest.raises(launchd.LaunchdQueryError, match="timed out"):
        launchd._capture([sys.executable, "-c", "import time; time.sleep(5)"], 0.15)
    with pytest.raises(launchd.LaunchdQueryError, match="unavailable") as exc:
        launchd._capture([sys.executable, "-c", "import sys; sys.exit('private')"], 5)
    assert "private" not in str(exc.value)


def test_fixed_native_query(monkeypatch):
    monkeypatch.setattr(launchd.sys, "platform", "darwin")
    monkeypatch.setattr(launchd.os, "getuid", lambda: 501, raising=False)
    monkeypatch.setattr(launchd.os, "geteuid", lambda: 501, raising=False)
    calls = []

    def capture(argv, timeout):
        calls.append((argv, timeout))
        return b"gui/501/com.example.fixture = {\n\tstate = waiting\n}\n"

    monkeypatch.setattr(launchd, "_capture", capture)
    result = launchd.query_service("com.example.fixture", "gui")
    assert result.state == "waiting" and result.pid is None
    assert calls == [(["/bin/launchctl", "print", "gui/501/com.example.fixture"], 5)]
    with pytest.raises(ValueError):
        launchd.query_service("com.example.fixture", "gui/502")
    assert len(calls) == 1


@pytest.mark.skipif(sys.platform == "darwin", reason="non-macOS rejection")
def test_non_macos_rejected():
    with pytest.raises(launchd.LaunchdQueryError, match="unavailable"):
        launchd.query_service("com.example.fixture")


@pytest.mark.skipif(sys.platform != "darwin", reason="native macOS launchctl")
def test_real_system_service_read_only():
    # Apple logd is loaded on hosted macOS. No load, kickstart or stop.
    result = launchd.query_service("com.apple.logd", "system", timeout=10)
    assert result.label == "com.apple.logd" and result.domain == "system"
    assert result.state != "unknown", result
    if result.state == "running":
        assert result.pid is not None
