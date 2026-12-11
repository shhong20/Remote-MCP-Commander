import sys

import pytest

from remote_mcp_commander.agent import macos_launchd as launchd


def _raw(rows, *, header="system"):
    return (
        header + " = {\n\tservices = {\n" + rows
        + "\t}\n\tendpoints = {\n\t\t123 - private-endpoint\n\t}\n}\n"
    ).encode()


def test_list_projection_and_limit():
    page = launchd._parse_services(_raw(
        "\t\t0 - com.example.waiting\n\t\t42 0 com.example.running\n"
        "\t\t- (pe) com.example.other\n"
    ), "system", 2)
    assert [item.label for item in page.services] == ["com.example.other", "com.example.running"]
    assert [item.pid for item in page.services] == [None, 42]
    assert page.truncated and not page.unparsed
    assert "private-endpoint" not in repr(page)


def test_list_unknown_rows_and_duplicates():
    page = launchd._parse_services(_raw(
        "\t\t12 - duplicate\n\t\t13 - duplicate\n\t\tbad row\n"
        "\t\t5 - invalid/label\n\t\t9999999999 - large.pid\n\t\t0 - valid\n"
    ), "system", 100)
    assert [item.label for item in page.services] == ["valid"]
    assert page.unparsed and not page.truncated


@pytest.mark.parametrize("raw", [
    b"system = {\n}\n", b"system = {\n\tservices = {\n}\n",
    b"system = {\n\tservices = {\n\t}\n\tservices = {\n\t}\n}\n",
    b"system = {\n\tservices = {\n\t\t\xff\n\t}\n}\n",
    b"other = {\n\tservices = {\n\t}\n}\n",
])
def test_unrecognized_layout_rejected(raw):
    with pytest.raises(launchd.LaunchdQueryError):
        launchd._parse_services(raw, "system", 100)


def test_list_fixed_domain_and_bounds(monkeypatch):
    monkeypatch.setattr(launchd, "_local_uid", lambda: 501)
    calls = []

    def capture(argv, timeout, *, limit):
        calls.append((argv, timeout, limit))
        return _raw("\t\t12 - fixture\n", header="gui/501")

    monkeypatch.setattr(launchd, "_capture", capture)
    result = launchd.enumerate_services("gui", limit=1)
    assert result.services[0].pid == 12
    assert calls == [(["/bin/launchctl", "print", "gui/501"], 5, 1024 * 1024)]
    for domain, limit in (("gui/502", 1), ("system", 0), ("system", 501)):
        with pytest.raises(ValueError):
            launchd.enumerate_services(domain, limit=limit)
    assert len(calls) == 1


@pytest.mark.skipif(sys.platform != "darwin", reason="native macOS launchctl")
def test_real_system_list():
    result = launchd.enumerate_services("system", limit=500, timeout=15)
    assert result.services, result
    assert len(result.services) <= 500
    assert len({item.label for item in result.services}) == len(result.services)
    assert all(item.pid is None or item.pid > 0 for item in result.services)
