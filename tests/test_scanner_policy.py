import asyncio
import socket

import pytest

from app.config import settings
from app.scope import parse_scope
from app.scanner import ScannerError, discover


EMPTY_HOST_XML = b"""<?xml version="1.0"?>
<nmaprun><host><status state="up"/><ports/></host></nmaprun>"""

PORTS_XML = b"""<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Example Server" version="1.2"/>
      </port>
      <port protocol="tcp" portid="81">
        <state state="closed"/>
        <service name="unknown"/>
      </port>
      <port protocol="tcp" portid="82">
        <service name="missing-state"/>
      </port>
    </ports>
  </host>
</nmaprun>"""


class FakeProcess:
    def __init__(self, stdout=EMPTY_HOST_XML, stderr=b"", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode
        self.kill_called = False
        self.communicate_calls = 0

    async def communicate(self):
        self.communicate_calls += 1
        return self.stdout, self.stderr

    def kill(self):
        self.kill_called = True
        self.returncode = -9


def _dns_answer(address):
    return (
        socket.AF_INET,
        socket.SOCK_STREAM,
        socket.IPPROTO_TCP,
        "",
        (address, 0),
    )


def test_scanner_fails_when_nmap_is_missing(monkeypatch):
    monkeypatch.setattr("app.scanner.shutil.which", lambda _: None)

    with pytest.raises(ScannerError, match="Nmap was not found"):
        asyncio.run(discover("127.0.0.1", parse_scope("127.0.0.1")))


@pytest.mark.parametrize(
    ("answers", "message"),
    [
        (OSError("DNS unavailable"), "Could not resolve explicitly scoped hostname"),
        ([_dns_answer("192.168.1.10"), _dns_answer("192.168.1.11")],
         "exactly one address"),
        ([_dns_answer("8.8.8.8")], "non-private address"),
    ],
)
def test_scanner_rejects_unsafe_or_ambiguous_dns(monkeypatch, answers, message):
    def fake_getaddrinfo(*args, **kwargs):
        if isinstance(answers, Exception):
            raise answers
        return answers

    monkeypatch.setattr("app.scanner.socket.getaddrinfo", fake_getaddrinfo)

    with pytest.raises(ScannerError, match=message):
        asyncio.run(discover("lab.local", parse_scope("lab.local")))


def test_scanner_pins_valid_private_hostname_and_uses_fixed_nmap_arguments(monkeypatch):
    process = FakeProcess(stdout=PORTS_XML)
    captured = {}
    dns_calls = []

    def fake_getaddrinfo(target, port, **kwargs):
        dns_calls.append((target, port, kwargs))
        return [_dns_answer("192.168.1.10")]

    async def fake_create_subprocess_exec(*args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs
        return process

    monkeypatch.setattr("app.scanner.socket.getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr("app.scanner.shutil.which", lambda _: "nmap")
    monkeypatch.setattr(
        "app.scanner.asyncio.create_subprocess_exec", fake_create_subprocess_exec
    )

    result = asyncio.run(discover("lab.local", parse_scope("lab.local")))

    assert dns_calls and len(dns_calls) == 1
    assert captured["args"] == (
        "nmap", "-sT", "-sV", "--version-light", "-Pn",
        "--top-ports", "1000", "-oX", "-", "192.168.1.10",
    )
    assert captured["kwargs"]["stdout"] == asyncio.subprocess.PIPE
    assert captured["kwargs"]["stderr"] == asyncio.subprocess.PIPE
    assert result == {
        "address": "lab.local",
        "state": "up",
        "ports": [{
            "port": 80,
            "protocol": "tcp",
            "state": "open",
            "service": "http",
            "product": "Example Server",
            "version": "1.2",
            "extra": "",
        }],
    }


@pytest.mark.parametrize("returncode", [0, 1])
def test_scanner_accepts_documented_nmap_success_exit_codes(monkeypatch, returncode):
    process = FakeProcess(stdout=EMPTY_HOST_XML, returncode=returncode)
    monkeypatch.setattr("app.scanner.shutil.which", lambda _: "nmap")

    async def fake_create_subprocess_exec(*args, **kwargs):
        return process

    monkeypatch.setattr(
        "app.scanner.asyncio.create_subprocess_exec", fake_create_subprocess_exec
    )

    result = asyncio.run(discover("127.0.0.1", parse_scope("127.0.0.1")))

    assert result == {"address": "127.0.0.1", "state": "up", "ports": []}


def test_scanner_rejects_unexpected_nmap_exit_code(monkeypatch):
    process = FakeProcess(stderr=b"scanner failed", returncode=2)
    monkeypatch.setattr("app.scanner.shutil.which", lambda _: "nmap")

    async def fake_create_subprocess_exec(*args, **kwargs):
        return process

    monkeypatch.setattr(
        "app.scanner.asyncio.create_subprocess_exec", fake_create_subprocess_exec
    )

    with pytest.raises(ScannerError, match="scanner failed"):
        asyncio.run(discover("127.0.0.1", parse_scope("127.0.0.1")))


def test_scanner_rejects_malformed_xml(monkeypatch):
    process = FakeProcess(stdout=b"<nmaprun><host>")
    monkeypatch.setattr("app.scanner.shutil.which", lambda _: "nmap")

    async def fake_create_subprocess_exec(*args, **kwargs):
        return process

    monkeypatch.setattr(
        "app.scanner.asyncio.create_subprocess_exec", fake_create_subprocess_exec
    )

    with pytest.raises(ScannerError, match="Could not parse Nmap XML"):
        asyncio.run(discover("127.0.0.1", parse_scope("127.0.0.1")))


def test_scanner_returns_unknown_when_xml_has_no_host(monkeypatch):
    process = FakeProcess(stdout=b"<nmaprun/>")
    monkeypatch.setattr("app.scanner.shutil.which", lambda _: "nmap")

    async def fake_create_subprocess_exec(*args, **kwargs):
        return process

    monkeypatch.setattr(
        "app.scanner.asyncio.create_subprocess_exec", fake_create_subprocess_exec
    )

    result = asyncio.run(discover("127.0.0.1", parse_scope("127.0.0.1")))

    assert result == {"address": "127.0.0.1", "state": "unknown", "ports": []}


def test_scanner_timeout_kills_and_reaps_subprocess(monkeypatch):
    started = asyncio.Event()

    class HangingProcess(FakeProcess):
        async def communicate(self):
            self.communicate_calls += 1
            if self.communicate_calls == 1:
                started.set()
                await asyncio.Event().wait()
            return b"", b""

    # A newly launched process has not exited yet; returncode=None is required
    # for the scanner's timeout handler to exercise its kill path.
    process = HangingProcess(returncode=None)
    monkeypatch.setattr("app.scanner.shutil.which", lambda _: "nmap")
    monkeypatch.setattr(settings, "scan_timeout_seconds", 0.01)

    async def fake_create_subprocess_exec(*args, **kwargs):
        return process

    monkeypatch.setattr(
        "app.scanner.asyncio.create_subprocess_exec", fake_create_subprocess_exec
    )

    with pytest.raises(ScannerError, match="Discovery timed out"):
        asyncio.run(discover("127.0.0.1", parse_scope("127.0.0.1")))

    assert started.is_set()
    assert process.kill_called
    assert process.communicate_calls == 2
