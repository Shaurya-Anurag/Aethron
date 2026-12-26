import asyncio
import socket

import pytest

from app.config import settings
from app.scope import parse_scope
from app.scanner import (
    MAX_NMAP_STDERR_BYTES,
    MAX_NMAP_XML_BYTES,
    ScannerError,
    discover,
)


EMPTY_HOST_XML = b"""<?xml version="1.0"?>
<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><status state="up"/><ports/></host></nmaprun>"""

PORTS_XML = b"""<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="192.168.1.10" addrtype="ipv4"/>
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
    </ports>
  </host>
</nmaprun>"""


class FakeStream:
    def __init__(self, data=b"", blocked_event=None):
        self.data = data
        self.blocked_event = blocked_event

    async def read(self, size):
        if self.blocked_event is not None and not self.blocked_event.is_set():
            await self.blocked_event.wait()
        chunk, self.data = self.data[:size], self.data[size:]
        return chunk


class FakeProcess:
    def __init__(self, stdout=EMPTY_HOST_XML, stderr=b"", returncode=0):
        self.returncode = returncode
        self.kill_called = False
        self.wait_called = False
        self._exited = asyncio.Event()
        self.stdout = FakeStream(stdout)
        self.stderr = FakeStream(stderr)
        if returncode is not None:
            self._exited.set()

    def kill(self):
        self.kill_called = True
        self.returncode = -9
        self._exited.set()

    async def wait(self):
        self.wait_called = True
        await self._exited.wait()
        return self.returncode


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
        ([_dns_answer("8.8.8.8")], "outside RFC 1918"),
        ([_dns_answer("0.0.0.0")], "outside RFC 1918"),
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


def test_scanner_rejects_xml_for_different_host(monkeypatch):
    wrong_host_xml = (
        b'<nmaprun><host><address addr="192.168.1.99" addrtype="ipv4"/>'
        b'<status state="up"/><ports/></host></nmaprun>'
    )
    process = FakeProcess(stdout=wrong_host_xml)
    monkeypatch.setattr("app.scanner.shutil.which", lambda _: "nmap")

    async def fake_create_subprocess_exec(*args, **kwargs):
        return process

    monkeypatch.setattr("app.scanner.asyncio.create_subprocess_exec", fake_create_subprocess_exec)

    with pytest.raises(ScannerError, match="did not match the pinned scan target"):
        asyncio.run(discover("127.0.0.1", parse_scope("127.0.0.1")))


@pytest.mark.parametrize(
    "address_elements",
    [
        "",
        '<address addr="not-an-ip" addrtype="ipv4"/>',
        '<address addr="127.0.0.1" addrtype="ipv4"/><address addr="127.0.0.1" addrtype="ipv4"/>',
    ],
    ids=["missing-ipv4", "malformed-ipv4", "duplicate-ipv4"],
)
def test_scanner_rejects_missing_malformed_or_duplicate_host_identity(
    monkeypatch, address_elements
):
    xml = (
        f"<nmaprun><host>{address_elements}<status state='up'/>"
        "<ports/></host></nmaprun>"
    ).encode()
    process = FakeProcess(stdout=xml)
    monkeypatch.setattr("app.scanner.shutil.which", lambda _: "nmap")

    async def fake_create_subprocess_exec(*args, **kwargs):
        return process

    monkeypatch.setattr(
        "app.scanner.asyncio.create_subprocess_exec", fake_create_subprocess_exec
    )

    with pytest.raises(ScannerError):
        asyncio.run(discover("127.0.0.1", parse_scope("127.0.0.1")))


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
        def __init__(self):
            super().__init__(stdout=b"", stderr=b"", returncode=None)
            self.stdout = FakeStream(blocked_event=self._exited)
            self.stderr = FakeStream(blocked_event=self._exited)

        async def wait(self):
            self.wait_called = True
            started.set()
            await self._exited.wait()
            return self.returncode

    # Both pipes remain open until kill simulates child-process termination.
    process = HangingProcess()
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
    assert process.wait_called



@pytest.mark.parametrize(
    ("stdout", "stderr", "expected_message"),
    [
        (
            b"x" * (MAX_NMAP_XML_BYTES + 1),
            b"",
            "Scanner XML exceeded",
        ),
        (
            EMPTY_HOST_XML,
            b"x" * (MAX_NMAP_STDERR_BYTES + 1),
            "Scanner stderr exceeded",
        ),
    ],
)
def test_scanner_output_limit_kills_and_reaps_subprocess(
    monkeypatch, stdout, stderr, expected_message
):
    process = FakeProcess(
        stdout=stdout,
        stderr=stderr,
        returncode=None,
    )

    monkeypatch.setattr("app.scanner.shutil.which", lambda _: "nmap")

    async def fake_create_subprocess_exec(*args, **kwargs):
        return process

    monkeypatch.setattr(
        "app.scanner.asyncio.create_subprocess_exec",
        fake_create_subprocess_exec,
    )

    with pytest.raises(ScannerError, match=expected_message):
        asyncio.run(discover("127.0.0.1", parse_scope("127.0.0.1")))

    assert process.kill_called
    assert process.wait_called



def test_scanner_cancellation_kills_and_reaps_subprocess(monkeypatch):
    async def run_cancelled_scan():
        read_started = asyncio.Event()
        process_exited = asyncio.Event()

        class BlockingStream:
            async def read(self, size):
                read_started.set()
                await process_exited.wait()
                return b""

        class HangingProcess(FakeProcess):
            def __init__(self):
                super().__init__(stdout=b"", stderr=b"", returncode=None)
                self.stdout = BlockingStream()
                self.stderr = BlockingStream()

            def kill(self):
                super().kill()
                process_exited.set()

        process = HangingProcess()
        monkeypatch.setattr("app.scanner.shutil.which", lambda _: "nmap")

        async def fake_create_subprocess_exec(*args, **kwargs):
            return process

        monkeypatch.setattr(
            "app.scanner.asyncio.create_subprocess_exec",
            fake_create_subprocess_exec,
        )

        task = asyncio.create_task(
            discover("127.0.0.1", parse_scope("127.0.0.1"))
        )
        await read_started.wait()
        task.cancel()

        with pytest.raises(asyncio.CancelledError):
            await task

        assert process.kill_called
        assert process.wait_called

    asyncio.run(run_cancelled_scan())


@pytest.mark.parametrize(
    "target",
    [
        "0.0.0.0",
        "0.1.2.3",
        "255.255.255.255",
        "100.64.0.1",
        "192.0.0.9",
        "224.0.0.1",
        "8.8.8.8",
    ],
)
def test_scanner_rejects_special_purpose_and_non_lab_ipv4_targets(monkeypatch, target):
    monkeypatch.setattr(
        "app.scanner.shutil.which",
        lambda _: pytest.fail("Nmap must not be located for a rejected destination"),
    )

    with pytest.raises(ScannerError, match="outside RFC 1918"):
        asyncio.run(discover(target, parse_scope(target)))


@pytest.mark.parametrize(
    "target",
    [
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.1.1",
    ],
)
def test_scanner_accepts_only_the_configured_lab_ipv4_ranges(monkeypatch, target):
    process = FakeProcess(stdout=b"<nmaprun/>")
    monkeypatch.setattr("app.scanner.shutil.which", lambda _: "nmap")

    async def fake_create_subprocess_exec(*args, **kwargs):
        return process

    monkeypatch.setattr(
        "app.scanner.asyncio.create_subprocess_exec",
        fake_create_subprocess_exec,
    )

    result = asyncio.run(discover(target, parse_scope(target)))

    assert result == {"address": target, "state": "unknown", "ports": []}


@pytest.mark.parametrize(
    "xml",
    [
        b"<!DOCTYPE nmaprun [<!ENTITY x \"expanded\">]><nmaprun/>",
        b"<!DOCTYPE nmaprun SYSTEM \"file:///etc/passwd\"><nmaprun/>",
        b"<!ENTITY x \"value\"><nmaprun/>",
    ],
)
def test_scanner_rejects_dtd_and_entity_declarations(xml):
    from app.scanner import parse_nmap_xml

    with pytest.raises(ScannerError, match="DTD or entity declarations"):
        parse_nmap_xml(xml, "127.0.0.1")


@pytest.mark.parametrize(
    ("portid", "message"),
    [
        ("+80", "invalid port number"),
        (" 80", "invalid port number"),
        ("８０", "invalid port number"),
        ("0", "valid range"),
        ("65536", "valid range"),
    ],
)
def test_scanner_rejects_noncanonical_or_out_of_range_port_ids(portid, message):
    from app.scanner import parse_nmap_xml

    xml = (
        f"<nmaprun><host><ports><port protocol='tcp' portid='{portid}'>"
        "<state state='open'/></port></ports></host></nmaprun>"
    ).encode()
    with pytest.raises(ScannerError, match=message):
        parse_nmap_xml(xml, "127.0.0.1")


@pytest.mark.parametrize(
    ("state", "message"),
    [
        (None, "missing or unsupported port state"),
        ("mystery", "missing or unsupported port state"),
    ],
)
def test_scanner_rejects_missing_or_unknown_port_states(state, message):
    from app.scanner import parse_nmap_xml

    state_xml = "" if state is None else f"<state state='{state}'/>"
    xml = (
        "<nmaprun><host><ports><port protocol='tcp' portid='80'>"
        f"{state_xml}</port></ports></host></nmaprun>"
    ).encode()
    with pytest.raises(ScannerError, match=message):
        parse_nmap_xml(xml, "127.0.0.1")


def test_scanner_rejects_unknown_host_state_and_duplicate_port_sections():
    from app.scanner import parse_nmap_xml

    unknown_state = b"<nmaprun><host><status state='compromised'/></host></nmaprun>"
    duplicate_ports = b"<nmaprun><host><ports/><ports/></host></nmaprun>"
    with pytest.raises(ScannerError, match="unsupported host state"):
        parse_nmap_xml(unknown_state, "127.0.0.1")
    with pytest.raises(ScannerError, match="multiple port sections"):
        parse_nmap_xml(duplicate_ports, "127.0.0.1")
