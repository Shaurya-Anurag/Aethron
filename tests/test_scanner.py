import asyncio

import pytest

from app.config import settings
from app.scope import parse_scope
from app.scanner import ScannerError, discover


def test_scanner_cancellation_kills_and_reaps_subprocess(monkeypatch):
    started = asyncio.Event()

    class FakeProcess:
        def __init__(self):
            self.returncode = None
            self.kill_called = False
            self.communicate_calls = 0

        async def communicate(self):
            self.communicate_calls += 1
            if self.communicate_calls == 1:
                started.set()
                await asyncio.Event().wait()
            self.returncode = -9
            return b"", b""

        def kill(self):
            self.kill_called = True
            self.returncode = -9

    process = FakeProcess()

    async def fake_create_subprocess_exec(*args, **kwargs):
        return process

    monkeypatch.setattr("app.scanner.shutil.which", lambda _: "nmap")
    monkeypatch.setattr(
        "app.scanner.asyncio.create_subprocess_exec",
        fake_create_subprocess_exec,
    )
    monkeypatch.setattr(settings, "scan_timeout_seconds", 30)

    async def scenario():
        task = asyncio.create_task(
            discover("127.0.0.1", parse_scope("127.0.0.1"))
        )
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())

    assert process.kill_called
    assert process.communicate_calls == 2


def test_scanner_rejects_out_of_scope_before_starting_process(monkeypatch):
    async def forbidden_create_subprocess_exec(*args, **kwargs):
        raise AssertionError("A subprocess must not start for an unauthorized target.")

    monkeypatch.setattr(
        "app.scanner.asyncio.create_subprocess_exec",
        forbidden_create_subprocess_exec,
    )

    with pytest.raises(PermissionError):
        asyncio.run(discover("127.0.0.2", parse_scope("127.0.0.1")))


def test_scanner_rejects_explicit_public_ip_even_when_listed_in_scope(monkeypatch):
    async def forbidden_create_subprocess_exec(*args, **kwargs):
        raise AssertionError("A public target must be rejected before subprocess creation.")

    monkeypatch.setattr(
        "app.scanner.asyncio.create_subprocess_exec",
        forbidden_create_subprocess_exec,
    )

    with pytest.raises(ScannerError, match="not private, loopback, or link-local"):
        asyncio.run(discover("8.8.8.8", parse_scope("8.8.8.8")))


@pytest.mark.parametrize("answers", [
    [("8.8.8.8", 0)],
    [("::1", 0)],
    [("192.168.56.10", 0), ("192.168.56.11", 0)],
])
def test_hostname_resolution_rejects_public_or_ambiguous_results(monkeypatch, answers):
    async def forbidden_create_subprocess_exec(*args, **kwargs):
        raise AssertionError("Rejected DNS answers must never reach Nmap.")

    monkeypatch.setattr(
        "app.scanner.socket.getaddrinfo",
        lambda *args, **kwargs: [
            (None, None, None, None, answer) for answer in answers
        ],
    )
    monkeypatch.setattr(
        "app.scanner.asyncio.create_subprocess_exec",
        forbidden_create_subprocess_exec,
    )

    with pytest.raises(ScannerError):
        asyncio.run(discover("lab.internal", parse_scope("lab.internal")))


@pytest.mark.parametrize("xml, message", [
    (b"<not-nmap><host/></not-nmap>", "root element"),
    (b"<nmaprun><host><ports><port protocol='sctp' portid='80'><state state='open'/></port></ports></host></nmaprun>", "unsupported transport"),
    (b"<nmaprun><host><ports><port protocol='tcp' portid='65536'><state state='open'/></port></ports></host></nmaprun>", "valid range"),
    (b"<nmaprun><host><ports><port protocol='tcp' portid='80'><state state='open'/></port><port protocol='tcp' portid='80'><state state='open'/></port></ports></host></nmaprun>", "duplicate"),
])
def test_scanner_rejects_malformed_or_ambiguous_service_records(xml, message):
    from app.scanner import parse_nmap_xml

    with pytest.raises(ScannerError, match=message):
        parse_nmap_xml(xml, "127.0.0.1")


def test_scanner_accepts_valid_single_host_xml():
    from app.scanner import parse_nmap_xml

    result = parse_nmap_xml(
        b"<nmaprun><host><status state='up'/><ports>"
        b"<port protocol='tcp' portid='443'><state state='open'/>"
        b"<service name='https' product='Example' version='1.0'/></port>"
        b"</ports></host></nmaprun>",
        "127.0.0.1",
    )

    assert result == {
        "address": "127.0.0.1",
        "state": "up",
        "ports": [{
            "port": 443, "protocol": "tcp", "state": "open",
            "service": "https", "product": "Example", "version": "1.0", "extra": "",
        }],
    }


def test_scanner_rejects_oversized_xml_output():
    from app.scanner import MAX_NMAP_XML_BYTES, parse_nmap_xml

    with pytest.raises(ScannerError, match="size limit"):
        parse_nmap_xml(b" " * (MAX_NMAP_XML_BYTES + 1), "127.0.0.1")


def test_scanner_rejects_oversized_service_metadata():
    from app.scanner import parse_nmap_xml

    product = "X" * 257
    xml = (
        "<nmaprun><host><status state='up'/><ports>"
        "<port protocol='tcp' portid='443'><state state='open'/>"
        f"<service name='https' product='{product}'/>"
        "</port></ports></host></nmaprun>"
    ).encode()

    with pytest.raises(ScannerError, match="oversized service metadata"):
        parse_nmap_xml(xml, "127.0.0.1")
