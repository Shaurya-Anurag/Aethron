import asyncio
import ipaddress
import re
import shutil
import socket
import xml.etree.ElementTree as ET

from .config import settings
from .scope import authorize, Scope


class ScannerError(RuntimeError):
    pass


MAX_NMAP_XML_BYTES = 5 * 1024 * 1024
MAX_NMAP_STDERR_BYTES = 64 * 1024
MAX_SERVICE_FIELD_LENGTH = 256
_ALLOWED_HOST_STATES = {"up", "down", "unknown"}
_ALLOWED_PORT_STATES = {"open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered"}
_ALLOWED_SCAN_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
    )
)


def _is_allowed_scan_address(address: ipaddress.IPv4Address) -> bool:
    """Allow only RFC 1918, loopback, and link-local IPv4 destinations."""
    return address.version == 4 and any(
        address in network for network in _ALLOWED_SCAN_NETWORKS
    )


async def _read_bounded(stream, limit: int, label: str) -> bytes:
    """Read a subprocess pipe without retaining more than its configured limit."""
    chunks = bytearray()
    while True:
        chunk = await stream.read(min(64 * 1024, limit - len(chunks) + 1))
        if not chunk:
            return bytes(chunks)
        chunks.extend(chunk)
        if len(chunks) > limit:
            raise ScannerError(f"Scanner {label} exceeded the configured output size limit.")


async def _collect_bounded_output(process) -> tuple[bytes, bytes]:
    readers = [
        asyncio.create_task(_read_bounded(process.stdout, MAX_NMAP_XML_BYTES, "XML")),
        asyncio.create_task(_read_bounded(process.stderr, MAX_NMAP_STDERR_BYTES, "stderr")),
    ]
    try:
        stdout, stderr = await asyncio.gather(*readers)
        await process.wait()
        return stdout, stderr
    except BaseException:
        # A reader failure, timeout, or caller cancellation must stop the child;
        # then drain both pipes and reap it before propagating the failure.
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        await asyncio.gather(*readers, return_exceptions=True)
        await process.wait()
        raise


def _resolve_lab_hostname(target: str) -> str:
    """Resolve an explicitly scoped hostname once and pin Nmap to that validated IP."""
    try:
        answers = {
            ipaddress.ip_address(item[4][0])
            for item in socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
        }
    except OSError as exc:
        raise ScannerError(f"Could not resolve explicitly scoped hostname: {exc}") from exc

    if len(answers) != 1:
        raise ScannerError("Hostname must resolve to exactly one address; ambiguous DNS results are denied.")

    address = next(iter(answers))
    if address.version != 4:
        raise ScannerError("Hostname must resolve to an IPv4 address; IPv6 results are denied.")
    if not _is_allowed_scan_address(address):
        raise ScannerError(
            "Hostname resolution is outside RFC 1918, loopback, and link-local ranges; live execution denied."
        )
    return str(address)


async def discover(target: str, scope: Scope):
    # Authorize the exact user-supplied target before any DNS or network operation.
    authorize(scope, target)

    try:
        address = ipaddress.ip_address(target)
        if address.version != 4:
            raise ScannerError("Explicit IP target must be IPv4; IPv6 live execution is denied.")
        if not _is_allowed_scan_address(address):
            raise ScannerError(
                "Explicit IP target is outside RFC 1918, loopback, and link-local ranges; live execution denied."
            )
        scan_target = str(address)
    except ValueError:
        # Pin the scanner to the address we validated to avoid a second DNS lookup by Nmap.
        scan_target = _resolve_lab_hostname(target)

    binary = shutil.which(settings.nmap_path)
    if not binary:
        raise ScannerError("Nmap was not found. Install Nmap and ensure it is on PATH.")

    # Fixed arguments only. No user-controlled flags or shell interpolation.
    process = await asyncio.create_subprocess_exec(
        binary,
        "-sT",
        "-sV",
        "--version-light",
        "-Pn",
        "--top-ports",
        "1000",
        "-oX",
        "-",
        scan_target,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            _collect_bounded_output(process),
            timeout=settings.scan_timeout_seconds,
        )
    except asyncio.TimeoutError as exc:
        raise ScannerError("Discovery timed out; no result was accepted.") from exc

    if process.returncode not in (0, 1):
        raise ScannerError(stderr.decode(errors="replace")[-1200:] or "Nmap failed.")

    return parse_nmap_xml(stdout, target, expected_address=scan_target)


def parse_nmap_xml(stdout: bytes, target: str, expected_address: str | None = None) -> dict:
    """Parse scanner output fail-closed; reject malformed or ambiguous service records."""
    if len(stdout) > MAX_NMAP_XML_BYTES:
        raise ScannerError("Scanner XML exceeded the configured output size limit.")
    # Nmap has no need to emit a DTD. Reject declarations before parsing so
    # entity expansion and external-entity semantics are never part of the input.
    if re.search(rb"<!\s*(?:DOCTYPE|ENTITY)\b", stdout, re.IGNORECASE):
        raise ScannerError("Scanner XML must not contain DTD or entity declarations.")
    try:
        root = ET.fromstring(stdout)
    except (ET.ParseError, ValueError) as exc:
        raise ScannerError(f"Could not parse Nmap XML: {exc}") from exc

    if root.tag != "nmaprun":
        raise ScannerError("Unexpected scanner XML root element.")

    hosts = root.findall("host")
    if len(hosts) > 1:
        raise ScannerError("Scanner output contained multiple hosts for a single-target invocation.")
    if not hosts:
        return {"address": target, "state": "unknown", "ports": []}

    host = hosts[0]
    if expected_address is not None:
        expected = ipaddress.ip_address(expected_address)
        reported = []
        for item in host.findall("address"):
            if item.get("addrtype") == "ipv4":
                try:
                    reported.append(ipaddress.ip_address(item.get("addr", "")))
                except ValueError as exc:
                    raise ScannerError("Scanner output contained an invalid host address.") from exc
        if len(reported) != 1 or reported[0] != expected:
            raise ScannerError("Scanner output host address did not match the pinned scan target.")

    status = host.find("status")
    host_state = status.get("state", "unknown") if status is not None else "unknown"
    if host_state not in _ALLOWED_HOST_STATES:
        raise ScannerError("Scanner output contained an unsupported host state.")
    ports_sections = host.findall("ports")
    if len(ports_sections) > 1:
        raise ScannerError("Scanner output contained multiple port sections.")
    ports = []
    seen = set()
    for port in host.findall("./ports/port"):
        raw_port = port.get("portid")
        protocol = port.get("protocol")
        if not isinstance(raw_port, str) or not raw_port.isascii() or not raw_port.isdecimal():
            raise ScannerError("Scanner output contained an invalid port number.")
        port_number = int(raw_port)
        if not 1 <= port_number <= 65535:
            raise ScannerError("Scanner output contained a port outside the valid range.")
        if protocol not in {"tcp", "udp"}:
            raise ScannerError("Scanner output contained an unsupported transport protocol.")
        identity = (protocol, port_number)
        if identity in seen:
            raise ScannerError("Scanner output contained a duplicate service record.")
        seen.add(identity)

        state = port.find("state")
        port_state = state.get("state") if state is not None else None
        if port_state not in _ALLOWED_PORT_STATES:
            raise ScannerError("Scanner output contained a missing or unsupported port state.")
        if port_state != "open":
            continue
        service = port.find("service")
        fields = {
            "service": service.get("name", "unknown") if service is not None else "unknown",
            "product": service.get("product", "") if service is not None else "",
            "version": service.get("version", "") if service is not None else "",
            "extra": service.get("extrainfo", "") if service is not None else "",
        }
        if any(len(value) > MAX_SERVICE_FIELD_LENGTH for value in fields.values()):
            raise ScannerError("Scanner output contained oversized service metadata.")
        ports.append({
            "port": port_number,
            "protocol": protocol,
            "state": state.get("state"),
            **fields,
        })

    return {
        "address": target,
        "state": host_state,
        "ports": ports,
    }
