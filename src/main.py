from __future__ import annotations

import concurrent.futures
import ctypes
import datetime as dt
import html
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


# =============================================================================
# APPLICATION
# =============================================================================

APP_NAME = "Network Engineer Toolkit"
VERSION = "2.0.0"

BASE_DIR = Path(__file__).resolve().parent
SESSION_DIR = BASE_DIR / "sessions"
REPORT_DIR = BASE_DIR / "reports"

SESSION_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)

DEFAULT_DNS_TEST_HOST = "example.com"
DEFAULT_HTTP_TEST_URL = "http://www.msftconnecttest.com/connecttest.txt"
DEFAULT_HTTPS_TEST_URL = "https://example.com/"

DEFAULT_SCAN_PORTS = [
    22, 53, 80, 443,
    445, 3389, 5985, 8080
]

COMMON_PORTS = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    69: "TFTP",
    80: "HTTP",
    88: "KERBEROS",
    110: "POP3",
    123: "NTP",
    135: "MSRPC",
    137: "NETBIOS-NS",
    138: "NETBIOS-DGM",
    139: "NETBIOS-SSN",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    514: "SYSLOG",
    587: "SMTP-SUBMISSION",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "ORACLE",
    2049: "NFS",
    2375: "DOCKER",
    3306: "MYSQL",
    3389: "RDP",
    5060: "SIP",
    5432: "POSTGRES",
    5900: "VNC",
    5985: "WINRM-HTTP",
    5986: "WINRM-HTTPS",
    6379: "REDIS",
    8080: "HTTP-ALT",
    8443: "HTTPS-ALT",
}


# =============================================================================
# TERMINAL / PRESENTATION
# =============================================================================

def term_width() -> int:
    try:
        return max(90, min(150, shutil.get_terminal_size((110, 30)).columns))
    except Exception:
        return 110


def clear() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def rule(ch: str = "=") -> None:
    print(ch * term_width())


def title(text: str, subtitle: str | None = None) -> None:
    print()
    rule("=")

    if subtitle:
        print(f"  {text}  |  {subtitle}")
    else:
        print(f"  {text}")

    rule("=")


def pause() -> None:
    input("\n  Press ENTER to continue...")


def wrap_cell(value, width: int):
    import textwrap

    value = "" if value is None else str(value)
    value = value.replace("\r", " ").replace("\n", " ")

    return textwrap.wrap(
        value,
        width=max(8, width),
        break_long_words=True,
        break_on_hyphens=False,
    ) or [""]


def table(headers, rows, widths=None) -> None:
    headers = [str(x) for x in headers]
    rows = [
        ["" if x is None else str(x) for x in row]
        for row in rows
    ]

    count = len(headers)

    if not count:
        return

    available = term_width() - (3 * count + 1)

    if widths is None:
        natural = []

        for i in range(count):
            values = [
                headers[i]
            ] + [
                row[i] if i < len(row) else ""
                for row in rows
            ]

            natural.append(max(len(v) for v in values))

        if sum(natural) <= available:
            widths = natural

        else:
            minimums = []

            for header in headers:
                upper = header.upper()

                if upper in (
                    "STATUS",
                    "ID",
                    "SEQ",
                    "PORT",
                    "PROTO",
                ):
                    minimums.append(10)
                else:
                    minimums.append(18)

            if sum(minimums) > available:
                minimums = [
                    max(8, available // count)
                    for _ in headers
                ]

            extra = max(0, available - sum(minimums))

            needs = [
                max(0, natural[i] - minimums[i])
                for i in range(count)
            ]

            total_need = sum(needs) or 1

            widths = [
                minimums[i] +
                int(extra * needs[i] / total_need)
                for i in range(count)
            ]

    widths = [
        max(8, int(width))
        for width in widths
    ]

    def line(character="-"):
        return (
            "+"
            + "+".join(
                character * (width + 2)
                for width in widths
            )
            + "+"
        )

    print(line("="))

    print(
        "| "
        + " | ".join(
            headers[i][:widths[i]].ljust(widths[i])
            for i in range(count)
        )
        + " |"
    )

    print(line("="))

    for row in rows:
        cells = [
            wrap_cell(
                row[i] if i < len(row) else "",
                widths[i],
            )
            for i in range(count)
        ]

        height = max(len(cell) for cell in cells)

        for line_number in range(height):
            rendered = []

            for i, cell in enumerate(cells):
                rendered.append(
                    (
                        cell[line_number]
                        if line_number < len(cell)
                        else ""
                    ).ljust(widths[i])
                )

            print(
                "| "
                + " | ".join(rendered)
                + " |"
            )

    print(line("-"))


def print_kv(rows) -> None:
    table(["FIELD", "VALUE"], rows)


# =============================================================================
# COMMAND EXECUTION
# =============================================================================

def run_cmd(args, timeout=30):
    """
    Execute a command without shell interpolation.

    Returns:
        return_code, stdout, stderr
    """

    try:
        process = subprocess.run(
            args,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            shell=False,
        )

        return (
            process.returncode,
            process.stdout.strip(),
            process.stderr.strip(),
        )

    except subprocess.TimeoutExpired:
        return (
            124,
            "",
            f"Command timed out after {timeout}s",
        )

    except FileNotFoundError:
        return (
            127,
            "",
            f"Command not found: {args[0] if args else 'unknown'}",
        )

    except Exception as exc:
        return (
            1,
            "",
            str(exc),
        )


def powershell(command, timeout=30):
    return run_cmd(
        [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            command,
        ],
        timeout,
    )


def powershell_json(command, timeout=30):
    rc, output, error = powershell(command, timeout)

    if rc != 0 or not output.strip():
        return rc, None, error or output

    try:
        return 0, json.loads(output), ""

    except json.JSONDecodeError as exc:
        return (
            1,
            None,
            f"PowerShell JSON parse error: {exc}",
        )


# =============================================================================
# SYSTEM HELPERS
# =============================================================================

def is_windows() -> bool:
    return os.name == "nt"


def is_admin() -> bool:
    if not is_windows():
        return False

    try:
        return bool(
            ctypes.windll.shell32.IsUserAnAdmin()
        )
    except Exception:
        return False


def hostname() -> str:
    return socket.gethostname()


def current_user() -> str:
    return (
        os.environ.get("USERNAME")
        or os.environ.get("USER")
        or "Unknown"
    )


def now_iso() -> str:
    return dt.datetime.now().astimezone().isoformat(
        timespec="seconds"
    )


def executable_exists(command: str) -> bool:
    return shutil.which(command) is not None


def _as_list(value):
    if value is None:
        return []

    if isinstance(value, list):
        return value

    return [value]


# =============================================================================
# VALIDATION
# =============================================================================

def valid_port(value):
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return None

    if 1 <= port <= 65535:
        return port

    return None


def valid_ipv4(value):
    try:
        address = ipaddress.ip_address(str(value))

        if address.version == 4:
            return str(address)

    except ValueError:
        pass

    return None


def parse_ports(text, default=None, max_ports=128):
    ports = []

    for token in str(text or "").split(","):
        token = token.strip()

        if not token:
            continue

        port = valid_port(token)

        if port is not None and port not in ports:
            ports.append(port)

    if not ports and default:
        ports = list(default)

    return ports[:max_ports]


def parse_count(value, default=10, minimum=1, maximum=100):
    try:
        number = int(str(value).strip())

        return max(
            minimum,
            min(maximum, number),
        )

    except (ValueError, TypeError):
        return default


def _scan_sort_key(value):
    try:
        return (
            0,
            int(ipaddress.ip_address(str(value))),
        )

    except ValueError:
        return (
            1,
            str(value).lower(),
        )


# =============================================================================
# URL / DNS HELPERS
# =============================================================================

def url_for_probe(raw: str):
    value = (raw or "").strip()

    if not value:
        raise ValueError("URL is required")

    if "://" not in value:
        value = "https://" + value

    parsed = urllib.parse.urlparse(value)

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(
            "URL must use http:// or https://"
        )

    if not parsed.hostname:
        raise ValueError(
            "URL must include a hostname"
        )

    return value, parsed


def resolve_host(host: str):
    addresses = []

    try:
        infos = socket.getaddrinfo(
            host,
            None,
            type=socket.SOCK_STREAM,
        )

        for info in infos:
            address = info[4][0]

            if address not in addresses:
                addresses.append(address)

        addresses.sort(key=_scan_sort_key)

        return addresses

    except socket.gaierror:
        return []


# =============================================================================
# EVIDENCE MODEL
# =============================================================================

def result(
    status,
    check,
    value,
    next_step="",
    evidence=None,
):
    return {
        "timestamp": now_iso(),
        "status": status,
        "check": check,
        "result": value,
        "next_step": next_step,
        "evidence": evidence if evidence is not None else value,
    }


def finding(
    status,
    text,
    confidence,
    evidence,
    recommendation,
):
    return {
        "timestamp": now_iso(),
        "status": status,
        "finding": text,
        "confidence": confidence,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def diagnostic(title_text, records, findings=None):
    print()

    rule("=")

    print(
        f"  {title_text}"
        f"  |  {hostname()}"
        f"  |  {platform.system()} {platform.release()}"
    )

    rule("=")

    table(
        ["STATUS", "CHECK", "RESULT", "NEXT STEP"],
        [
            [
                record.get("status", ""),
                record.get("check", ""),
                record.get("result", ""),
                record.get("next_step", ""),
            ]
            for record in records
        ],
    )

    findings = findings or []

    print("\n  TECHNICIAN FINDINGS")

    if not findings:
        print("  No findings were generated.")

    else:
        table(
            [
                "STATUS",
                "FINDING",
                "CONFIDENCE",
                "EVIDENCE",
                "RECOMMENDATION",
            ],
            [
                [
                    item.get("status", ""),
                    item.get("finding", ""),
                    item.get("confidence", ""),
                    item.get("evidence", ""),
                    item.get("recommendation", ""),
                ]
                for item in findings
            ],
        )

    return records, findings


# =============================================================================
# WINDOWS NETWORK INFORMATION
# =============================================================================

def network_interfaces():
    """
    Collect normalized interface/IP configuration.

    Adapter inventory and routing evidence remain separate.
    """

    if not is_windows():
        return []

    command = r"""
$ErrorActionPreference = 'Stop'

Get-NetIPConfiguration |
ForEach-Object {
    [PSCustomObject]@{
        InterfaceAlias = $_.InterfaceAlias
        InterfaceIndex = $_.InterfaceIndex

        IPv4Address = @(
            $_.IPv4Address |
            ForEach-Object { $_.IPAddress }
        )

        IPv6Address = @(
            $_.IPv6Address |
            ForEach-Object { $_.IPAddress }
        )

        IPv4DefaultGateway = @(
            $_.IPv4DefaultGateway |
            ForEach-Object { $_.NextHop }
        )

        DNSServer = @(
            $_.DNSServer |
            ForEach-Object {
                $_.ServerAddresses
            }
        )
    }
} |
ConvertTo-Json -Depth 8 -Compress
"""

    rc, data, _ = powershell_json(
        command,
        15,
    )

    if rc != 0 or data is None:
        return []

    def normalize_addresses(value, version=None):
        found = []

        for item in _as_list(value):

            candidates = (
                item
                if isinstance(item, list)
                else [item]
            )

            for candidate in candidates:

                if isinstance(candidate, dict):
                    candidate = (
                        candidate.get("IPAddress")
                        or candidate.get("Address")
                    )

                if not candidate:
                    continue

                try:
                    address = ipaddress.ip_address(
                        str(candidate)
                    )

                except ValueError:
                    continue

                if (
                    version is None
                    or address.version == version
                ):
                    found.append(str(address))

        return list(dict.fromkeys(found))

    rows = []

    for item in _as_list(data):

        if not isinstance(item, dict):
            continue

        gateways = []

        for candidate in _as_list(
            item.get("IPv4DefaultGateway")
        ):

            if isinstance(candidate, dict):
                candidate = candidate.get("NextHop")

            address = valid_ipv4(candidate)

            if (
                address
                and address != "0.0.0.0"
                and address not in gateways
            ):
                gateways.append(address)

        rows.append(
            {
                "InterfaceAlias": str(
                    item.get("InterfaceAlias")
                    or "Unknown"
                ),
                "InterfaceIndex":
                    item.get("InterfaceIndex"),

                "IPv4Address":
                    normalize_addresses(
                        item.get("IPv4Address"),
                        4,
                    ),

                "IPv6Address":
                    normalize_addresses(
                        item.get("IPv6Address"),
                        6,
                    ),

                "IPv4DefaultGateway":
                    gateways,

                "DNSServer":
                    normalize_addresses(
                        item.get("DNSServer")
                    ),
            }
        )

    return rows


def route_default_gateway():
    if not is_windows():
        return None

    rc, output, _ = run_cmd(
        ["route", "print", "-4"],
        10,
    )

    if rc != 0:
        return None

    for line in output.splitlines():

        parts = line.split()

        if len(parts) < 3:
            continue

        if (
            parts[0] == "0.0.0.0"
            and parts[1] == "0.0.0.0"
        ):
            gateway = valid_ipv4(parts[2])

            if gateway and gateway != "0.0.0.0":
                return gateway

    return None


def adapter_inventory_available():
    if not is_windows():
        return False

    command = (
        "Get-NetAdapter | "
        "Select-Object Name,Status,ifIndex | "
        "ConvertTo-Json -Depth 3 -Compress"
    )

    rc, data, _ = powershell_json(
        command,
        10,
    )

    return rc == 0 and data is not None


# =============================================================================
# NETWORK / INTERNET DIAGNOSTIC
# =============================================================================

def diagnose_network():
    """
    Layered connectivity diagnostic.

    Layers:

        1. IP configuration
        2. Default gateway
        3. Gateway reachability
        4. DNS
        5. TCP 443
        6. HTTP
        7. HTTPS/TLS
        8. Overall interpretation
    """

    records = []
    findings = []

    # -------------------------------------------------------------------------
    # 1. IP configuration
    # -------------------------------------------------------------------------

    interfaces = network_interfaces()

    active_interfaces = [
        item
        for item in interfaces
        if item.get("IPv4Address")
        or item.get("IPv6Address")
    ]

    if active_interfaces:

        active_count = len(
            {
                item.get("InterfaceIndex")
                or item.get("InterfaceAlias")
                for item in active_interfaces
            }
        )

        records.append(
            result(
                "OK",
                "IP Configuration",
                f"{active_count} interface(s) with IP configuration",
            )
        )

    elif interfaces:

        records.append(
            result(
                "WARN",
                "IP Configuration",
                (
                    f"{len(interfaces)} interface(s) detected "
                    "but none has an IP address"
                ),
                "Check DHCP/static addressing and adapter state",
            )
        )

        findings.append(
            finding(
                "WARN",
                "No active IP configuration detected",
                "HIGH",
                "Windows returned interfaces but no usable IPv4/IPv6 address.",
                (
                    "Check adapter state, DHCP lease, "
                    "VLAN assignment and static IP configuration."
                ),
            )
        )

    else:

        records.append(
            result(
                "UNKNOWN",
                "IP Configuration",
                "Windows IP configuration could not be collected",
                "Run ipconfig /all and check adapter state",
            )
        )

        findings.append(
            finding(
                "UNKNOWN",
                "IP configuration inventory unavailable",
                "LOW",
                "Get-NetIPConfiguration returned no usable records.",
                (
                    "Run ipconfig /all and verify "
                    "Windows networking services and adapter drivers."
                ),
            )
        )

    # -------------------------------------------------------------------------
    # 2. Default gateway
    # -------------------------------------------------------------------------

    gateways = []

    for interface in interfaces:

        for gateway in _as_list(
            interface.get("IPv4DefaultGateway")
        ):

            address = valid_ipv4(gateway)

            if (
                address
                and address != "0.0.0.0"
                and address not in gateways
            ):
                gateways.append(address)

    if not gateways:

        route_gateway = route_default_gateway()

        if route_gateway:
            gateways.append(route_gateway)

    gateway_reachable = None

    if gateways:

        gateway = gateways[0]

        records.append(
            result(
                "OK",
                "Default Gateway",
                ", ".join(gateways),
            )
        )

        start = time.perf_counter()

        rc, output, error = run_cmd(
            [
                "ping",
                "-4",
                "-n",
                "2",
                "-w",
                "1200",
                gateway,
            ],
            8,
        )

        elapsed = (
            time.perf_counter() - start
        ) * 1000

        gateway_reachable = rc == 0

        if gateway_reachable:

            records.append(
                result(
                    "OK",
                    "Gateway Reachability",
                    f"{gateway} responded; probe {elapsed:.0f} ms",
                )
            )

        else:

            records.append(
                result(
                    "WARN",
                    "Gateway Reachability",
                    f"{gateway} did not answer ICMP",
                    (
                        "Check local link, VLAN, ARP, "
                        "Wi-Fi/cable and gateway availability; "
                        "ICMP may be blocked"
                    ),
                    output or error,
                )
            )

            findings.append(
                finding(
                    "WARN",
                    "Default gateway did not answer ICMP",
                    "MEDIUM",
                    output or error or f"Ping return code: {rc}",
                    (
                        "Check local connectivity and ARP/VLAN "
                        "configuration. ICMP failure alone does "
                        "not prove the gateway is down."
                    ),
                )
            )

    else:

        records.append(
            result(
                "WARN",
                "Default Gateway",
                "No IPv4 default gateway reported",
                "Check DHCP/static configuration and routing table",
            )
        )

        findings.append(
            finding(
                "WARN",
                "No IPv4 default gateway detected",
                "HIGH",
                (
                    "No valid default gateway was found in "
                    "interface configuration or routing table."
                ),
                (
                    "Verify DHCP lease, static routes and "
                    "the active network adapter."
                ),
            )
        )

    # -------------------------------------------------------------------------
    # 3. DNS
    # -------------------------------------------------------------------------

    dns_addresses = []
    dns_error = None

    try:

        dns_addresses = resolve_host(
            DEFAULT_DNS_TEST_HOST
        )

        if not dns_addresses:
            raise OSError(
                "Resolver returned no addresses"
            )

        records.append(
            result(
                "OK",
                "DNS Resolution",
                (
                    f"{DEFAULT_DNS_TEST_HOST} resolved: "
                    + ", ".join(dns_addresses)
                ),
            )
        )

    except Exception as exc:

        dns_error = str(exc)

        records.append(
            result(
                "FAIL",
                "DNS Resolution",
                dns_error,
                (
                    "Check configured DNS servers, "
                    "routing and firewall policy"
                ),
            )
        )

        findings.append(
            finding(
                "FAIL",
                "DNS resolution failed",
                "HIGH",
                dns_error,
                (
                    "Check DNS server configuration, "
                    "reachability and local resolver settings."
                ),
            )
        )

    # -------------------------------------------------------------------------
    # 4. TCP 443
    # -------------------------------------------------------------------------

    tcp_ok = False
    tcp_elapsed = None

    if dns_addresses:

        start = time.perf_counter()

        try:

            with socket.create_connection(
                (DEFAULT_DNS_TEST_HOST, 443),
                timeout=8,
            ):
                tcp_ok = True

            tcp_elapsed = (
                time.perf_counter() - start
            ) * 1000

            records.append(
                result(
                    "OK",
                    "TCP 443 Reachability",
                    (
                        f"{DEFAULT_DNS_TEST_HOST}:443 reachable; "
                        f"{tcp_elapsed:.0f} ms"
                    ),
                )
            )

        except Exception as exc:

            tcp_elapsed = (
                time.perf_counter() - start
            ) * 1000

            records.append(
                result(
                    "WARN",
                    "TCP 443 Reachability",
                    (
                        f"Connection failed after "
                        f"{tcp_elapsed:.0f} ms: {exc}"
                    ),
                    (
                        "Check firewall, proxy, upstream routing "
                        "and destination filtering"
                    ),
                )
            )

            findings.append(
                finding(
                    "WARN",
                    "TCP 443 connectivity could not be established",
                    "HIGH",
                    str(exc),
                    (
                        "Check outbound firewall/proxy policy "
                        "and upstream connectivity."
                    ),
                )
            )

    else:

        records.append(
            result(
                "UNKNOWN",
                "TCP 443 Reachability",
                "Skipped because DNS produced no address",
                "Resolve DNS first, then retest TCP connectivity",
            )
        )

    # -------------------------------------------------------------------------
    # 5. HTTP
    # -------------------------------------------------------------------------

    http_status = None
    http_elapsed = None
    http_ok = False
    http_location = None

    try:

        request = urllib.request.Request(
            DEFAULT_HTTP_TEST_URL,
            headers={
                "User-Agent":
                    f"{APP_NAME}/{VERSION}"
            },
        )

        start = time.perf_counter()

        with urllib.request.urlopen(
            request,
            timeout=8,
        ) as response:

            http_status = response.status
            http_location = response.headers.get(
                "Location"
            )

            response.read(128)

        http_elapsed = (
            time.perf_counter() - start
        ) * 1000

        http_ok = (
            200 <= http_status < 400
        )

        records.append(
            result(
                "OK" if http_ok else "WARN",
                "HTTP Reachability",
                (
                    f"HTTP {http_status}; "
                    f"{http_elapsed:.0f} ms"
                ),
                (
                    ""
                    if http_ok
                    else
                    "Inspect captive portal, proxy or HTTP filtering"
                ),
            )
        )

        if http_location:

            records.append(
                result(
                    "INFO",
                    "HTTP Redirect",
                    http_location,
                    (
                        "Unexpected redirect may indicate "
                        "a captive portal or proxy"
                    ),
                )
            )

    except urllib.error.HTTPError as exc:

        http_status = exc.code

        records.append(
            result(
                "WARN",
                "HTTP Reachability",
                (
                    f"HTTP {exc.code} {exc.reason}; "
                    "an HTTP server/proxy responded"
                ),
                (
                    "Inspect proxy, captive portal or "
                    "endpoint policy"
                ),
            )
        )

    except Exception as exc:

        records.append(
            result(
                "UNKNOWN",
                "HTTP Reachability",
                f"Probe inconclusive: {exc}",
                (
                    "Review TCP connectivity, "
                    "proxy/firewall and upstream routing"
                ),
            )
        )

    # -------------------------------------------------------------------------
    # 6. HTTPS/TLS
    # -------------------------------------------------------------------------

    tls_ok = False
    tls_error = None
    tls_elapsed = None

    try:

        request = urllib.request.Request(
            DEFAULT_HTTPS_TEST_URL,
            headers={
                "User-Agent":
                    f"{APP_NAME}/{VERSION}"
            },
        )

        start = time.perf_counter()

        with urllib.request.urlopen(
            request,
            timeout=10,
        ) as response:

            https_status = response.status

            response.read(128)

        tls_elapsed = (
            time.perf_counter() - start
        ) * 1000

        tls_ok = (
            200 <= https_status < 400
        )

        records.append(
            result(
                "OK" if tls_ok else "WARN",
                "HTTPS / TLS Validation",
                (
                    f"HTTPS {https_status}; "
                    f"certificate validation succeeded; "
                    f"{tls_elapsed:.0f} ms"
                ),
            )
        )

    except ssl.SSLCertVerificationError as exc:

        tls_error = str(exc)

        records.append(
            result(
                "WARN",
                "HTTPS / TLS Validation",
                (
                    "Certificate validation failed: "
                    f"{tls_error}"
                ),
                (
                    "Check system time, proxy/HTTPS inspection, "
                    "DNS interception and trusted certificates"
                ),
            )
        )

        findings.append(
            finding(
                "WARN",
                "HTTPS/TLS certificate validation failed",
                "HIGH",
                tls_error,
                (
                    "Check Windows date/time, proxy/HTTPS inspection, "
                    "DNS interception and trusted certificate stores."
                ),
            )
        )

    except urllib.error.URLError as exc:

        reason = getattr(
            exc,
            "reason",
            str(exc),
        )

        tls_error = str(reason)

        records.append(
            result(
                "WARN",
                "HTTPS / TLS Validation",
                f"HTTPS probe failed: {reason}",
                (
                    "Compare DNS, TCP 443 and HTTP results "
                    "before declaring Internet unavailable"
                ),
            )
        )

        findings.append(
            finding(
                "WARN",
                "HTTPS/TLS probe failed",
                "MEDIUM",
                str(reason),
                (
                    "Use DNS, TCP and HTTP evidence to "
                    "distinguish TLS/proxy problems from "
                    "general connectivity failure."
                ),
            )
        )

    except Exception as exc:

        tls_error = str(exc)

        records.append(
            result(
                "WARN",
                "HTTPS / TLS Validation",
                tls_error,
                "Review TCP, HTTP, proxy and TLS evidence",
            )
        )

    # -------------------------------------------------------------------------
    # 7. Captive portal / proxy-like interpretation
    # -------------------------------------------------------------------------

    if (
        tcp_ok
        and http_status is not None
        and http_status >= 300
        and http_location
    ):

        findings.append(
            finding(
                "WARN",
                "HTTP traffic was redirected",
                "MEDIUM",
                (
                    f"HTTP {http_status}; "
                    f"Location={http_location}"
                ),
                (
                    "Check for a captive portal, "
                    "transparent proxy or network access page."
                ),
            )
        )

    # -------------------------------------------------------------------------
    # 8. Overall assessment
    # -------------------------------------------------------------------------

    if tcp_ok and not dns_error:

        if tls_ok:

            findings.append(
                finding(
                    "OK",
                    "Internet connectivity appears healthy",
                    "HIGH",
                    (
                        "DNS resolution and TCP 443 succeeded; "
                        "HTTPS/TLS validation also succeeded."
                    ),
                    (
                        "If the user still reports a problem, "
                        "continue with application, proxy or "
                        "destination-specific diagnostics."
                    ),
                )
            )

        else:

            findings.append(
                finding(
                    "WARN",
                    "Internet path appears reachable; HTTPS/TLS has a separate issue",
                    "HIGH",
                    (
                        "DNS and TCP 443 succeeded, but "
                        "HTTPS/TLS validation did not succeed."
                    ),
                    (
                        "Investigate certificate trust, "
                        "proxy/HTTPS inspection, captive portal "
                        "or DNS interception."
                    ),
                )
            )

    elif dns_addresses and not tcp_ok:

        findings.append(
            finding(
                "WARN",
                "DNS works but external TCP connectivity is unavailable",
                "HIGH",
                (
                    "DNS resolved successfully, but "
                    "TCP 443 could not be established."
                ),
                (
                    "Check outbound firewall/proxy rules, "
                    "routing, WAN connectivity and filtering."
                ),
            )
        )

    elif not dns_addresses:

        findings.append(
            finding(
                "FAIL",
                "Connectivity cannot be confirmed beyond the local configuration layer",
                "HIGH",
                "DNS resolution failed.",
                (
                    "Resolve gateway/routing/DNS problems first, "
                    "then rerun the diagnostic."
                ),
            )
        )

    diagnostic(
        "NETWORK / INTERNET",
        records,
        findings,
    )

    pause()

    return records, findings


# =============================================================================
# WI-FI
# =============================================================================

def parse_netsh_value(output: str, key: str):
    pattern = rf"^\s*{re.escape(key)}\s*:\s*(.+)$"

    match = re.search(
        pattern,
        output,
        re.MULTILINE | re.IGNORECASE,
    )

    return (
        match.group(1).strip()
        if match
        else "Unknown"
    )


def diagnose_wifi():
    records = []
    findings = []

    if not is_windows():

        records.append(
            result(
                "UNKNOWN",
                "Wi-Fi Interface",
                "Windows WLAN diagnostics unavailable",
            )
        )

        diagnostic(
            "WI-FI",
            records,
            [],
        )

        pause()

        return records, findings

    rc, output, error = run_cmd(
        [
            "netsh",
            "wlan",
            "show",
            "interfaces",
        ],
        15,
    )

    if rc != 0 or not output:

        records.append(
            result(
                "UNKNOWN",
                "Wi-Fi Interface",
                "Windows WLAN information unavailable",
                "Verify WLAN AutoConfig and adapter state",
                error,
            )
        )

        findings.append(
            finding(
                "UNKNOWN",
                "Wi-Fi state cannot be determined",
                "LOW",
                error or "No WLAN information returned",
                (
                    "Verify WLAN AutoConfig service "
                    "and adapter presence."
                ),
            )
        )

    else:

        state = parse_netsh_value(
            output,
            "State",
        )

        ssid = parse_netsh_value(
            output,
            "SSID",
        )

        signal = parse_netsh_value(
            output,
            "Signal",
        )

        radio = parse_netsh_value(
            output,
            "Radio type",
        )

        status = (
            "OK"
            if state.lower() == "connected"
            else "WARN"
        )

        records.append(
            result(
                status,
                "Wi-Fi Connection",
                (
                    f"{state}; "
                    f"SSID: {ssid}; "
                    f"Signal: {signal}; "
                    f"Radio: {radio}"
                ),
                (
                    ""
                    if status == "OK"
                    else
                    "Check adapter, AP, authentication and RF conditions"
                ),
            )
        )

        if status == "OK":

            findings.append(
                finding(
                    "OK",
                    "Wi-Fi association is established",
                    "HIGH",
                    (
                        f"SSID={ssid}; "
                        f"Signal={signal}; "
                        f"Radio={radio}"
                    ),
                    (
                        "If application connectivity fails, "
                        "continue with gateway, DNS and route tests."
                    ),
                )
            )

        else:

            findings.append(
                finding(
                    "WARN",
                    "Wi-Fi is not connected",
                    "HIGH",
                    (
                        f"State={state}; "
                        f"SSID={ssid}; "
                        f"Signal={signal}"
                    ),
                    (
                        "Check adapter state, credentials, "
                        "AP association and signal quality."
                    ),
                )
            )

    diagnostic(
        "WI-FI",
        records,
        findings,
    )

    pause()

    return records, findings


# =============================================================================
# PING MONITOR
# =============================================================================

def parse_ping_latency(output: str):
    """
    Windows ping output is localized.

    We first look for the common English format.
    If it cannot be parsed, successful return code is
    still treated as an ICMP reply, but latency becomes N/A.
    """

    patterns = [
        r"time[=<]\s*(\d+)\s*ms",
        r"[=<]\s*(\d+)\s*ms",
    ]

    for pattern in patterns:

        match = re.search(
            pattern,
            output or "",
            re.IGNORECASE,
        )

        if match:
            try:
                return float(match.group(1))
            except ValueError:
                pass

    return None


def ping_once(target: str, sequence: int):
    start = time.perf_counter()

    rc, output, error = run_cmd(
        [
            "ping",
            "-4",
            "-n",
            "1",
            "-w",
            "1500",
            target,
        ],
        5,
    )

    elapsed = (
        time.perf_counter() - start
    ) * 1000

    latency = parse_ping_latency(
        output
    )

    if rc == 0:

        return {
            "seq": sequence,
            "status": "REPLY",
            "latency": latency,
            "elapsed": elapsed,
            "evidence": output,
        }

    return {
        "seq": sequence,
        "status": "NO REPLY",
        "latency": None,
        "elapsed": elapsed,
        "evidence": error or output or "No ICMP reply",
    }


def ping_monitor():
    target = input(
        "  Host/IP: "
    ).strip()

    if not target:
        return

    count = parse_count(
        input("  Count [10]: ").strip() or "10",
        default=10,
        minimum=1,
        maximum=100,
    )

    addresses = resolve_host(target)

    title(
        "PING MONITOR",
        f"{target} | {count} probes",
    )

    if addresses:

        print(
            f"  Resolved address(es): "
            f"{', '.join(addresses)}"
        )

    else:

        print(
            "  DNS resolution unavailable; "
            "ping will still be attempted."
        )

    print()

    rows = []
    replies = []

    start = time.perf_counter()

    for sequence in range(1, count + 1):

        probe = ping_once(
            target,
            sequence,
        )

        if probe["status"] == "REPLY":

            latency = probe["latency"]

            if latency is not None:
                replies.append(latency)

            rows.append(
                [
                    sequence,
                    "REPLY",
                    (
                        f"{latency:.1f} ms"
                        if latency is not None
                        else "Reply; RTT unavailable"
                    ),
                ]
            )

        else:

            rows.append(
                [
                    sequence,
                    "NO REPLY",
                    "ICMP reply not received",
                ]
            )

    duration = (
        time.perf_counter() - start
    )

    table(
        ["SEQ", "STATUS", "LATENCY"],
        rows,
    )

    packet_loss = (
        (count - len(replies))
        / count
        * 100
    )

    average = (
        statistics.mean(replies)
        if replies
        else None
    )

    minimum = (
        min(replies)
        if replies
        else None
    )

    maximum = (
        max(replies)
        if replies
        else None
    )

    jitter = None

    if len(replies) >= 2:

        differences = [
            abs(
                replies[i]
                - replies[i - 1]
            )
            for i in range(1, len(replies))
        ]

        jitter = statistics.mean(
            differences
        )

    print()

    table(
        ["FIELD", "VALUE"],
        [
            ["Target", target],
            [
                "Resolved",
                ", ".join(addresses)
                if addresses
                else "Unavailable",
            ],
            ["Packets", count],
            ["Replies", len(replies)],
            [
                "Loss",
                f"{packet_loss:.1f}%",
            ],
            [
                "Average RTT",
                (
                    f"{average:.1f} ms"
                    if average is not None
                    else "N/A"
                ),
            ],
            [
                "Minimum RTT",
                (
                    f"{minimum:.1f} ms"
                    if minimum is not None
                    else "N/A"
                ),
            ],
            [
                "Maximum RTT",
                (
                    f"{maximum:.1f} ms"
                    if maximum is not None
                    else "N/A"
                ),
            ],
            [
                "Jitter",
                (
                    f"{jitter:.1f} ms"
                    if jitter is not None
                    else "N/A"
                ),
            ],
            [
                "Duration",
                f"{duration:.1f}s",
            ],
        ],
    )

    print()

    if len(replies) == 0:

        print(
            "  Assessment: NO ICMP REPLIES RECEIVED"
        )

        print(
            "  Important: this does NOT prove the host "
            "or Internet is unreachable."
        )

        print(
            "  ICMP may be filtered by the destination, "
            "firewall or network."
        )

    elif packet_loss > 0:

        print(
            "  Assessment: PARTIAL PACKET LOSS"
        )

        print(
            "  Investigate loss, latency and destination "
            "ICMP policy before concluding a network failure."
        )

    else:

        print(
            "  Assessment: ICMP REACHABILITY CONFIRMED"
        )

    pause()


# =============================================================================
# TRACEROUTE
# =============================================================================

def traceroute():
    target = input(
        "  Host/IP: "
    ).strip()

    if not target:
        return

    title(
        "TRACEROUTE",
        target,
    )

    if not executable_exists("tracert"):

        print(
            "  tracert command is unavailable."
        )

        pause()

        return

    rc, output, error = run_cmd(
        [
            "tracert",
            "-d",
            "-h",
            "30",
            target,
        ],
        60,
    )

    print(
        output
        if output
        else error
    )

    pause()


# =============================================================================
# ADAPTER / DHCP / ROUTING / ARP / NETSTAT
# =============================================================================

def adapter_details():
    title(
        "NETWORK ADAPTER INVENTORY"
    )

    if not is_windows():

        print(
            "  Windows adapter inventory unavailable."
        )

        pause()

        return

    rc, data, error = powershell_json(
        """
        Get-NetAdapter |
        Select-Object Name,
                      InterfaceDescription,
                      Status,
                      LinkSpeed,
                      MacAddress,
                      ifIndex |
        ConvertTo-Json -Depth 4
        """,
        20,
    )

    rows = []

    if rc == 0 and data:

        items = (
            data
            if isinstance(data, list)
            else [data]
        )

        for item in items:

            rows.append(
                [
                    item.get("ifIndex", ""),
                    item.get("Name", ""),
                    item.get("Status", ""),
                    item.get("LinkSpeed", ""),
                    item.get("MacAddress", ""),
                    item.get(
                        "InterfaceDescription",
                        "",
                    ),
                ]
            )

    if rows:

        table(
            [
                "ID",
                "NAME",
                "STATUS",
                "LINK",
                "MAC",
                "DESCRIPTION",
            ],
            rows,
        )

    else:

        print(
            error
            or "No adapter data available."
        )

    pause()


def dhcp_info():
    title(
        "DHCP / IP CONFIGURATION"
    )

    rc, output, error = run_cmd(
        [
            "ipconfig",
            "/all",
        ],
        20,
    )

    print(
        output
        if output
        else error
    )

    pause()


def show_routes():
    title(
        "ROUTING TABLE"
    )

    rc, output, error = run_cmd(
        [
            "route",
            "print",
        ],
        20,
    )

    print(
        output
        if output
        else error
    )

    pause()


def show_arp():
    title(
        "ARP CACHE"
    )

    rc, output, error = run_cmd(
        [
            "arp",
            "-a",
        ],
        20,
    )

    print(
        output
        if output
        else error
    )

    pause()


def show_netstat():
    title(
        "TCP / UDP CONNECTIONS"
    )

    rc, output, error = run_cmd(
        [
            "netstat",
            "-ano",
        ],
        30,
    )

    if rc != 0:

        print(error)

        pause()

        return

    rows = []

    for line in output.splitlines():

        match = re.match(
            r"\s*"
            r"(TCP|UDP)"
            r"\s+(\S+)"
            r"\s+(\S+)"
            r"(?:\s+(\S+))?"
            r"\s*(\d+)?"
            r"\s*$",
            line,
        )

        if match:

            rows.append(
                [
                    match.group(1),
                    match.group(2),
                    match.group(3),
                    match.group(4) or "",
                    match.group(5) or "",
                ]
            )

    if rows:

        table(
            [
                "PROTO",
                "LOCAL",
                "REMOTE",
                "STATE",
                "PID",
            ],
            rows,
        )

    else:

        print(output)

    pause()


# =============================================================================
# DNS
# =============================================================================

def dns_lookup():
    host = input(
        "  Hostname/IP: "
    ).strip()

    if not host:
        return

    title(
        "DNS LOOKUP",
        host,
    )

    rows = []

    try:

        infos = socket.getaddrinfo(
            host,
            None,
        )

        seen = set()

        for info in infos:

            address = info[4][0]

            if address in seen:
                continue

            seen.add(address)

            family = (
                "IPv6"
                if ":" in address
                else "IPv4"
            )

            rows.append(
                [
                    "A/AAAA",
                    address,
                    family,
                ]
            )

        if rows:

            table(
                [
                    "TYPE",
                    "ADDRESS",
                    "FAMILY",
                ],
                rows,
            )

        else:

            print(
                "  Resolver returned no addresses."
            )

    except Exception as exc:

        table(
            [
                "STATUS",
                "QUERY",
                "RESULT",
            ],
            [
                [
                    "FAIL",
                    host,
                    str(exc),
                ]
            ],
        )

    pause()


# =============================================================================
# HTTP / HTTPS
# =============================================================================

def http_probe():
    raw = input(
        "  URL (https://...): "
    ).strip()

    if not raw:
        return

    try:

        url, parsed = url_for_probe(
            raw
        )

    except ValueError as exc:

        print(
            f"  Invalid URL: {exc}"
        )

        pause()

        return

    title(
        "HTTP / HTTPS PROBE",
        url,
    )

    headers = {
        "User-Agent":
            f"{APP_NAME}/{VERSION}"
    }

    rows = []

    try:

        start = time.perf_counter()

        request = urllib.request.Request(
            url,
            method="HEAD",
            headers=headers,
        )

        with urllib.request.urlopen(
            request,
            timeout=12,
        ) as response:

            elapsed = (
                time.perf_counter() - start
            ) * 1000

            status = response.status
            reason = response.reason
            response_headers = response.headers

        if status in (405, 501):

            start = time.perf_counter()

            request = urllib.request.Request(
                url,
                method="GET",
                headers=headers,
            )

            with urllib.request.urlopen(
                request,
                timeout=12,
            ) as response:

                elapsed = (
                    time.perf_counter() - start
                ) * 1000

                status = response.status
                reason = response.reason
                response_headers = response.headers

                response.read(1)

        rows.append(
            [
                "HTTP",
                status,
                reason,
                f"{elapsed:.0f} ms",
            ]
        )

        for key in (
            "Server",
            "Content-Type",
            "Content-Length",
            "Location",
            "Strict-Transport-Security",
            "X-Frame-Options",
        ):

            value = response_headers.get(key)

            if value:

                rows.append(
                    [
                        key,
                        value,
                        "",
                        "",
                    ]
                )

        table(
            [
                "HEADER",
                "VALUE",
                "TYPE",
                "DETAIL",
            ],
            rows,
        )

    except urllib.error.HTTPError as exc:

        table(
            [
                "STATUS",
                "TARGET",
                "RESULT",
            ],
            [
                [
                    "HTTP ERROR",
                    url,
                    f"{exc.code} {exc.reason}",
                ]
            ],
        )

    except Exception as exc:

        table(
            [
                "STATUS",
                "TARGET",
                "RESULT",
            ],
            [
                [
                    "FAIL",
                    url,
                    str(exc),
                ]
            ],
        )

    pause()


# =============================================================================
# TLS
# =============================================================================

def tls_probe():
    host = input(
        "  TLS hostname: "
    ).strip()

    port = valid_port(
        input(
            "  Port [443]: "
        ).strip()
        or "443"
    )

    if not host or port is None:

        print(
            "  Invalid hostname or port."
        )

        pause()

        return

    title(
        "TLS CERTIFICATE PROBE",
        f"{host}:{port}",
    )

    context = ssl.create_default_context()

    try:

        start = time.perf_counter()

        with socket.create_connection(
            (host, port),
            timeout=10,
        ) as raw_socket:

            with context.wrap_socket(
                raw_socket,
                server_hostname=host,
            ) as secure_socket:

                elapsed = (
                    time.perf_counter()
                    - start
                ) * 1000

                certificate = (
                    secure_socket.getpeercert()
                )

                rows = [
                    [
                        "Protocol",
                        secure_socket.version(),
                    ],
                    [
                        "Cipher",
                        str(
                            secure_socket.cipher()
                        ),
                    ],
                    [
                        "Round Trip",
                        f"{elapsed:.0f} ms",
                    ],
                    [
                        "Subject",
                        str(
                            certificate.get(
                                "subject",
                                "",
                            )
                        ),
                    ],
                    [
                        "Issuer",
                        str(
                            certificate.get(
                                "issuer",
                                "",
                            )
                        ),
                    ],
                    [
                        "Valid From",
                        str(
                            certificate.get(
                                "notBefore",
                                "",
                            )
                        ),
                    ],
                    [
                        "Valid Until",
                        str(
                            certificate.get(
                                "notAfter",
                                "",
                            )
                        ),
                    ],
                ]

                san_names = [
                    value
                    for key, value
                    in certificate.get(
                        "subjectAltName",
                        [],
                    )
                    if key == "DNS"
                ]

                if san_names:

                    rows.append(
                        [
                            "SAN (DNS)",
                            ", ".join(san_names),
                        ]
                    )

                try:

                    expiry = (
                        dt.datetime.strptime(
                            certificate["notAfter"],
                            "%b %d %H:%M:%S %Y %Z",
                        )
                    )

                    expiry = expiry.replace(
                        tzinfo=dt.timezone.utc
                    )

                    days = (
                        expiry
                        - dt.datetime.now(
                            dt.timezone.utc
                        )
                    ).days

                    if days < 0:
                        status = "EXPIRED"

                    elif days <= 30:
                        status = (
                            f"EXPIRING SOON "
                            f"({days} day(s))"
                        )

                    else:
                        status = (
                            f"VALID "
                            f"({days} day(s) remaining)"
                        )

                    rows.append(
                        [
                            "Expiry Status",
                            status,
                        ]
                    )

                except (
                    KeyError,
                    TypeError,
                    ValueError,
                ):
                    pass

                print_kv(rows)

    except ssl.SSLCertVerificationError as exc:

        table(
            [
                "STATUS",
                "TARGET",
                "RESULT",
            ],
            [
                [
                    "CERTIFICATE ERROR",
                    f"{host}:{port}",
                    str(exc),
                ]
            ],
        )

        print(
            "\n  Interpretation:"
        )

        print(
            "  The TCP connection may have succeeded, "
            "but certificate validation failed."
        )

        print(
            "  Check hostname, system time, trusted "
            "certificate stores and HTTPS inspection."
        )

    except Exception as exc:

        table(
            [
                "STATUS",
                "TARGET",
                "RESULT",
            ],
            [
                [
                    "FAIL",
                    f"{host}:{port}",
                    str(exc),
                ]
            ],
        )

    pause()


# =============================================================================
# TCP NETWORK SCAN
# =============================================================================

def tcp_connect(
    host,
    port,
    timeout=0.7,
):
    port = valid_port(port)

    if port is None:
        return False

    try:

        with socket.create_connection(
            (
                str(host),
                port,
            ),
            timeout=timeout,
        ):
            return True

    except (
        OSError,
        socket.timeout,
    ):
        return False


def scan_target(
    host,
    ports,
):
    open_ports = []

    for port in ports:

        if tcp_connect(
            host,
            port,
        ):
            open_ports.append(port)

    return host, open_ports


def network_scan():
    target = input(
        "  CIDR or host "
        "(example 192.168.1.0/24): "
    ).strip()

    if not target:
        return

    try:

        network = ipaddress.ip_network(
            target,
            strict=False,
        )

        if network.num_addresses > 1024:

            print(
                "  Refusing scan larger than "
                "1024 addresses."
            )

            print(
                "  Narrow the CIDR before scanning."
            )

            pause()

            return

        hosts = list(network.hosts())

        if not hosts:

            hosts = [
                str(network.network_address)
            ]

    except ValueError:

        addresses = resolve_host(
            target
        )

        if not addresses:

            print(
                f"  Invalid or unresolved target: "
                f"{target}"
            )

            pause()

            return

        hosts = [target]

    ports = parse_ports(
        input(
            "  Ports "
            "[22,53,80,443,445,3389,5985,8080]: "
        ).strip(),
        default=DEFAULT_SCAN_PORTS,
    )

    if not ports:

        print(
            "  No valid ports supplied."
        )

        pause()

        return

    title(
        "TCP NETWORK SCAN",
        (
            f"Target: {target} | "
            f"Hosts: {len(hosts)} | "
            f"Ports: {len(ports)}"
        ),
    )

    print(
        "  Authorized-use only."
    )

    print(
        "  Conservative TCP connect checks only; "
        "no exploitation.\n"
    )

    rows = []

    started = time.perf_counter()

    workers = min(
        32,
        max(
            4,
            len(hosts),
        ),
    )

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        futures = [
            executor.submit(
                scan_target,
                host,
                ports,
            )
            for host in hosts
        ]

        for future in concurrent.futures.as_completed(
            futures
        ):

            host, open_ports = (
                future.result()
            )

            if open_ports:

                rows.append(
                    [
                        "UP",
                        str(host),
                        ", ".join(
                            (
                                f"{port}/"
                                f"{COMMON_PORTS.get(port, 'TCP')}"
                            )
                            for port in open_ports
                        ),
                    ]
                )

    rows.sort(
        key=lambda row: _scan_sort_key(
            row[1]
        )
    )

    table(
        [
            "STATUS",
            "HOST",
            "OPEN TCP PORTS",
        ],
        rows
        or [
            [
                "INFO",
                "-",
                "No requested TCP ports responded",
            ]
        ],
    )

    duration = (
        time.perf_counter()
        - started
    )

    print(
        f"\n  Completed in {duration:.1f}s."
    )

    print(
        f"  Hosts tested: {len(hosts)}"
    )

    print(
        f"  Ports tested per host: {len(ports)}"
    )

    print(
        f"  Hosts with at least one open port: "
        f"{len(rows)}"
    )

    pause()


# =============================================================================
# SUBNET CALCULATOR
# =============================================================================

def subnet_calculator():
    raw = input(
        "  Network/CIDR "
        "(example 10.10.20.0/24): "
    ).strip()

    try:

        network = ipaddress.ip_network(
            raw,
            strict=False,
        )

        if network.version == 4:

            if network.prefixlen <= 30:

                first = (
                    network.network_address + 1
                )

                last = (
                    network.broadcast_address - 1
                )

                usable = (
                    network.num_addresses - 2
                )

            elif network.prefixlen == 31:

                first = network.network_address
                last = network.broadcast_address
                usable = 2

            else:

                first = network.network_address
                last = network.network_address
                usable = 1

        else:

            first = (
                network.network_address
                if network.num_addresses == 1
                else network.network_address + 1
            )

            last = (
                network.broadcast_address
                if network.num_addresses <= 2
                else network.broadcast_address - 1
            )

            usable = network.num_addresses

        rows = [
            [
                "Network",
                network.network_address,
            ],
            [
                "Netmask",
                network.netmask,
            ],
            [
                "Prefix",
                f"/{network.prefixlen}",
            ],
            [
                "Broadcast",
                network.broadcast_address,
            ],
            [
                "Total Addresses",
                network.num_addresses,
            ],
            [
                "Usable Hosts",
                usable,
            ],
            [
                "First Host",
                first,
            ],
            [
                "Last Host",
                last,
            ],
        ]

        title(
            "SUBNET CALCULATOR",
            str(network),
        )

        print_kv(rows)

    except ValueError as exc:

        print(
            f"  Invalid network: {exc}"
        )

    pause()


# =============================================================================
# VLSM
# =============================================================================

def vlsm_allocate(
    base,
    host_requirements,
):
    network = ipaddress.ip_network(
        base,
        strict=False,
    )

    if network.version != 4:

        raise ValueError(
            "VLSM planner currently supports IPv4 only"
        )

    demands = [
        int(value)
        for value in host_requirements
    ]

    if (
        not demands
        or any(value < 1 for value in demands)
    ):

        raise ValueError(
            "Host requirements must be positive integers"
        )

    cursor = int(
        network.network_address
    )

    end = int(
        network.broadcast_address
    )

    allocations = []

    for hosts in sorted(
        demands,
        reverse=True,
    ):

        required_addresses = hosts + 2

        host_bits = max(
            1,
            (required_addresses - 1).bit_length(),
        )

        prefix = 32 - host_bits

        if prefix < network.prefixlen:

            raise ValueError(
                f"Base network cannot satisfy "
                f"{hosts} hosts"
            )

        size = 1 << (
            32 - prefix
        )

        aligned = (
            (
                cursor
                + size
                - 1
            )
            // size
        ) * size

        subnet = ipaddress.ip_network(
            (
                aligned,
                prefix,
            ),
            strict=False,
        )

        if int(subnet.broadcast_address) > end:

            raise ValueError(
                f"Base network cannot satisfy "
                f"{hosts} hosts"
            )

        allocations.append(
            {
                "hosts": hosts,
                "network": subnet,
                "network_address":
                    subnet.network_address,
                "broadcast":
                    subnet.broadcast_address,
                "usable":
                    subnet.num_addresses - 2,
            }
        )

        cursor = (
            int(subnet.broadcast_address)
            + 1
        )

    return network, allocations


def vlsm_planner():
    raw = input(
        "  Base network "
        "(example 10.10.0.0/24): "
    ).strip()

    requirements = input(
        "  Host requirements, comma-separated "
        "(example 100,50,20,10): "
    ).strip()

    try:

        demands = [
            int(value.strip())
            for value in requirements.split(",")
            if value.strip()
        ]

        base, allocations = vlsm_allocate(
            raw,
            demands,
        )

        title(
            "VLSM PLANNER",
            f"Base: {base}",
        )

        table(
            [
                "HOSTS",
                "SUBNET",
                "NETWORK",
                "BROADCAST",
                "USABLE",
            ],
            [
                [
                    allocation["hosts"],
                    str(
                        allocation["network"]
                    ),
                    str(
                        allocation[
                            "network_address"
                        ]
                    ),
                    str(
                        allocation[
                            "broadcast"
                        ]
                    ),
                    allocation["usable"],
                ]
                for allocation in allocations
            ],
        )

    except (
        ValueError,
        TypeError,
    ) as exc:

        print(
            f"  VLSM error: {exc}"
        )

    pause()


# =============================================================================
# WI-FI DRIVER
# =============================================================================

def wifi_driver():
    title(
        "WI-FI ADAPTER / DRIVER"
    )

    rc, output, error = run_cmd(
        [
            "netsh",
            "wlan",
            "show",
            "drivers",
        ],
        30,
    )

    print(
        output
        if output
        else error
    )

    pause()


# =============================================================================
# SYSTEM SNAPSHOT
# =============================================================================

def system_snapshot():
    rows = [
        [
            "Computer",
            hostname(),
        ],
        [
            "User",
            current_user(),
        ],
        [
            "OS",
            platform.platform(),
        ],
        [
            "Architecture",
            platform.machine(),
        ],
        [
            "Python",
            platform.python_version(),
        ],
        [
            "Administrator",
            "YES" if is_admin() else "NO",
        ],
        [
            "Toolkit",
            f"{APP_NAME} {VERSION}",
        ],
    ]

    for command, label in [
        (
            ["ipconfig", "/all"],
            "ipconfig",
        ),
        (
            ["route", "print"],
            "Route table",
        ),
        (
            ["arp", "-a"],
            "ARP cache",
        ),
        (
            ["netstat", "-ano"],
            "Netstat",
        ),
    ]:

        rc, output, error = run_cmd(
            command,
            20,
        )

        rows.append(
            [
                label,
                "Collected"
                if rc == 0
                else (
                    "Unavailable: "
                    + (error or "unknown error")
                ),
            ]
        )

    return rows


def show_system_snapshot():
    title(
        "SYSTEM SNAPSHOT",
        hostname(),
    )

    print_kv(
        system_snapshot()
    )

    pause()


# =============================================================================
# SYSTEM CAPABILITIES
# =============================================================================

def system_capabilities():
    title(
        "SYSTEM CAPABILITIES",
        hostname(),
    )

    capabilities = [
        (
            "Windows",
            is_windows(),
        ),
        (
            "Administrator",
            is_admin(),
        ),
        (
            "PowerShell",
            executable_exists("powershell"),
        ),
        (
            "Ping",
            executable_exists("ping"),
        ),
        (
            "Traceroute",
            executable_exists("tracert"),
        ),
        (
            "Route",
            executable_exists("route"),
        ),
        (
            "ARP",
            executable_exists("arp"),
        ),
        (
            "Netstat",
            executable_exists("netstat"),
        ),
        (
            "Netsh",
            executable_exists("netsh"),
        ),
        (
            "Python SSL",
            True,
        ),
        (
            "IPv4",
            True,
        ),
        (
            "IPv6",
            True,
        ),
    ]

    table(
        ["CAPABILITY", "AVAILABLE"],
        [
            [
                name,
                "YES" if available else "NO",
            ]
            for name, available in capabilities
        ],
    )

    print(
        "\n  Environment"
    )

    print_kv(
        [
            [
                "Python executable",
                sys.executable,
            ],
            [
                "Python version",
                platform.python_version(),
            ],
            [
                "Platform",
                platform.platform(),
            ],
            [
                "Working directory",
                str(Path.cwd()),
            ],
            [
                "Toolkit directory",
                str(BASE_DIR),
            ],
        ]
    )

    pause()


# =============================================================================
# RAW EVIDENCE EXPORT
# =============================================================================

def collect_raw_evidence():
    evidence = []

    commands = [
        ["ipconfig", "/all"],
        ["route", "print"],
        ["arp", "-a"],
        ["netstat", "-ano"],
    ]

    if is_windows():

        commands.extend(
            [
                [
                    "netsh",
                    "wlan",
                    "show",
                    "interfaces",
                ],
                [
                    "netsh",
                    "wlan",
                    "show",
                    "drivers",
                ],
            ]
        )

    for command in commands:

        rc, output, error = run_cmd(
            command,
            30,
        )

        evidence.append(
            {
                "command": " ".join(command),
                "return_code": rc,
                "stdout": output,
                "stderr": error,
                "timestamp": now_iso(),
            }
        )

    return evidence


def save_text_report():
    title(
        "EXPORT NETWORK EVIDENCE"
    )

    name = (
        input(
            "  Report name "
            "[network-report]: "
        ).strip()
        or "network-report"
    )

    safe_name = re.sub(
        r"[^A-Za-z0-9._-]",
        "_",
        name,
    )

    path = (
        REPORT_DIR
        / f"{safe_name}.txt"
    )

    chunks = [
        f"{APP_NAME} {VERSION}",
        f"Timestamp: {now_iso()}",
        f"Computer: {hostname()}",
        f"User: {current_user()}",
        f"OS: {platform.platform()}",
        f"Administrator: {is_admin()}",
        "",
        "=== SYSTEM SNAPSHOT ===",
        "",
        "\n".join(
            f"{key}: {value}"
            for key, value
            in system_snapshot()
        ),
    ]

    for item in collect_raw_evidence():

        chunks.extend(
            [
                "",
                (
                    "=== "
                    + item["command"].upper()
                    + " ==="
                ),
                f"Return code: {item['return_code']}",
                "",
                item["stdout"],
                "",
                item["stderr"],
            ]
        )

    path.write_text(
        "\n".join(chunks),
        encoding="utf-8",
    )

    print(
        f"\n  [OK] Report saved: {path}"
    )

    pause()


# =============================================================================
# SAVED REPORTS
# =============================================================================

def session_list():
    title(
        "SAVED REPORTS / SESSIONS"
    )

    files = sorted(
        REPORT_DIR.glob("*"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )

    rows = []

    for path in files[:50]:

        try:

            modified = dt.datetime.fromtimestamp(
                path.stat().st_mtime
            ).strftime(
                "%Y-%m-%d %H:%M"
            )

            rows.append(
                [
                    path.name,
                    path.stat().st_size,
                    modified,
                ]
            )

        except OSError:
            continue

    table(
        [
            "FILE",
            "BYTES",
            "MODIFIED",
        ],
        rows
        or [
            [
                "-",
                "-",
                "No reports yet",
            ]
        ],
    )

    pause()


# =============================================================================
# CASE MANAGEMENT
# =============================================================================

CASE_DIR = SESSION_DIR


def atomic_write_json(
    path: Path,
    data,
):
    temporary = path.with_suffix(
        path.suffix + ".tmp"
    )

    temporary.write_text(
        json.dumps(
            data,
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    temporary.replace(path)


def new_case():
    title(
        "NEW NETWORK CASE"
    )

    case_id = (
        dt.datetime.now().strftime(
            "CASE-%Y%m%d-%H%M%S"
        )
        + f"-{secrets.randbelow(65536):04X}"
    )

    issue = (
        input(
            "  Issue / ticket summary: "
        ).strip()
        or "Unspecified network issue"
    )

    technician = (
        input(
            "  Technician: "
        ).strip()
        or current_user()
    )

    case = {
        "schema_version": 2,
        "case_id": case_id,
        "created": now_iso(),
        "updated": now_iso(),
        "technician": technician,
        "computer": hostname(),
        "os": platform.platform(),
        "toolkit_version": VERSION,
        "issue": issue,
        "status": "OPEN",
        "findings": [],
        "evidence": [],
        "actions": [],
        "verification": [],
    }

    path = (
        CASE_DIR
        / f"{case_id}.json"
    )

    atomic_write_json(
        path,
        case,
    )

    print(
        f"\n  [OK] Case created: {case_id}"
    )

    print(
        f"  Saved locally: {path}"
    )

    pause()

    return path


def load_case_files():
    return sorted(
        CASE_DIR.glob(
            "CASE-*.json"
        ),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )


def open_case():
    files = load_case_files()

    if not files:

        print(
            "\n  No saved cases."
        )

        pause()

        return None

    rows = []

    for path in files[:30]:

        try:

            case = json.loads(
                path.read_text(
                    encoding="utf-8"
                )
            )

            rows.append(
                [
                    case.get(
                        "case_id",
                        path.stem,
                    ),
                    case.get(
                        "status",
                        "UNKNOWN",
                    ),
                    case.get(
                        "issue",
                        "",
                    ),
                    case.get(
                        "computer",
                        "",
                    ),
                ]
            )

        except Exception:

            rows.append(
                [
                    path.stem,
                    "ERROR",
                    "Unreadable case",
                    path.name,
                ]
            )

    title(
        "SAVED CASES"
    )

    table(
        [
            "CASE",
            "STATUS",
            "ISSUE",
            "COMPUTER",
        ],
        rows,
    )

    case_id = input(
        "\n  Case ID (blank to cancel): "
    ).strip()

    if not case_id:
        return None

    if not re.fullmatch(
        r"CASE-\d{8}-\d{6}-[0-9A-Fa-f]{4}",
        case_id,
    ):

        print(
            "  Invalid case ID format."
        )

        pause()

        return None

    path = (
        CASE_DIR
        / f"{case_id}.json"
    )

    if not path.exists():

        print(
            "  Case not found."
        )

        pause()

        return None

    return path


def add_case_event(
    path,
    kind,
    payload,
):
    try:

        case = json.loads(
            path.read_text(
                encoding="utf-8"
            )
        )

    except Exception:
        return

    case.setdefault(
        kind,
        [],
    )

    case[kind].append(
        {
            "timestamp": now_iso(),
            **payload,
        }
    )

    case["updated"] = now_iso()

    atomic_write_json(
        path,
        case,
    )


# =============================================================================
# WORKFLOW ENGINE
# =============================================================================

def run_workflow(
    case_path,
    name,
    runner,
):
    if not case_path:

        case_path = new_case()

        if not case_path:
            return

    title(
        f"WORKFLOW - {name}"
    )

    print(
        "  Collecting targeted evidence."
    )

    print(
        "  No repair is performed automatically.\n"
    )

    started = time.perf_counter()

    try:

        records, findings = runner()

    except KeyboardInterrupt:

        records = [
            result(
                "CANCELLED",
                "Workflow",
                "Technician cancelled execution",
            )
        ]

        findings = []

    except Exception as exc:

        records = [
            result(
                "ERROR",
                "Workflow",
                str(exc),
                "Review the error and retry",
            )
        ]

        findings = [
            finding(
                "ERROR",
                "Workflow execution failed",
                "HIGH",
                str(exc),
                "Review the error and rerun the workflow.",
            )
        ]

    elapsed = (
        time.perf_counter()
        - started
    )

    for record in records:

        add_case_event(
            case_path,
            "evidence",
            record,
        )

    for item in findings:

        add_case_event(
            case_path,
            "findings",
            item,
        )

    statuses = {
        record.get("status")
        for record in records
    }

    if (
        "FAIL" in statuses
        or "ERROR" in statuses
    ):

        final_status = "FAIL"

    elif statuses & {
        "WARN",
        "UNKNOWN",
    }:

        final_status = "WARN"

    elif "CANCELLED" in statuses:

        final_status = "OPEN"

    else:

        final_status = "VERIFIED"

    try:

        case = json.loads(
            case_path.read_text(
                encoding="utf-8"
            )
        )

        case["status"] = (
            "OPEN"
            if final_status in {
                "FAIL",
                "WARN",
            }
            else final_status
        )

        case.setdefault(
            "verification",
            [],
        ).append(
            {
                "timestamp": now_iso(),
                "status": final_status,
                "workflow": name,
                "duration_seconds":
                    round(elapsed, 2),
            }
        )

        case["updated"] = now_iso()

        atomic_write_json(
            case_path,
            case,
        )

    except Exception:
        pass

    print(
        f"\n  Completed in {elapsed:.1f}s."
    )

    print(
        f"  Final status: {final_status}"
    )

    pause()


# =============================================================================
# WORKFLOW: NO INTERNET
# =============================================================================

def workflow_no_internet():
    records = []
    findings = []

    interfaces = network_interfaces()

    active = sum(
        1
        for item in interfaces
        if item.get("IPv4Address")
        or item.get("IPv6Address")
    )

    records.append(
        result(
            "OK" if active else "WARN",
            "IP Configuration",
            (
                f"{active} interface(s) "
                "with IP configuration"
                if active
                else
                "No active IP configuration detected"
            ),
            (
                ""
                if active
                else
                "Check adapter state, DHCP or static addressing"
            ),
        )
    )

    gateways = []

    for interface in interfaces:

        for gateway in _as_list(
            interface.get(
                "IPv4DefaultGateway"
            )
        ):

            address = valid_ipv4(
                gateway
            )

            if (
                address
                and address not in gateways
            ):
                gateways.append(address)

    if not gateways:

        route_gateway = route_default_gateway()

        if route_gateway:
            gateways.append(route_gateway)

    if gateways:

        gateway = gateways[0]

        rc, output, error = run_cmd(
            [
                "ping",
                "-4",
                "-n",
                "2",
                "-w",
                "1200",
                gateway,
            ],
            8,
        )

        records.append(
            result(
                "OK" if rc == 0 else "WARN",
                "Default Gateway",
                (
                    f"{gateway} reachable"
                    if rc == 0
                    else
                    f"{gateway} did not answer ICMP"
                ),
                (
                    ""
                    if rc == 0
                    else
                    "Check local link, VLAN, ARP and Wi-Fi/cable"
                ),
                output or error,
            )
        )

    else:

        records.append(
            result(
                "WARN",
                "Default Gateway",
                "No valid IPv4 default gateway detected",
                "Check DHCP/static configuration and routing table",
            )
        )

    addresses = resolve_host(
        DEFAULT_DNS_TEST_HOST
    )

    records.append(
        result(
            "OK" if addresses else "FAIL",
            "DNS Resolution",
            (
                f"{DEFAULT_DNS_TEST_HOST} resolved"
                if addresses
                else
                "DNS resolution failed"
            ),
            (
                ""
                if addresses
                else
                "Check configured DNS servers and reachability"
            ),
        )
    )

    try:

        request = urllib.request.Request(
            DEFAULT_HTTP_TEST_URL,
            headers={
                "User-Agent":
                    f"{APP_NAME}/{VERSION}"
            },
        )

        with urllib.request.urlopen(
            request,
            timeout=8,
        ) as response:

            records.append(
                result(
                    "OK",
                    "Internet Reachability",
                    f"HTTP {response.status}",
                )
            )

    except Exception as exc:

        records.append(
            result(
                "UNKNOWN",
                "Internet Reachability",
                (
                    "HTTP connectivity probe "
                    f"inconclusive: {exc}"
                ),
                (
                    "Run HTTP/HTTPS and TLS diagnostics; "
                    "check proxy/firewall"
                ),
            )
        )

    for record in records:

        status = record["status"]

        if status == "FAIL":

            findings.append(
                finding(
                    "FAIL",
                    f"{record['check']} failed",
                    "HIGH",
                    record["result"],
                    record["next_step"],
                )
            )

        elif status == "WARN":

            findings.append(
                finding(
                    "WARN",
                    f"{record['check']} needs attention",
                    "MEDIUM",
                    record["result"],
                    record["next_step"],
                )
            )

        elif status == "UNKNOWN":

            findings.append(
                finding(
                    "UNKNOWN",
                    f"{record['check']} is inconclusive",
                    "LOW",
                    record["result"],
                    record["next_step"],
                )
            )

    if not findings:

        findings.append(
            finding(
                "OK",
                "Basic network connectivity checks passed",
                "HIGH",
                (
                    "IP configuration, gateway, DNS "
                    "and Internet checks completed successfully."
                ),
                (
                    "If the reported problem remains, "
                    "test the affected application or destination."
                ),
            )
        )

    return records, findings


# =============================================================================
# WORKFLOW: DNS
# =============================================================================

def workflow_dns():
    records = []
    findings = []

    host = (
        input(
            "  Destination hostname "
            "[example.com]: "
        ).strip()
        or DEFAULT_DNS_TEST_HOST
    )

    addresses = resolve_host(host)

    if addresses:

        records.append(
            result(
                "OK",
                "DNS Resolution",
                (
                    f"{len(addresses)} address(es): "
                    + ", ".join(addresses)
                ),
                (
                    "Continue with TCP/HTTPS if "
                    "the application still fails"
                ),
            )
        )

        findings.append(
            finding(
                "OK",
                "DNS resolution succeeded",
                "HIGH",
                records[0]["result"],
                (
                    "If the application remains unavailable, "
                    "test TCP/HTTPS connectivity next."
                ),
            )
        )

    else:

        records.append(
            result(
                "FAIL",
                "DNS Resolution",
                f"Unable to resolve {host}",
                (
                    "Check DNS server configuration, "
                    "reachability and search suffixes"
                ),
            )
        )

        findings.append(
            finding(
                "FAIL",
                "Hostname resolution failed",
                "HIGH",
                records[0]["result"],
                records[0]["next_step"],
            )
        )

    return records, findings


# =============================================================================
# WORKFLOW: WI-FI
# =============================================================================

def workflow_wifi():
    records = []
    findings = []

    rc, output, error = run_cmd(
        [
            "netsh",
            "wlan",
            "show",
            "interfaces",
        ],
        15,
    )

    if rc != 0 or not output:

        records.append(
            result(
                "UNKNOWN",
                "Wi-Fi Association",
                "WLAN information unavailable",
                (
                    "Check WLAN AutoConfig "
                    "and adapter state"
                ),
                error,
            )
        )

        findings.append(
            finding(
                "UNKNOWN",
                "Wi-Fi association cannot be determined",
                "LOW",
                error or "No WLAN information returned",
                (
                    "Verify WLAN AutoConfig service "
                    "and adapter presence."
                ),
            )
        )

        return records, findings

    state = parse_netsh_value(
        output,
        "State",
    )

    ssid = parse_netsh_value(
        output,
        "SSID",
    )

    signal = parse_netsh_value(
        output,
        "Signal",
    )

    connected = (
        state.lower()
        == "connected"
    )

    records.append(
        result(
            "OK" if connected else "FAIL",
            "Wi-Fi Association",
            (
                f"State={state}; "
                f"SSID={ssid}; "
                f"Signal={signal}"
            ),
            (
                ""
                if connected
                else
                "Check adapter/AP/authentication/RF"
            ),
            output,
        )
    )

    if connected:

        findings.append(
            finding(
                "OK",
                "Wi-Fi association is established",
                "HIGH",
                (
                    f"SSID={ssid}; "
                    f"Signal={signal}"
                ),
                (
                    "If connectivity fails, "
                    "continue with gateway/DNS tests."
                ),
            )
        )

    else:

        findings.append(
            finding(
                "FAIL",
                "Wi-Fi is not associated",
                "HIGH",
                output or error,
                (
                    "Check WLAN adapter, credentials, "
                    "AP association and RF conditions."
                ),
            )
        )

    return records, findings


# =============================================================================
# WORKFLOW: WEBSITE
# =============================================================================

def workflow_website():
    records = []
    findings = []

    raw = (
        input(
            "  URL [https://example.com]: "
        ).strip()
        or "https://example.com"
    )

    try:

        url, parsed = url_for_probe(
            raw
        )

        addresses = resolve_host(
            parsed.hostname
        )

        if addresses:

            records.append(
                result(
                    "OK",
                    "DNS Resolution",
                    (
                        f"{parsed.hostname}: "
                        + ", ".join(addresses)
                    ),
                )
            )

        else:

            records.append(
                result(
                    "FAIL",
                    "DNS Resolution",
                    f"Unable to resolve {parsed.hostname}",
                    "Check DNS configuration and resolver reachability",
                )
            )

        port = parsed.port or (
            443
            if parsed.scheme.lower()
            == "https"
            else 80
        )

        tcp_start = time.perf_counter()

        try:

            with socket.create_connection(
                (
                    parsed.hostname,
                    port,
                ),
                timeout=8,
            ):
                pass

            tcp_ms = (
                time.perf_counter()
                - tcp_start
            ) * 1000

            records.append(
                result(
                    "OK",
                    "TCP Reachability",
                    (
                        f"{parsed.hostname}:{port} "
                        f"reachable; {tcp_ms:.0f} ms"
                    ),
                )
            )

        except Exception as exc:

            records.append(
                result(
                    "FAIL",
                    "TCP Reachability",
                    str(exc),
                    (
                        "Check routing, firewall, "
                        "proxy and destination availability"
                    ),
                )
            )

        request = urllib.request.Request(
            url,
            method="HEAD",
            headers={
                "User-Agent":
                    f"{APP_NAME}/{VERSION}"
            },
        )

        start = time.perf_counter()

        with urllib.request.urlopen(
            request,
            timeout=12,
        ) as response:

            status = response.status
            reason = response.reason

        if status in (405, 501):

            request = urllib.request.Request(
                url,
                method="GET",
                headers={
                    "User-Agent":
                        f"{APP_NAME}/{VERSION}"
                },
            )

            with urllib.request.urlopen(
                request,
                timeout=12,
            ) as response:

                status = response.status
                reason = response.reason

        elapsed = (
            time.perf_counter()
            - start
        ) * 1000

        success = (
            status < 400
        )

        records.append(
            result(
                "OK" if success else "FAIL",
                "HTTP Response",
                (
                    f"HTTP {status} {reason}; "
                    f"{elapsed:.0f} ms"
                ),
                (
                    ""
                    if success
                    else
                    "Check DNS, TCP, proxy, TLS, "
                    "firewall and destination availability"
                ),
            )
        )

    except Exception as exc:

        records.append(
            result(
                "FAIL",
                "Website Probe",
                str(exc),
                (
                    "Check DNS, TCP, proxy, TLS "
                    "and destination availability"
                ),
            )
        )

    for record in records:

        if record["status"] == "FAIL":

            findings.append(
                finding(
                    "FAIL",
                    f"{record['check']} failed",
                    "HIGH",
                    record["result"],
                    record["next_step"],
                )
            )

    if not findings:

        findings.append(
            finding(
                "OK",
                "Target website responded successfully",
                "HIGH",
                (
                    "DNS, TCP and HTTP/HTTPS "
                    "checks completed successfully."
                ),
                (
                    "If the browser still fails, "
                    "compare browser and proxy configuration."
                ),
            )
        )

    return records, findings


# =============================================================================
# WORKFLOW MENU
# =============================================================================

def workflow_menu():
    case_path = None

    while True:

        clear()

        title(
            "NETWORK WORKFLOWS",
            "Case-based, targeted diagnostics",
        )

        print(
            """
  CASE
    [1] New Case
    [2] Open Saved Case

  COMMON NETWORK INCIDENTS
    [3] No Internet / Connectivity
    [4] DNS Problem
    [5] Wi-Fi Problem
    [6] Website / HTTPS Problem

  [0] Back
"""
        )

        choice = input(
            "  Select: "
        ).strip()

        if choice == "0":
            return

        if choice == "1":

            case_path = new_case()

        elif choice == "2":

            case_path = open_case()

        elif choice == "3":

            run_workflow(
                case_path,
                "NO INTERNET / CONNECTIVITY",
                workflow_no_internet,
            )

        elif choice == "4":

            run_workflow(
                case_path,
                "DNS PROBLEM",
                workflow_dns,
            )

        elif choice == "5":

            run_workflow(
                case_path,
                "WI-FI PROBLEM",
                workflow_wifi,
            )

        elif choice == "6":

            run_workflow(
                case_path,
                "WEBSITE / HTTPS PROBLEM",
                workflow_website,
            )

        else:

            print(
                "  Invalid selection."
            )

            time.sleep(0.5)


# =============================================================================
# CASE REPORT
# =============================================================================

def case_report():
    path = open_case()

    if not path:
        return

    try:

        case = json.loads(
            path.read_text(
                encoding="utf-8"
            )
        )

    except Exception as exc:

        print(
            f"  Unable to read case: {exc}"
        )

        pause()

        return

    title(
        "CASE REPORT",
        case.get(
            "case_id",
            "",
        ),
    )

    print_kv(
        [
            [
                "Issue",
                case.get(
                    "issue",
                    "",
                ),
            ],
            [
                "Technician",
                case.get(
                    "technician",
                    "",
                ),
            ],
            [
                "Computer",
                case.get(
                    "computer",
                    "",
                ),
            ],
            [
                "Status",
                case.get(
                    "status",
                    "",
                ),
            ],
            [
                "Created",
                case.get(
                    "created",
                    "",
                ),
            ],
            [
                "Updated",
                case.get(
                    "updated",
                    "",
                ),
            ],
            [
                "Toolkit Version",
                case.get(
                    "toolkit_version",
                    VERSION,
                ),
            ],
        ]
    )

    print(
        "\n  FINDINGS"
    )

    table(
        [
            "STATUS",
            "FINDING",
            "CONFIDENCE",
            "EVIDENCE",
            "RECOMMENDATION",
        ],
        [
            [
                item.get("status"),
                item.get("finding"),
                item.get("confidence"),
                item.get("evidence"),
                item.get("recommendation"),
            ]
            for item in case.get(
                "findings",
                [],
            )
        ],
    )

    print(
        "\n  VERIFICATION HISTORY"
    )

    table(
        [
            "TIME",
            "STATUS",
            "WORKFLOW",
            "DURATION",
        ],
        [
            [
                item.get(
                    "timestamp",
                    "",
                ),
                item.get(
                    "status",
                    "",
                ),
                item.get(
                    "workflow",
                    "",
                ),
                item.get(
                    "duration_seconds",
                    "",
                ),
            ]
            for item in case.get(
                "verification",
                [],
            )
        ],
    )

    export = (
        input(
            "\n  Export HTML report? [y/N]: "
        ).strip().lower()
        == "y"
    )

    if export:

        output_path = (
            REPORT_DIR
            / (
                case.get(
                    "case_id",
                    "case",
                )
                + ".html"
            )
        )

        rows = ""

        for item in case.get(
            "findings",
            [],
        ):

            rows += (
                "<tr>"
                + "".join(
                    (
                        "<td>"
                        + html.escape(
                            str(
                                item.get(
                                    key,
                                    "",
                                )
                            )
                        )
                        + "</td>"
                    )
                    for key in (
                        "status",
                        "finding",
                        "confidence",
                        "evidence",
                        "recommendation",
                    )
                )
                + "</tr>"
            )

        verification_rows = ""

        for item in case.get(
            "verification",
            [],
        ):

            verification_rows += (
                "<tr>"
                + "".join(
                    (
                        "<td>"
                        + html.escape(
                            str(
                                item.get(
                                    key,
                                    "",
                                )
                            )
                        )
                        + "</td>"
                    )
                    for key in (
                        "timestamp",
                        "status",
                        "workflow",
                        "duration_seconds",
                    )
                )
                + "</tr>"
            )

        html_document = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport"
      content="width=device-width, initial-scale=1">
<title>
{html.escape(str(case.get("case_id", "Case Report")))}
</title>

<style>
body {{
    font-family:
        "Segoe UI",
        Arial,
        sans-serif;

    margin: 40px;
    color: #202124;
    background: #ffffff;
}}

h1 {{
    margin-bottom: 4px;
}}

h2 {{
    margin-top: 32px;
}}

.meta {{
    background: #f5f6f7;
    border: 1px solid #d7d9dc;
    padding: 16px;
    border-radius: 8px;
}}

table {{
    border-collapse: collapse;
    width: 100%;
    margin-top: 12px;
}}

th,
td {{
    border: 1px solid #c9ccd1;
    padding: 9px;
    vertical-align: top;
    text-align: left;
}}

th {{
    background: #eef0f2;
}}

.small {{
    color: #666;
    font-size: 13px;
}}
</style>
</head>

<body>

<h1>Network Engineer Toolkit</h1>

<p class="small">
Case-based diagnostic report
</p>

<div class="meta">

<b>Case:</b>
{html.escape(str(case.get("case_id", "")))}
<br>

<b>Issue:</b>
{html.escape(str(case.get("issue", "")))}
<br>

<b>Computer:</b>
{html.escape(str(case.get("computer", "")))}
<br>

<b>Technician:</b>
{html.escape(str(case.get("technician", "")))}
<br>

<b>Status:</b>
{html.escape(str(case.get("status", "")))}
<br>

<b>Created:</b>
{html.escape(str(case.get("created", "")))}
<br>

<b>Updated:</b>
{html.escape(str(case.get("updated", "")))}

</div>

<h2>Findings</h2>

<table>

<tr>
<th>Status</th>
<th>Finding</th>
<th>Confidence</th>
<th>Evidence</th>
<th>Recommendation</th>
</tr>

{rows}

</table>

<h2>Verification History</h2>

<table>

<tr>
<th>Timestamp</th>
<th>Status</th>
<th>Workflow</th>
<th>Duration</th>
</tr>

{verification_rows}

</table>

</body>
</html>
"""

        output_path.write_text(
            html_document,
            encoding="utf-8",
        )

        print(
            f"\n  [OK] HTML report: "
            f"{output_path}"
        )

    pause()


# =============================================================================
# MENU
# =============================================================================

def network_menu():

    actions = {
        "1": workflow_menu,

        "2": diagnose_network,
        "3": diagnose_wifi,
        "4": ping_monitor,
        "5": traceroute,

        "6": adapter_details,
        "7": dhcp_info,
        "8": show_routes,
        "9": show_arp,
        "10": show_netstat,
        "11": dns_lookup,
        "12": http_probe,
        "13": tls_probe,
        "14": wifi_driver,

        "15": network_scan,
        "16": subnet_calculator,
        "17": vlsm_planner,

        "18": show_system_snapshot,
        "19": save_text_report,
        "20": case_report,
        "21": session_list,

        "22": system_capabilities,
    }

    while True:

        clear()

        print(
            "+" + "=" * 78 + "+"
        )

        print(
            "|  NETWORK ENGINEER TOOLKIT"
            "  |  WORK + SCHOOL".ljust(79)
            + "|"
        )

        print(
            "|  Case-based diagnostics"
            " • evidence • safe troubleshooting".ljust(79)
            + "|"
        )

        print(
            f"|  Version {VERSION}".ljust(79)
            + "|"
        )

        print(
            "+" + "-" * 78 + "+"
        )

        print(
            """
  WORKFLOW
  [ 1] Network Incident Workflow

  QUICK DIAGNOSTICS
  [ 2] Network / Internet       [ 3] Wi-Fi Diagnostic
  [ 4] Ping Monitor             [ 5] Traceroute

  VISIBILITY
  [ 6] Adapter Inventory        [ 7] IP / DHCP
  [ 8] Routing Table            [ 9] ARP Cache
  [10] TCP / UDP                [11] DNS Lookup
  [12] HTTP / HTTPS             [13] TLS Certificate
  [14] Wi-Fi Driver

  ENGINEERING
  [15] TCP Network Scan         [16] Subnet Calculator
  [17] VLSM Planner

  REPORTING
  [18] System Snapshot          [19] Export Evidence
  [20] Case Report              [21] Saved Reports

  SYSTEM
  [22] System Capabilities

  [ 0] Exit
"""
        )

        choice = input(
            "  Select: "
        ).strip()

        if choice == "0":

            print(
                "\n  Exiting Network Engineer Toolkit."
            )

            return 0

        function = actions.get(
            choice
        )

        if function:

            try:

                function()

            except KeyboardInterrupt:

                print(
                    "\n  Operation cancelled."
                )

                pause()

            except Exception as exc:

                print(
                    "\n  [ERROR]"
                )

                print(
                    f"  {type(exc).__name__}: {exc}"
                )

                pause()

        else:

            print(
                "  Invalid selection."
            )

            time.sleep(0.5)


# =============================================================================
# CLI ENTRY POINT
# =============================================================================

def main(argv=None):

    if argv is None:
        argv = sys.argv[1:]

    if "--version" in argv:

        print(
            f"{APP_NAME} {VERSION}"
        )

        return 0

    if "--self-test" in argv:

        import unittest

        tests_directory = (
            BASE_DIR / "tests"
        )

        if not tests_directory.exists():

            print(
                "No tests directory found."
            )

            return 0

        suite = (
            unittest.defaultTestLoader
            .discover(
                str(tests_directory)
            )
        )

        result_obj = (
            unittest.TextTestRunner(
                verbosity=2
            ).run(suite)
        )

        return (
            0
            if result_obj.wasSuccessful()
            else 1
        )

    if not is_windows():

        print(
            "WARNING: This toolkit is primarily "
            "designed for Windows networking workstations."
        )

        print()

    return network_menu()


if __name__ == "__main__":
    raise SystemExit(
        main()
    )