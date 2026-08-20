# Network Engineer Toolkit Professional

![License: GPLv3](https://img.shields.io/badge/License-GPLv3-blue.svg)
![Platform: Windows](https://img.shields.io/badge/Platform-Windows-lightgrey.svg)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)

A portable, console-first Windows toolkit for network troubleshooting, validation, discovery, addressing, and evidence collection. Built to run straight off a USB drive — the compiled EXE bundles Python, so the target PC needs nothing installed.

## Authorized use only

This toolkit includes a network discovery scanner. **Only scan networks and systems you are authorized to administer.**

- Discovery is deliberately conservative: bounded to 1024 hosts, TCP connect checks only.
- No credential attacks, brute force, stealth, persistence, or destructive operations are included, by design.
- Repair functions require explicit confirmation and should verify administrator permissions before privileged changes.
- A diagnostic failure is never automatically treated as proof of root cause — the toolkit uses **UNKNOWN/INCONCLUSIVE** when evidence is insufficient.

## Design goals

- Technician-first CLI with readable tables.
- No third-party runtime dependencies for core features.
- Uses Windows-native commands and PowerShell where appropriate.
- Evidence-driven status model: OK / WARN / FAIL / UNKNOWN.
- Reports can be exported for tickets/change records.

## Included tools

| Tool | Evidence source | Use case |
|---|---|---|
| Network Diagnostic | PowerShell IP config, ping, nslookup, HTTPS | Layer 2/3/4 path validation |
| Wi-Fi Diagnostic | `netsh wlan show interfaces` | Association/RF triage |
| Ping Monitor | Windows ping | Loss/latency baseline |
| Traceroute | Windows `tracert` | Path analysis |
| Adapter Inventory | `Get-NetAdapter` | NIC/link/MAC inventory |
| DHCP/IP Config | `ipconfig /all` | Addressing/DHCP/DNS |
| Route Table | `route print` | Local routing |
| ARP Cache | `arp -a` | Neighbor resolution |
| Netstat | `netstat -ano` | Socket/process visibility |
| DNS Lookup | Python resolver | Name resolution |
| HTTP Probe | Python HTTPS/HTTP | Application reachability |
| TLS Probe | Python SSL | Certificate/TLS validation |
| TCP Scanner | Python sockets | Authorized service discovery |
| Subnet Calculator | Python `ipaddress` | Address planning |
| VLSM Planner | Python `ipaddress` | Address allocation |
| Evidence Export | Native command output | Ticket/change documentation |

## Work + School edition

This edition is organized around **cases and workflows** rather than a flat command menu:

1. Create/open a case.
2. Select the incident workflow.
3. Run only targeted diagnostics relevant to that workflow.
4. Store structured evidence and findings in the case JSON.
5. Present confidence and a recommended next step.
6. Do not silently perform repairs.
7. Re-run verification after an approved action.
8. Export the case for school labs, tickets, or work documentation.

Suitable for both live technician work and networking coursework/labs.

## Validation / self-test

The source edition includes a deterministic regression suite and a CLI self-test entry point. From the project directory:

```bat
python src\main.py --self-test
```

The test suite covers PowerShell/CIM normalization, gateway handling, DNS parsing, HTTP fallback behavior, TLS input validation, TCP scan bounds, subnet calculations, VLSM allocation, case persistence, and menu reachability. Windows-native command modules are smoke-tested with mocked command responses in CI/source testing; live Windows behavior still requires a Windows workstation.

## Professional limitations

This is a workstation-side network troubleshooting toolkit. It is **not** a replacement for:
- enterprise NMS platforms
- packet capture/analysis suites
- vendor-specific switch/router CLIs
- SNMP/NETCONF/RESTCONF management systems
- configuration backup systems
- SIEM/log aggregation
- NAC/AAA systems

Those can be added as optional integrations without making the core portable toolkit depend on them.

---

## Build / release validation

The repository ships the Windows build script. `build_exe.bat` validates the source and runs the self-test before invoking PyInstaller, so a stale/broken source tree is rejected before an EXE is produced.

## Getting the EXE

**Option 1 — Download the pre-built EXE**
Grab the latest `Network-Engineer-Toolkit.exe` from the [Releases](../../releases) page. Copy it to your USB drive. No Python required on the target PC.

**Option 2 — Build it yourself**
A Windows machine with Python 3.11+ is required (PyInstaller must run in the Windows environment).

```bat
git clone https://github.com/YOUR-USERNAME/network-engineer-toolkit.git
cd network-engineer-toolkit
build_exe.bat
```

Then copy `dist\Network-Engineer-Toolkit.exe` to your USB drive.

## Running from source (no build)

```bash
python -m src.main
```

## Project structure

```
network_toolkit_v2/
├── src/
│   └── main.py            # entry point + core logic
├── docs/
│   ├── SAFETY.md            # authorized-use and scanning safety notes
│   ├── TOOL-MATRIX.md        # tool-by-tool evidence source reference
│   ├── WORKFLOW.md            # case/workflow model
│   └── WINDOWS-NETWORK-PARSING.md
├── tests/
├── build_exe.bat            # Windows EXE builder
├── run.bat                    # quick launcher
└── VERSION.txt
```

See [docs/](docs/) for detailed design notes on the workflow model, tool matrix, and Windows network-output parsing.

## Contributing

Forks and pull requests are welcome. This project is licensed under the GPLv3 — if you distribute a modified version, your version must also be released as open source under GPLv3. See [LICENSE](LICENSE) for full terms.

Ways to contribute:
- Add new diagnostic or evidence-collection tools
- Improve Windows command output parsing
- Extend the case/workflow model

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE) for the full text.
