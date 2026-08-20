# Tool Matrix

| Tool | Evidence source | Network engineer use |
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
