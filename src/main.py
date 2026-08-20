
from __future__ import annotations

import concurrent.futures
import datetime as dt
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path


APP_NAME = "Network Engineer Toolkit"
VERSION = "1.0.0"
BASE_DIR = Path(__file__).resolve().parents[1]
SESSION_DIR = BASE_DIR / "sessions"
REPORT_DIR = BASE_DIR / "reports"
SESSION_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)


# ---------------------------------------------------------------------------
# Terminal / presentation
# ---------------------------------------------------------------------------

def term_width():
    try:
        return max(90, min(150, shutil.get_terminal_size((110, 30)).columns))
    except Exception:
        return 110


def clear():
    os.system("cls" if os.name == "nt" else "clear")


def rule(ch="="):
    print(ch * term_width())


def title(text, subtitle=None):
    print()
    rule("=")
    if subtitle:
        print(f"  {text}  |  {subtitle}")
    else:
        print(f"  {text}")
    rule("=")


def wrap_cell(value, width):
    import textwrap
    value = "" if value is None else str(value).replace("\r", " ").replace("\n", " ")
    return textwrap.wrap(
        value, width=max(8, width), break_long_words=True,
        break_on_hyphens=False
    ) or [""]


def table(headers, rows, widths=None):
    headers = [str(x) for x in headers]
    rows = [[("" if x is None else str(x)) for x in row] for row in rows]
    n = len(headers)
    if not n:
        return
    available = term_width() - (3*n + 1)

    if widths is None:
        natural = []
        for i in range(n):
            vals = [headers[i]] + [r[i] if i < len(r) else "" for r in rows]
            natural.append(max(len(v) for v in vals))
        if sum(natural) <= available:
            widths = natural
        else:
            mins = []
            for h in headers:
                hu = h.upper()
                mins.append(10 if hu in ("STATUS", "ID", "PORT", "PROTO", "TYPE") else 18)
            if sum(mins) > available:
                mins = [max(8, available // n)] * n
            extra = max(0, available - sum(mins))
            need = [max(0, a-b) for a,b in zip(natural, mins)]
            total = sum(need) or 1
            widths = [m + int(extra*x/total) for m,x in zip(mins, need)]

    widths = [max(8, int(w)) for w in widths]

    def line(c="-"):
        return "+" + "+".join(c*(w+2) for w in widths) + "+"

    print(line("="))
    print("| " + " | ".join(headers[i][:widths[i]].ljust(widths[i]) for i in range(n)) + " |")
    print(line("="))

    for row in rows:
        cells = [wrap_cell(row[i] if i < len(row) else "", widths[i]) for i in range(n)]
        height = max(len(c) for c in cells)
        for j in range(height):
            rendered = []
            for i, cell in enumerate(cells):
                rendered.append((cell[j] if j < len(cell) else "").ljust(widths[i]))
            print("| " + " | ".join(rendered) + " |")
    print(line("-"))


def pause():
    input("\n  Press ENTER to continue...")


def run_cmd(args, timeout=30):
    try:
        p = subprocess.run(
            args, capture_output=True, text=True, errors="replace",
            timeout=timeout, shell=False
        )
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout}s"
    except Exception as e:
        return 1, "", str(e)


def ps(command, timeout=30):
    return run_cmd(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command], timeout)


def is_windows():
    return os.name == "nt"


def admin():
    if not is_windows():
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore
    except Exception:
        return False


def hostname():
    return socket.gethostname()


# ---------------------------------------------------------------------------
# Evidence helpers
# ---------------------------------------------------------------------------

def result(status, check, value, next_step=""):
    return {
        "status": status,
        "check": check,
        "result": value,
        "next_step": next_step,
    }


def diagnostic(title_text, records, findings=None):
    # Compact header: preserve the important machine context without
    # consuming several terminal lines.
    print()
    rule("=")
    print(f"  {title_text}  |  {hostname()}  |  {platform.system()} {platform.release()}")
    rule("=")
    table(["STATUS", "CHECK", "RESULT", "NEXT STEP"],
          [[r["status"], r["check"], r["result"], r.get("next_step","")] for r in records])
    findings = findings or []
    print("\n  TECHNICIAN FINDINGS")
    if not findings:
        print("  No findings were generated.")
    else:
        table(["STATUS", "FINDING", "CONFIDENCE", "EVIDENCE", "RECOMMENDATION"],
              [[f["status"], f["finding"], f["confidence"], f["evidence"], f["recommendation"]] for f in findings])
    return records, findings


# ---------------------------------------------------------------------------
# Core network evidence
# ---------------------------------------------------------------------------

def network_interfaces():
    """Return compact, normalized adapter/IP/default-route evidence.

    Windows PowerShell/CIM output can contain rich MSFT_NetRoute objects.
    Never expose those objects directly to the renderer.  We normalize only
    the fields the technician needs.
    """
    rows = []

    # Prefer Get-NetIPConfiguration because it directly exposes IPv4 gateway,
    # but request JSON so parsing is deterministic.
    ps = (
        "Get-NetIPConfiguration | "
        "Select-Object InterfaceAlias,InterfaceIndex,IPv4Address,IPv6Address,IPv4DefaultGateway,DNSServer | "
        "ConvertTo-Json -Depth 5 -Compress"
    )
    rc, out, err = run_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], 15)

    if rc == 0 and out.strip():
        try:
            data = json.loads(out)
            if isinstance(data, dict):
                data = [data]
            for item in data:
                if not isinstance(item, dict):
                    continue

                def compact_addr(v):
                    if isinstance(v, str):
                        return v
                    if isinstance(v, dict):
                        # IPAddress is the useful scalar property from
                        # MSFT_NetIPAddress.
                        for k in ("IPAddress", "Address"):
                            if v.get(k):
                                return str(v[k])
                    if isinstance(v, list):
                        vals = [compact_addr(x) for x in v]
                        return [x for x in vals if x]
                    return v

                def extract_gateway(v):
                    vals = []
                    if isinstance(v, str):
                        vals.append(v)
                    elif isinstance(v, dict):
                        # Get-NetIPConfiguration normally serializes
                        # IPv4DefaultGateway with NextHop.
                        for key in ("NextHop", "IPAddress", "Address"):
                            if v.get(key):
                                vals.append(str(v[key]))
                        if not vals:
                            for k, val in v.items():
                                if str(k).lower() == "nexthop" and val:
                                    vals.append(str(val))
                    elif isinstance(v, list):
                        for x in v:
                            vals.extend(extract_gateway(x))
                    return list(dict.fromkeys(
                        x for x in vals
                        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", x)
                        and x != "0.0.0.0"
                        and all(0 <= int(o) <= 255 for o in x.split("."))
                    ))

                ipv4 = compact_addr(item.get("IPv4Address"))
                ipv6 = compact_addr(item.get("IPv6Address"))
                gw = extract_gateway(item.get("IPv4DefaultGateway"))
                dns = compact_addr(item.get("DNSServer"))

                rows.append({
                    "InterfaceAlias": str(item.get("InterfaceAlias") or "Unknown"),
                    "InterfaceIndex": item.get("InterfaceIndex"),
                    "IPv4Address": ipv4,
                    "IPv6Address": ipv6,
                    "IPv4DefaultGateway": gw,
                    "DNSServer": dns,
                })
        except Exception:
            rows = []

    # Fallback: parse route print only for a compact default gateway.
    # This prevents a PowerShell/CIM object from ever reaching the UI.
    if not rows:
        rc, out, err = run_cmd(["route", "print", "-4"], 10)
        gateway = None
        if rc == 0:
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    candidate = parts[2]
                    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", candidate) and candidate != "0.0.0.0":
                        gateway = candidate
                        break
        rows.append({
            "InterfaceAlias": "System routing table",
            "InterfaceIndex": None,
            "IPv4Address": [],
            "IPv6Address": [],
            "IPv4DefaultGateway": [gateway] if gateway else [],
            "DNSServer": [],
        })

    return rows

def cmd_ipconfig():
    return run_cmd(["ipconfig", "/all"], 20)


def diagnose_network():
    rec = []
    findings = []
    interfaces = network_interfaces()
    if interfaces:
        active = [x for x in interfaces if x.get("IPv4Address") or x.get("IPv6Address")]
        rec.append(result("OK", "IP Configuration", f"{len(active)} interface(s) with IP configuration"))
    else:
        rec.append(result("UNKNOWN", "IP Configuration", "Windows interface inventory could not be collected",
                          "Run ipconfig /all and check adapter/WMI health"))
        findings.append({"status":"UNKNOWN","finding":"Interface inventory unavailable","confidence":"LOW",
                         "evidence":"Get-NetIPConfiguration returned no usable data.",
                         "recommendation":"Run ipconfig /all and inspect the affected adapter."})

    # Gateway
    gateways = []
    for x in interfaces:
        gw = x.get("IPv4DefaultGateway")
        if gw:
            gateways.append(str(gw))
    if gateways:
        rec.append(result("OK", "Default Gateway", ", ".join(gateways)))
        # Try first gateway.
        m = re.search(r"(\d+\.\d+\.\d+\.\d+)", gateways[0])
        if m:
            rc, out, err = run_cmd(["ping", "-n", "2", m.group(1)], 10)
            if rc == 0:
                rec.append(result("OK", "Gateway Reachability", f"{m.group(1)} responded"))
            else:
                rec.append(result("FAIL", "Gateway Reachability", f"{m.group(1)} did not respond",
                                  "Check local VLAN, ARP, cable/Wi-Fi and gateway availability"))
                findings.append({"status":"FAIL","finding":"Default gateway unreachable","confidence":"HIGH",
                                 "evidence":out or err,"recommendation":"Check local link, VLAN, ARP and gateway status."})
    else:
        rec.append(result("UNKNOWN", "Default Gateway", "No default gateway reported",
                          "Check DHCP/static IP configuration"))
        findings.append({"status":"UNKNOWN","finding":"No default gateway","confidence":"MEDIUM",
                         "evidence":"No IPv4 default gateway was returned.",
                         "recommendation":"Verify DHCP lease or static route configuration."})

    # DNS
    rc, out, err = run_cmd(["nslookup", "example.com"], 10)
    if rc == 0 and out:
        rec.append(result("OK", "DNS Resolution", "example.com resolved"))
    else:
        rec.append(result("FAIL", "DNS Resolution", "example.com could not be resolved",
                          "Check DNS server configuration and reachability"))
        findings.append({"status":"FAIL","finding":"DNS resolution failed","confidence":"HIGH",
                         "evidence":err or out,"recommendation":"Check DNS servers, routing and firewall policy."})

    # Internet
    try:
        start=time.perf_counter()
        with urllib.request.urlopen("https://www.msftconnecttest.com/connecttest.txt", timeout=8) as r:
            body=r.read(200).decode("utf-8","ignore")
        elapsed=(time.perf_counter()-start)*1000
        if r.status == 200:
            rec.append(result("OK", "Internet Reachability", f"HTTP {r.status}; {elapsed:.0f} ms"))
        else:
            rec.append(result("WARN", "Internet Reachability", f"HTTP {r.status}",
                              "Check captive portal/proxy/upstream connectivity"))
    except Exception as e:
        rec.append(result("FAIL", "Internet Reachability", str(e),
                          "Check gateway, DNS, proxy, firewall and upstream connection"))
        findings.append({"status":"FAIL","finding":"Internet reachability failed","confidence":"HIGH",
                         "evidence":str(e),"recommendation":"Check gateway, DNS, proxy, firewall and upstream WAN."})

    if not findings and rec:
        findings.append({"status":"OK","finding":"Selected network checks passed","confidence":"HIGH",
                         "evidence":"Required live checks returned successful results.",
                         "recommendation":"If the user still reports an issue, continue with Wi-Fi, DNS, route or application-specific checks."})
    diagnostic("NETWORK / INTERNET", rec, findings)
    pause()
    return rec, findings


def diagnose_wifi():
    rc, out, err = run_cmd(["netsh", "wlan", "show", "interfaces"], 15)
    rec=[]; findings=[]
    if rc != 0 or not out:
        rec.append(result("UNKNOWN","Wi-Fi Interface","Windows WLAN information unavailable",
                          "Run on a system with WLAN service/adapter support"))
        findings.append({"status":"UNKNOWN","finding":"Wi-Fi state cannot be determined","confidence":"LOW",
                         "evidence":err or "netsh returned no WLAN data",
                         "recommendation":"Verify WLAN AutoConfig service and adapter presence."})
    else:
        state=re.search(r"^\s*State\s*:\s*(.+)$",out,re.M|re.I)
        ssid=re.search(r"^\s*SSID\s*:\s*(.+)$",out,re.M|re.I)
        signal=re.search(r"^\s*Signal\s*:\s*(.+)$",out,re.M|re.I)
        statev=state.group(1).strip() if state else "Unknown"
        ssidv=ssid.group(1).strip() if ssid else "Unknown"
        sigv=signal.group(1).strip() if signal else "Unknown"
        status="OK" if statev.lower()=="connected" else "WARN"
        rec.append(result(status,"Wi-Fi Connection",f"{statev}; SSID: {ssidv}; Signal: {sigv}",
                          "Check adapter, AP, authentication and RF conditions" if status!="OK" else ""))
        if status!="OK":
            findings.append({"status":"WARN","finding":"Wi-Fi is not connected","confidence":"HIGH",
                             "evidence":f"State={statev}; SSID={ssidv}; Signal={sigv}",
                             "recommendation":"Check adapter state, credentials, AP association and signal quality."})
        else:
            findings.append({"status":"OK","finding":"Wi-Fi association is established","confidence":"HIGH",
                             "evidence":f"SSID={ssidv}; Signal={sigv}",
                             "recommendation":"If application connectivity fails, continue with DNS, route and proxy checks."})
    diagnostic("WI-FI",rec,findings)
    pause()
    return rec, findings


def show_routes():
    title("ROUTING TABLE")
    rc,out,err=run_cmd(["route","print"],20)
    if rc==0:
        print(out)
    else:
        print(err or "Unable to retrieve route table.")
    pause()


def show_arp():
    title("ARP CACHE")
    rc,out,err=run_cmd(["arp","-a"],20)
    print(out if out else err)
    pause()


def show_netstat():
    title("TCP / UDP CONNECTIONS")
    rc,out,err=run_cmd(["netstat","-ano"],30)
    if rc==0:
        # Convert common netstat lines to a table while retaining all fields.
        rows=[]
        for line in out.splitlines():
            m=re.match(r"\s*(TCP|UDP)\s+(\S+)\s+(\S+)(?:\s+(\S+))?\s*(\d+)?\s*$",line)
            if m:
                rows.append([m.group(1),m.group(2),m.group(3),m.group(4) or "",m.group(5) or ""])
        if rows:
            table(["PROTO","LOCAL","REMOTE","STATE","PID"],rows)
        else:
            print(out)
    else:
        print(err)
    pause()


# ---------------------------------------------------------------------------
# DNS / HTTP / TLS
# ---------------------------------------------------------------------------

def dns_lookup():
    host=input("  Hostname/IP: ").strip()
    if not host: return
    title("DNS LOOKUP",host)
    rows=[]
    try:
        infos=socket.getaddrinfo(host,None)
        seen=set()
        for x in infos:
            ip=x[4][0]
            if ip not in seen:
                rows.append(["A/AAAA",ip,socket.AF_INET6 if ":" in ip else socket.AF_INET])
                seen.add(ip)
        table(["TYPE","ADDRESS","FAMILY"],rows)
    except Exception as e:
        table(["STATUS","QUERY","RESULT"],[["FAIL",host,str(e)]])
    pause()


def http_probe():
    raw=input("  URL (https://...): ").strip()
    if not raw: return
    if "://" not in raw: raw="https://"+raw
    u=urllib.parse.urlparse(raw)
    title("HTTP / HTTPS PROBE",raw)
    rows=[]
    try:
        req=urllib.request.Request(raw,method="HEAD",headers={"User-Agent":"NetworkEngineerToolkit/1.0"})
        start=time.perf_counter()
        with urllib.request.urlopen(req,timeout=12) as r:
            elapsed=(time.perf_counter()-start)*1000
            rows.append(["HTTP",r.status,r.reason,f"{elapsed:.0f} ms"])
            for k in ["Server","Content-Type","Location","Strict-Transport-Security","X-Frame-Options"]:
                if r.headers.get(k):
                    rows.append([k,r.headers.get(k),"",""])
        table(["HEADER","VALUE","TYPE","DETAIL"],rows)
    except Exception as e:
        table(["STATUS","TARGET","RESULT"],[["FAIL",raw,str(e)]])
    pause()


def tls_probe():
    host=input("  TLS hostname: ").strip()
    port=input("  Port [443]: ").strip() or "443"
    try: port=int(port)
    except ValueError: print("  Invalid port."); pause(); return
    title("TLS CERTIFICATE PROBE",f"{host}:{port}")
    try:
        ctx=ssl.create_default_context()
        start=time.perf_counter()
        with socket.create_connection((host,port),timeout=10) as sock:
            with ctx.wrap_socket(sock,server_hostname=host) as ss:
                cert=ss.getpeercert()
                elapsed=(time.perf_counter()-start)*1000
                rows=[
                    ["Protocol",ss.version()],
                    ["Cipher",str(ss.cipher())],
                    ["Round Trip",f"{elapsed:.0f} ms"],
                    ["Subject",str(cert.get("subject",""))],
                    ["Issuer",str(cert.get("issuer",""))],
                    ["Valid From",str(cert.get("notBefore",""))],
                    ["Valid Until",str(cert.get("notAfter",""))],
                ]
                print_kv(rows)
    except Exception as e:
        table(["STATUS","TARGET","RESULT"],[["FAIL",f"{host}:{port}",str(e)]])
    pause()


def print_kv(rows):
    table(["FIELD","VALUE"],rows)


# ---------------------------------------------------------------------------
# Discovery / scanning
# ---------------------------------------------------------------------------

COMMON_PORTS = {
    20:"FTP-DATA",21:"FTP",22:"SSH",23:"TELNET",25:"SMTP",53:"DNS",67:"DHCP",
    68:"DHCP",69:"TFTP",80:"HTTP",88:"KERBEROS",110:"POP3",123:"NTP",135:"MSRPC",
    137:"NETBIOS-NS",138:"NETBIOS-DGM",139:"NETBIOS-SSN",143:"IMAP",161:"SNMP",
    389:"LDAP",443:"HTTPS",445:"SMB",465:"SMTPS",514:"SYSLOG",587:"SMTP-SUBMISSION",
    636:"LDAPS",993:"IMAPS",995:"POP3S",1433:"MSSQL",1521:"ORACLE",2049:"NFS",
    2375:"DOCKER",3306:"MYSQL",3389:"RDP",5060:"SIP",5432:"POSTGRES",5900:"VNC",
    5985:"WINRM-HTTP",5986:"WINRM-HTTPS",6379:"REDIS",8080:"HTTP-ALT",8443:"HTTPS-ALT",
}

def tcp_connect(host,port,timeout=0.7):
    try:
        with socket.create_connection((str(host),port),timeout=timeout):
            return True
    except Exception:
        return False


def scan_target(host, ports):
    openp=[]
    for p in ports:
        if tcp_connect(host,p):
            openp.append(p)
    return host,openp


def network_scan():
    target=input("  CIDR or host (example 192.168.1.0/24): ").strip()
    if not target: return
    try:
        net=ipaddress.ip_network(target,strict=False)
        hosts=list(net.hosts())
        if len(hosts)>1024:
            print("  Refusing scan larger than 1024 hosts. Narrow the CIDR.")
            pause(); return
    except ValueError:
        try:
            socket.gethostbyname(target)
            hosts=[target]
        except Exception as e:
            print(f"  Invalid target: {e}"); pause(); return

    ports_text=input("  Ports [22,53,80,443,445,3389,5985,8080]: ").strip()
    ports=[]
    for token in (ports_text or "22,53,80,443,445,3389,5985,8080").split(","):
        try:
            p=int(token.strip())
            if 1<=p<=65535: ports.append(p)
        except ValueError: pass
    if not ports:
        print("  No valid ports."); pause(); return

    title("NETWORK DISCOVERY SCAN",f"Target: {target} | Hosts: {len(hosts)} | Ports: {len(ports)}")
    print("  Scanning with conservative TCP connect checks...\n")
    rows=[]
    start=time.perf_counter()
    workers=min(32,max(4,len(hosts)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futures=[ex.submit(scan_target,h,ports) for h in hosts]
        for fut in concurrent.futures.as_completed(futures):
            h,openp=fut.result()
            if openp:
                rows.append(["UP",h,", ".join(f"{p}/{COMMON_PORTS.get(p,'TCP')}" for p in openp)])
    rows.sort(key=lambda x: ipaddress.ip_address(x[1]) if re.match(r"^\d+\.",x[1]) else x[1])
    table(["STATUS","HOST","OPEN TCP PORTS"],rows or [["INFO","-","No requested TCP ports responded"]])
    print(f"\n  Completed in {time.perf_counter()-start:.1f}s.")
    pause()


# ---------------------------------------------------------------------------
# Ping / path diagnostics
# ---------------------------------------------------------------------------

def ping_monitor():
    target=input("  Host/IP: ").strip()
    count=input("  Count [10]: ").strip() or "10"
    try: count=max(1,min(100,int(count)))
    except ValueError: count=10
    title("PING MONITOR",f"{target} | {count} probes")
    rows=[]; ok=0; times=[]
    for i in range(count):
        rc,out,err=run_cmd(["ping","-n","1","-w","1500",target],5)
        m=re.search(r"time[=<]\s*(\d+)\s*ms",out,re.I)
        if rc==0:
            ok+=1
            ms=int(m.group(1)) if m else None
            if ms is not None: times.append(ms)
            rows.append([i+1,"OK",f"{ms} ms" if ms is not None else "Reply"])
        else:
            rows.append([i+1,"TIMEOUT",err or "No reply"])
    table(["SEQ","STATUS","LATENCY"],rows)
    loss=(count-ok)/count*100
    avg=(sum(times)/len(times)) if times else None
    print_kv([["Packets",count],["Replies",ok],["Loss",f"{loss:.1f}%"],
              ["Average RTT",f"{avg:.1f} ms" if avg is not None else "N/A"]])
    pause()


def traceroute():
    target=input("  Host/IP: ").strip()
    title("TRACEROUTE",target)
    rc,out,err=run_cmd(["tracert","-d","-h","30",target],60)
    print(out if out else err)
    pause()


# ---------------------------------------------------------------------------
# Windows network configuration / wireless / adapter details
# ---------------------------------------------------------------------------

def adapter_details():
    title("NETWORK ADAPTER INVENTORY")
    code,out,err=ps(
        "Get-NetAdapter | Select-Object Name,InterfaceDescription,Status,LinkSpeed,MacAddress,"
        "ifIndex | ConvertTo-Json -Depth 3"
    )
    rows=[]
    if code==0 and out:
        try:
            data=json.loads(out)
            if not isinstance(data,list): data=[data]
            for x in data:
                rows.append([x.get("ifIndex",""),x.get("Name",""),x.get("Status",""),
                             x.get("LinkSpeed",""),x.get("MacAddress",""),x.get("InterfaceDescription","")])
        except Exception:
            pass
    if rows:
        table(["ID","NAME","STATUS","LINK","MAC","DESCRIPTION"],rows)
    else:
        print(out or err or "No adapter data available.")
    pause()


def dhcp_info():
    title("DHCP / IP CONFIGURATION")
    rc,out,err=cmd_ipconfig()
    print(out if out else err)
    pause()


def wifi_driver():
    title("WI-FI ADAPTER / DRIVER")
    rc,out,err=run_cmd(["netsh","wlan","show","drivers"],30)
    print(out if out else err)
    pause()


# ---------------------------------------------------------------------------
# Subnet / VLSM tools
# ---------------------------------------------------------------------------

def subnet_calculator():
    raw=input("  Network/CIDR (example 10.10.20.0/24): ").strip()
    try:
        net=ipaddress.ip_network(raw,strict=False)
        rows=[
            ["Network",net.network_address],
            ["Netmask",net.netmask],
            ["Prefix",f"/{net.prefixlen}"],
            ["Broadcast",net.broadcast_address],
            ["Total Addresses",net.num_addresses],
            ["Usable Hosts",max(0,net.num_addresses-2) if net.version==4 else net.num_addresses],
            ["First Host",list(net.hosts())[0] if net.num_addresses>2 and net.version==4 else "N/A"],
            ["Last Host",list(net.hosts())[-1] if net.num_addresses>2 and net.version==4 else "N/A"],
        ]
        title("SUBNET CALCULATOR",str(net))
        print_kv(rows)
    except Exception as e:
        print(f"  Invalid network: {e}")
    pause()


def vlsm_planner():
    raw=input("  Base network (example 10.10.0.0/24): ").strip()
    req=input("  Host requirements, comma-separated (example 100,50,20,10): ").strip()
    try:
        base=ipaddress.ip_network(raw,strict=False)
        demands=sorted([int(x.strip()) for x in req.split(",") if x.strip()],reverse=True)
        allocations=[]
        cursor=int(base.network_address)
        end=int(base.broadcast_address)
        for hosts in demands:
            needed=hosts+2 if base.version==4 else hosts
            bits=32-(needed-1).bit_length()
            prefix=max(base.prefixlen,bits)
            size=2**(32-prefix)
            net=ipaddress.ip_network((cursor,prefix),strict=False)
            if int(net.broadcast_address)>end:
                raise ValueError(f"Base network cannot satisfy {hosts} hosts")
            allocations.append([hosts,str(net),str(net.network_address),str(net.broadcast_address),
                                max(0,net.num_addresses-2)])
            cursor=int(net.broadcast_address)+1
        title("VLSM PLANNER",f"Base: {base}")
        table(["HOSTS","SUBNET","NETWORK","BROADCAST","USABLE"],allocations)
    except Exception as e:
        print(f"  VLSM error: {e}")
    pause()


# ---------------------------------------------------------------------------
# Reports / evidence
# ---------------------------------------------------------------------------

def system_snapshot():
    rows=[]
    rows.append(["Computer",hostname()])
    rows.append(["OS",platform.platform()])
    rows.append(["Architecture",platform.machine()])
    rows.append(["Python",platform.python_version()])
    rc,out,err=run_cmd(["ipconfig","/all"],20)
    rows.append(["ipconfig", "Collected" if rc==0 else "Unavailable"])
    rc2,out2,err2=run_cmd(["route","print"],20)
    rows.append(["Route table", "Collected" if rc2==0 else "Unavailable"])
    return rows


def save_text_report():
    title("EXPORT NETWORK EVIDENCE")
    name=input("  Report name [network-report]: ").strip() or "network-report"
    path=REPORT_DIR/(re.sub(r"[^A-Za-z0-9._-]","_",name)+".txt")
    chunks=[]
    chunks.append(f"{APP_NAME} {VERSION}")
    chunks.append(f"Timestamp: {dt.datetime.now().isoformat(timespec='seconds')}")
    chunks.append(f"Computer: {hostname()}")
    chunks.append(f"OS: {platform.platform()}")
    chunks.append("\n=== SYSTEM ===\n")
    chunks.append("\n".join(f"{k}: {v}" for k,v in system_snapshot()))
    for cmd in (["ipconfig","/all"],["route","print"],["arp","-a"],["netstat","-ano"]):
        rc,out,err=run_cmd(cmd,30)
        chunks.append(f"\n=== {' '.join(cmd).upper()} ===\n")
        chunks.append(out or err)
    path.write_text("\n".join(chunks),encoding="utf-8")
    print(f"\n  [OK] Report saved: {path}")
    pause()


def session_list():
    title("SAVED REPORTS / SESSIONS")
    files=sorted(REPORT_DIR.glob("*"),key=lambda p:p.stat().st_mtime,reverse=True)
    rows=[]
    for p in files[:50]:
        rows.append([p.name, p.stat().st_size, dt.datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M")])
    table(["FILE","BYTES","MODIFIED"],rows or [["-","-","No reports yet"]])
    pause()


# ---------------------------------------------------------------------------
# Case / workflow engine
# ---------------------------------------------------------------------------

CASE_DIR = BASE_DIR / "sessions"
CASE_DIR.mkdir(exist_ok=True)

def new_case():
    """Create a small portable case record and return its path."""
    title("NEW NETWORK CASE")
    case_id = dt.datetime.now().strftime("CASE-%Y%m%d-%H%M%S")
    issue = input("  Issue / ticket summary: ").strip() or "Unspecified network issue"
    tech = input("  Technician: ").strip() or os.environ.get("USERNAME","Unknown")
    case = {
        "case_id": case_id,
        "created": dt.datetime.now().isoformat(timespec="seconds"),
        "technician": tech,
        "computer": hostname(),
        "os": platform.platform(),
        "issue": issue,
        "status": "OPEN",
        "findings": [],
        "evidence": [],
        "actions": [],
        "verification": []
    }
    path = CASE_DIR / f"{case_id}.json"
    path.write_text(json.dumps(case, indent=2), encoding="utf-8")
    print(f"\n  [OK] Case created: {case_id}")
    print(f"  Saved locally: {path}")
    pause()
    return path

def load_case_files():
    return sorted(CASE_DIR.glob("CASE-*.json"), key=lambda p:p.stat().st_mtime, reverse=True)

def open_case():
    files = load_case_files()
    if not files:
        print("\n  No saved cases.")
        pause()
        return None
    rows=[]
    for p in files[:30]:
        try:
            c=json.loads(p.read_text(encoding="utf-8"))
            rows.append([c.get("case_id",""),c.get("status",""),c.get("issue",""),c.get("computer","")])
        except Exception:
            rows.append([p.stem,"ERROR","Unreadable case",p.name])
    title("SAVED CASES")
    table(["CASE","STATUS","ISSUE","COMPUTER"],rows)
    cid=input("\n  Case ID (blank to cancel): ").strip()
    if not cid: return None
    path=CASE_DIR/f"{cid}.json"
    if not path.exists():
        print("  Case not found."); pause(); return None
    return path

def add_case_event(path, kind, payload):
    try:
        c=json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return
    c.setdefault(kind, []).append({
        "timestamp":dt.datetime.now().isoformat(timespec="seconds"),
        **payload
    })
    path.write_text(json.dumps(c, indent=2), encoding="utf-8")

def run_workflow(case_path, name, runner):
    """Run only the checks relevant to the selected network workflow."""
    if not case_path:
        case_path = new_case()
        if not case_path: return
    title(f"WORKFLOW - {name}")
    print("  Collecting targeted evidence. No repair is performed automatically.\n")
    started=time.perf_counter()
    try:
        records, findings = runner()
    except Exception as e:
        records, findings = ([result("ERROR","Workflow",str(e),"Review the error and retry")],
                             [{"status":"ERROR","finding":"Workflow execution failed","confidence":"HIGH",
                               "evidence":str(e),"recommendation":"Review the error and rerun the workflow."}])
    elapsed=time.perf_counter()-started
    for r in records:
        add_case_event(case_path,"evidence",r)
    for f in findings:
        add_case_event(case_path,"findings",f)
    add_case_event(case_path,"verification",{"status":"DIAGNOSTIC_COMPLETE","workflow":name})
    print(f"\n  Completed in {elapsed:.1f}s.")
    pause()

def workflow_no_internet():
    """Targeted, evidence-based no-internet workflow."""
    records = []
    findings = []

    interfaces = network_interfaces()
    active = 0
    gateways = []
    for x in interfaces:
        ipv4 = x.get("IPv4Address")
        ipv6 = x.get("IPv6Address")
        if ipv4 or ipv6:
            active += 1
        gws = x.get("IPv4DefaultGateway") or []
        if isinstance(gws, str):
            gws = [gws]
        for g in gws:
            if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", str(g)) and g != "0.0.0.0":
                if all(0 <= int(o) <= 255 for o in str(g).split(".")):
                    gateways.append(str(g))
    gateways = list(dict.fromkeys(gateways))

    records.append(result(
        "OK" if active else "WARN",
        "IP Configuration",
        f"{active} interface(s) with IP configuration" if active else "No active IP configuration detected",
        "" if active else "Check adapter state, DHCP or static addressing"
    ))

    if gateways:
        g = gateways[0]
        rc, out, err = run_cmd(["ping", "-n", "2", "-w", "1200", g], 8)
        records.append(result(
            "OK" if rc == 0 else "FAIL",
            "Default Gateway",
            f"{g} reachable" if rc == 0 else f"{g} unreachable",
            "" if rc == 0 else "Check local link, VLAN, ARP, Wi-Fi/cable and gateway availability"
        ))
    else:
        records.append(result(
            "WARN",
            "Default Gateway",
            "No valid IPv4 default gateway detected",
            "Check DHCP/static configuration and routing table"
        ))

    rc, out, err = run_cmd(["nslookup", "example.com"], 10)
    dns_ok = rc == 0 and bool(re.search(r"Address:\s+\d", out or "", re.I))
    records.append(result(
        "OK" if dns_ok else "FAIL",
        "DNS Resolution",
        "example.com resolved" if dns_ok else "DNS resolution failed",
        "" if dns_ok else "Check configured DNS servers and DNS reachability"
    ))

    # Use a direct HTTP connectivity endpoint. TLS/certificate validation is
    # intentionally tested separately by the HTTPS/TLS workflow.
    try:
        req = urllib.request.Request(
            "http://www.msftconnecttest.com/connecttest.txt",
            headers={"User-Agent": "NetworkEngineerToolkit/1.0"}
        )
        with urllib.request.urlopen(req, timeout=8) as r:
            records.append(result("OK", "Internet Reachability", f"HTTP {r.status}", ""))
    except Exception as e:
        records.append(result(
            "UNKNOWN",
            "Internet Reachability",
            f"HTTP connectivity probe inconclusive: {e}",
            "Run HTTP/HTTPS and TLS diagnostics; check proxy/firewall if required"
        ))

    failed = [r for r in records if r["status"] == "FAIL"]
    warnings = [r for r in records if r["status"] in ("WARN", "UNKNOWN")]

    for r in failed:
        findings.append({
            "status": "FAIL",
            "finding": r["check"] + " failed",
            "confidence": "HIGH",
            "evidence": r["result"],
            "recommendation": r["next_step"]
        })

    for r in warnings:
        findings.append({
            "status": "UNKNOWN" if r["status"] == "UNKNOWN" else "WARN",
            "finding": r["check"] + (" is inconclusive" if r["status"] == "UNKNOWN" else " needs attention"),
            "confidence": "MEDIUM",
            "evidence": r["result"],
            "recommendation": r["next_step"]
        })

    if not failed and not warnings:
        findings.append({
            "status": "OK",
            "finding": "Basic network connectivity checks passed",
            "confidence": "HIGH",
            "evidence": "IP configuration, gateway, DNS and Internet checks completed successfully.",
            "recommendation": "If the reported problem remains, test the affected application or destination."
        })

    return records, findings

def workflow_dns():
    records=[]; findings=[]
    host=input("  Destination hostname [example.com]: ").strip() or "example.com"
    try:
        infos=socket.getaddrinfo(host,443)
        addrs=sorted({x[4][0] for x in infos})
        records.append(result("OK","DNS Resolution",f"{len(addrs)} address(es): {', '.join(addrs)}",
                               "Continue with TCP/HTTPS if application still fails"))
    except Exception as e:
        records.append(result("FAIL","DNS Resolution",str(e),"Check configured DNS servers and network path"))
        findings.append({"status":"FAIL","finding":"Hostname resolution failed","confidence":"HIGH",
                         "evidence":str(e),"recommendation":"Check DNS server configuration, reachability and search suffixes."})
    if not findings:
        findings.append({"status":"OK","finding":"DNS resolution succeeded","confidence":"HIGH",
                         "evidence":"System resolver returned addresses.",
                         "recommendation":"If the application remains unavailable, test TCP/HTTPS connectivity next."})
    return records,findings

def workflow_wifi():
    rc,out,err=run_cmd(["netsh","wlan","show","interfaces"],15)
    records=[]; findings=[]
    state=re.search(r"^\s*State\s*:\s*(.+)$",out,re.M|re.I)
    ssid=re.search(r"^\s*SSID\s*:\s*(.+)$",out,re.M|re.I)
    signal=re.search(r"^\s*Signal\s*:\s*(.+)$",out,re.M|re.I)
    st=state.group(1).strip() if state else "Unavailable"
    sd=ssid.group(1).strip() if ssid else "Unknown"
    sg=signal.group(1).strip() if signal else "Unknown"
    ok=(rc==0 and st.lower()=="connected")
    records.append(result("OK" if ok else "FAIL","Wi-Fi Association",
                          f"State={st}; SSID={sd}; Signal={sg}",
                          "Check adapter/AP/authentication/RF if not connected"))
    if ok:
        findings.append({"status":"OK","finding":"Wi-Fi association is established","confidence":"HIGH",
                         "evidence":f"SSID={sd}; Signal={sg}","recommendation":"If connectivity fails, continue with gateway/DNS tests."})
    else:
        findings.append({"status":"FAIL","finding":"Wi-Fi is not associated","confidence":"HIGH",
                         "evidence":out or err,"recommendation":"Check WLAN adapter, credentials, AP association and RF conditions."})
    return records,findings

def workflow_website():
    records=[]; findings=[]
    raw=input("  URL [https://example.com]: ").strip() or "https://example.com"
    if "://" not in raw: raw="https://"+raw
    try:
        start=time.perf_counter()
        req=urllib.request.Request(raw,method="HEAD",headers={"User-Agent":"NetworkEngineerToolkit/1.0"})
        with urllib.request.urlopen(req,timeout=12) as r:
            ms=(time.perf_counter()-start)*1000
            records.append(result("OK" if r.status<400 else "FAIL","HTTPS Response",
                                  f"HTTP {r.status} {r.reason}; {ms:.0f} ms",
                                  "Check proxy/TLS/DNS/path if response is unsuccessful"))
    except Exception as e:
        records.append(result("FAIL","HTTPS Response",str(e),
                              "Check DNS, TCP 443, proxy, TLS and destination availability"))
    if records[0]["status"]=="OK":
        findings.append({"status":"OK","finding":"Target website responded","confidence":"HIGH",
                         "evidence":records[0]["result"],"recommendation":"If the browser still fails, compare proxy/browser configuration."})
    else:
        findings.append({"status":"FAIL","finding":"Target website did not respond successfully","confidence":"HIGH",
                         "evidence":records[0]["result"],"recommendation":records[0]["next_step"]})
    return records,findings

def workflow_menu():
    case_path=None
    while True:
        clear()
        title("NETWORK WORKFLOWS","Case-based, targeted diagnostics")
        print("""
  CASE
    [1] New Case
    [2] Open Saved Case

  COMMON NETWORK INCIDENTS
    [3] No Internet / Connectivity
    [4] DNS Problem
    [5] Wi-Fi Problem
    [6] Website / HTTPS Problem

  [0] Back
""")
        c=input("  Select: ").strip()
        if c=="0": return
        if c=="1":
            case_path=new_case()
        elif c=="2":
            case_path=open_case()
        elif c=="3":
            run_workflow(case_path,"NO INTERNET / CONNECTIVITY",workflow_no_internet)
        elif c=="4":
            run_workflow(case_path,"DNS PROBLEM",workflow_dns)
        elif c=="5":
            run_workflow(case_path,"WI-FI PROBLEM",workflow_wifi)
        elif c=="6":
            run_workflow(case_path,"WEBSITE / HTTPS PROBLEM",workflow_website)
        else:
            print("  Invalid selection."); time.sleep(.5)

def case_report():
    path=open_case()
    if not path: return
    c=json.loads(path.read_text(encoding="utf-8"))
    title("CASE REPORT",c.get("case_id",""))
    print_kv([
        ["Issue",c.get("issue","")],["Technician",c.get("technician","")],
        ["Computer",c.get("computer","")],["Status",c.get("status","")],
        ["Created",c.get("created","")],
    ])
    print("\n  FINDINGS")
    table(["STATUS","FINDING","CONFIDENCE","EVIDENCE","RECOMMENDATION"],
          [[x.get("status"),x.get("finding"),x.get("confidence"),x.get("evidence"),x.get("recommendation")]
           for x in c.get("findings",[])])
    export=input("\n  Export HTML report? [y/N]: ").strip().lower()=="y"
    if export:
        out=REPORT_DIR/(c.get("case_id","case")+".html")
        def esc(v):
            import html
            return html.escape(str(v))
        rows=""
        for x in c.get("findings",[]):
            rows += "<tr>"+"".join(f"<td>{esc(x.get(k,''))}</td>" for k in ("status","finding","confidence","evidence","recommendation"))+"</tr>"
        html_doc=f"""<!doctype html><html><head><meta charset="utf-8"><title>{esc(c.get('case_id'))}</title>
        <style>body{{font-family:Segoe UI,Arial;margin:32px;color:#222}}table{{border-collapse:collapse;width:100%}}
        th,td{{border:1px solid #bbb;padding:8px;vertical-align:top}}th{{background:#eee;text-align:left}}
        h1{{margin-bottom:4px}}</style></head><body><h1>Network Engineer Toolkit</h1>
        <p><b>Case:</b> {esc(c.get('case_id'))}<br><b>Issue:</b> {esc(c.get('issue'))}<br>
        <b>Computer:</b> {esc(c.get('computer'))}<br><b>Technician:</b> {esc(c.get('technician'))}</p>
        <h2>Findings</h2><table><tr><th>Status</th><th>Finding</th><th>Confidence</th><th>Evidence</th><th>Recommendation</th></tr>{rows}</table>
        </body></html>"""
        out.write_text(html_doc,encoding="utf-8")
        print(f"\n  [OK] HTML report: {out}")
    pause()


# ---------------------------------------------------------------------------
# Menu
# ---------------------------------------------------------------------------

def network_menu():
    actions = {
        "1": workflow_menu, "2": diagnose_network, "3": diagnose_wifi,
        "4": ping_monitor, "5": traceroute, "6": adapter_details,
        "7": dhcp_info, "8": show_routes, "9": show_arp, "10": show_netstat,
        "11": dns_lookup, "12": http_probe, "13": tls_probe,
        "14": network_scan, "15": subnet_calculator, "16": vlsm_planner,
        "17": save_text_report, "18": case_report
    }
    while True:
        clear()
        print("+" + "="*70 + "+")
        print("|  NETWORK ENGINEER TOOLKIT  |  WORK + SCHOOL".ljust(71) + "|")
        print("|  Case-based diagnostics • evidence • safe troubleshooting".ljust(71) + "|")
        print("+" + "-"*70 + "+")
        print()
        print("  WORKFLOW")
        print("  [ 1] Network Incident Workflow")
        print()
        print("  QUICK DIAGNOSTICS")
        print("  [ 2] Network / Internet     [ 3] Wi-Fi Diagnostic")
        print("  [ 4] Ping Monitor           [ 5] Traceroute")
        print()
        print("  VISIBILITY")
        print("  [ 6] Adapter Inventory      [ 7] IP / DHCP")
        print("  [ 8] Routing Table          [ 9] ARP Cache")
        print("  [10] TCP / UDP              [11] DNS Lookup")
        print("  [12] HTTP / HTTPS           [13] TLS Certificate")
        print()
        print("  ENGINEERING")
        print("  [14] TCP Network Scan       [15] Subnet Calculator")
        print("  [16] VLSM Planner")
        print()
        print("  REPORTING")
        print("  [17] Export Network Evidence [18] Case Report")
        print()
        print("  [ 0] Exit")
        print()
        c=input("  Select: ").strip()
        if c=="0": return 0
        fn=actions.get(c)
        if fn:
            try: fn()
            except KeyboardInterrupt:
                print("\n  Cancelled."); pause()
            except Exception as e:
                print(f"\n  [ERROR] {e}"); pause()
        else:
            print("  Invalid selection."); time.sleep(.5)

def main(argv=None):
    if argv is None: argv=sys.argv[1:]
    if "--version" in argv:
        print(f"{APP_NAME} {VERSION}")
        return 0
    if os.name != "nt":
        print("WARNING: This toolkit is designed for Windows networking workstations.")
    return network_menu()


if __name__=="__main__":
    raise SystemExit(main())
