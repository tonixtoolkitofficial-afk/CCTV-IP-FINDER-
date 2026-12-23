#!/usr/bin/env python3
"""
Wi-Fi & Target IP Security Scanner - touch-friendly Textual UI (single file).

Termux setup (once):
    pkg install python nmap
    pip install textual python-nmap
    pip install psutil        # optional, only improves interface/netmask detection

Run:
    python wifi_nmap_inventory.py

Only scan networks and devices you own or are authorised to test.
"""
import base64
import contextlib
import io
import ipaddress
import json
import shutil
import socket
import subprocess
import sys
import zlib
from datetime import datetime
from typing import Optional

try:
    import nmap
except ImportError:
    print("Missing python-nmap. Install with: pip install python-nmap")
    sys.exit(1)

try:
    from textual.app import App, ComposeResult
    from textual.containers import Grid, Horizontal, VerticalScroll
    from textual.screen import Screen
    from textual.widget import Widget
    from textual.widgets import Button, Footer, Input, RichLog, Static
    from rich import box
    from rich.console import Group
    from rich.panel import Panel
    from rich.rule import Rule
    from rich.table import Table
    from rich.text import Text
    from textual import work
except ImportError:
    print("Missing textual. Install with: pip install textual")
    sys.exit(1)

try:
    import psutil
except ImportError:
    psutil = None


# =====================================================================
#  CORE SCAN LOGIC (same as original tool)
# =====================================================================
def auto_detect_network():
    """Automatically detect active local IPv4 address, netmask, and CIDR subnet."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
    except Exception:
        local_ip = "192.168.1.10"
    finally:
        s.close()

    netmask = "255.255.255.0"
    iface_name = "Default Interface"

    if psutil:
        try:  # psutil can be blocked on newer Android versions
            for iface, addrs in psutil.net_if_addrs().items():
                for addr in addrs:
                    if addr.family == socket.AF_INET and addr.address == local_ip:
                        iface_name = iface
                        if addr.netmask:
                            netmask = addr.netmask
                        break
        except Exception:
            pass

    network = ipaddress.IPv4Network(f"{local_ip}/{netmask}", strict=False)
    return {
        "local_ip": local_ip,
        "netmask": netmask,
        "subnet": str(network),
        "interface": iface_name,
    }


def classify_device(ip: str, hostname: str, open_ports: list, services_text: str) -> str:
    """Classify discovered device into probable category based on ports, banners & hostname."""
    ports_set = set(open_ports)
    text = f"{hostname} {services_text}".lower()

    camera_keywords = ["rtsp", "hikvision", "dahua", "camera", "ipcam", "nvr", "dvr", "onvif", "mjpeg"]
    if (ports_set & {554, 8554, 37777, 34567}) or any(k in text for k in camera_keywords):
        return "CCTV / IP Camera"
    if (80 in ports_set or 8000 in ports_set) and any(k in text for k in ["cam", "stream", "video"]):
        return "CCTV / IP Camera"

    router_keywords = ["router", "gateway", "mikrotik", "tp-link", "asus", "netgear", "openwrt", "ubnt"]
    if ip.endswith(".1") and (53 in ports_set or 80 in ports_set or 443 in ports_set):
        return "Router / Gateway"
    if any(k in text for k in router_keywords):
        return "Router / Gateway"

    pc_ports = {445, 3389, 135, 139, 5985, 5986}
    pc_keywords = ["microsoft", "windows", "ubuntu", "debian", "macbook", "desktop", "laptop", "workstation", "smb"]
    if (ports_set & pc_ports) or any(k in text for k in pc_keywords):
        return "Laptop / PC"

    mobile_iot_ports = {62078, 5353, 7000, 7100, 5555, 8080, 8443}
    mobile_keywords = ["android", "iphone", "ipad", "pixel", "galaxy", "oneplus", "mobile", "phone"]
    if any(k in text for k in mobile_keywords) or (ports_set & mobile_iot_ports):
        return "Mobile / Smart Device"
    if len(open_ports) == 0:
        return "Mobile / Smart Device (Stealth / No Open TCP Ports)"

    return "Other / Network Device"


def run_nmap_scan(target: str, ports: str, mode: str = "standard"):
    scanner = nmap.PortScanner()

    if mode == "fast":
        base_flags = "-sS -n -T4 --min-rate 300 --max-retries 1 --host-timeout 15s --open"
        fallback_flags = "-sT -n -T4 --min-rate 300 --max-retries 1 --host-timeout 15s --open"
    elif mode == "deep":
        base_flags = "-sS -sV -O --osscan-guess --script=http-title,rtsp-methods -T4 --open"
        fallback_flags = "-sT -sV --script=http-title,rtsp-methods -T4 --open"
    elif mode == "cctv_audit":
        base_flags = "-sS -sV --script=http-title,http-auth,rtsp-methods,vuln -T4 --open"
        fallback_flags = "-sT -sV --script=http-title,http-auth,rtsp-methods,vuln -T4 --open"
    else:
        base_flags = "-sS -sV -T4 --open"
        fallback_flags = "-sT -sV -T4 --open"

    print(f"\n[*] Mode  : {mode.upper()}")
    print(f"[*] Target: {target}")
    print(f"[*] Ports : {ports}")
    print("[*] Scanning... Please wait.\n")

    try:
        scanner.scan(hosts=target, ports=ports, arguments=base_flags)
    except nmap.PortScannerError:
        print("[!] Running in non-root fallback mode (-sT). Run as Admin/sudo for MAC & OS detection.")
        scanner.scan(hosts=target, ports=ports, arguments=fallback_flags)

    return scanner


def parse_and_display_network(scanner, my_ip: str):
    categorized = {
        "Router / Gateway": [],
        "CCTV / IP Camera": [],
        "Laptop / PC": [],
        "Mobile / Smart Device": [],
        "Mobile / Smart Device (Stealth / No Open TCP Ports)": [],
        "Other / Network Device": [],
    }

    hosts = sorted(scanner.all_hosts(), key=lambda x: tuple(map(int, x.split("."))))
    if not hosts:
        print("[!] No active hosts responded.")
        return categorized

    for host in hosts:
        host_data = scanner[host]
        hostname = host_data.hostname() or "Unknown"
        mac_addr = host_data.get("addresses", {}).get("mac", "N/A")
        vendor = host_data.get("vendor", {}).get(mac_addr, "") if mac_addr != "N/A" else ""

        open_ports = []
        service_details = []

        for proto in host_data.all_protocols():
            for port, pdata in sorted(host_data[proto].items()):
                if pdata.get("state") == "open":
                    open_ports.append(port)
                    svc = pdata.get("name", "")
                    prod = pdata.get("product", "")
                    ver = pdata.get("version", "")
                    service_details.append(f"{port}/{proto} ({svc} {prod} {ver})".strip())

        meta = f"{hostname} {vendor} {' '.join(service_details)}"
        category = classify_device(host, hostname, open_ports, meta)

        entry = {
            "ip": host,
            "is_self": host == my_ip,
            "hostname": hostname,
            "mac": mac_addr,
            "vendor": vendor or "Unknown",
            "open_ports": open_ports,
            "services": service_details,
        }
        categorized[category].append(entry)

    print("=" * 60)
    print(f"WIFI NETWORK SCAN REPORT - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    for category, devices in categorized.items():
        print(f"\n### {category} ({len(devices)}) ###")
        if not devices:
            print("  - None")
            continue
        for d in devices:
            self_tag = " [THIS DEVICE]" if d["is_self"] else ""
            ports_str = ", ".join(map(str, d["open_ports"])) if d["open_ports"] else "None"
            print(f"  - IP: {d['ip']}{self_tag} | Host: {d['hostname']} | MAC: {d['mac']} ({d['vendor']})")
            print(f"    Open Ports: {ports_str}")
            if d["services"]:
                print(f"    Services:   {'; '.join(d['services'])}")

    return categorized


def parse_and_display_single_ip(scanner, target_ip: str, title: str = "SINGLE IP SCAN REPORT"):
    if target_ip not in scanner.all_hosts():
        print(f"[!] Host {target_ip} appears offline or is blocking probes.")
        return {}

    host_data = scanner[target_ip]
    hostname = host_data.hostname() or "Unknown"
    mac_addr = host_data.get("addresses", {}).get("mac", "N/A")
    vendor = host_data.get("vendor", {}).get(mac_addr, "Unknown") if mac_addr != "N/A" else "Unknown"

    os_matches = host_data.get("osmatch", [])
    os_guess = f"{os_matches[0]['name']} ({os_matches[0]['accuracy']}%)" if os_matches else "Unknown (Run with sudo/Admin)"

    open_ports = []
    services = []
    risk_notes = []

    for proto in host_data.all_protocols():
        for port, pdata in sorted(host_data[proto].items()):
            if pdata.get("state") == "open":
                open_ports.append(port)
                script_out = pdata.get("script", {})
                svc_name = pdata.get("name", "")
                prod = pdata.get("product", "")
                ver = pdata.get("version", "")

                if port in (23, 554, 8554, 37777, 34567):
                    risk_notes.append(f"Port {port}/{proto} ({svc_name or 'camera/stream'}) is exposed on LAN.")
                if port == 80:
                    risk_notes.append("Unencrypted HTTP (port 80) active; verify HTTPS/strong login.")

                services.append({
                    "port": f"{port}/{proto}",
                    "service": svc_name,
                    "product": prod,
                    "version": ver,
                    "scripts": script_out,
                })

    meta = f"{hostname} {vendor} {os_guess} " + " ".join(
        f"{s['service']} {s['product']}" for s in services
    )
    category = classify_device(target_ip, hostname, open_ports, meta)

    print("=" * 60)
    print(f"{title}: {target_ip}")
    print("=" * 60)
    print(f"  Probable Type : {category}")
    print(f"  Hostname      : {hostname}")
    print(f"  MAC / Vendor  : {mac_addr} ({vendor})")
    print(f"  OS Detection  : {os_guess}")
    print(f"  Open Ports    : {', '.join(map(str, open_ports)) if open_ports else 'None'}")
    print("-" * 60)

    for s in services:
        print(f"  [{s['port']}] {s['service']} | {s['product']} {s['version']}".strip())
        for s_name, s_val in s["scripts"].items():
            clean_val = " ".join(str(s_val).split())
            print(f"      -> {s_name}: {clean_val}")

    if risk_notes:
        print("-" * 60)
        print("  Security Observations (Check & Harden):")
        for note in risk_notes:
            print(f"    * {note}")

    return {
        "ip": target_ip,
        "category": category,
        "hostname": hostname,
        "mac": mac_addr,
        "vendor": vendor,
        "os_guess": os_guess,
        "services": services,
        "risk_notes": risk_notes,
    }


# =====================================================================
#  RESULT CARDS (premium look for scan results)
# =====================================================================
CATEGORY_STYLE = {
    "CCTV / IP Camera": ("📹", "CCTV / IP Cameras", "#ff5c6c"),
    "Router / Gateway": ("📡", "Router / Gateway", "#ffc857"),
    "Laptop / PC": ("💻", "Laptops / PCs", "#4cc9f0"),
    "Mobile / Smart Device": ("📱", "Mobile / Smart Devices", "#3ddc84"),
    "Mobile / Smart Device (Stealth / No Open TCP Ports)": ("📱", "Silent Devices (no open ports)", "#9aa5b1"),
    "Other / Network Device": ("🔌", "Other Devices", "#b892ff"),
}
MUTED = "#8b949e"


def _clean(value) -> str:
    """Network banners are untrusted: drop control characters and extra spaces."""
    printable = "".join(c if c.isprintable() else " " for c in str(value))
    return " ".join(printable.split()).replace(" )", ")")


def _chips(ports: list, color: str) -> Text:
    text = Text()
    if not ports:
        return Text("none", style=MUTED)
    for port in ports:
        text.append(f"\u00a0{port}\u00a0", style=f"bold #0b0b0b on {color}")
        text.append(" ")
    return text


def _fields(rows: list) -> Table:
    grid = Table.grid(padding=(0, 1))
    grid.add_column(style=MUTED, no_wrap=True)
    grid.add_column(overflow="fold")
    for label, value in rows:
        grid.add_row(label, value if isinstance(value, Text) else Text(_clean(value)))
    return grid


def _header(title: str, subtitle: str) -> Panel:
    body = Text(justify="center")
    body.append(title + "\n", style="bold #ffffff")
    body.append(subtitle, style=MUTED)
    return Panel(body, box=box.DOUBLE, border_style="#14ff14")


def network_cards(report: dict, title: str, target: str) -> list:
    now = datetime.now().strftime("%d %b %Y, %H:%M")
    out = [_header(title, f"{target}  \u2022  {now}")]
    total = sum(len(v) for v in report.values())
    if not total:
        out.append(Panel(Text("No active hosts responded."), box=box.ROUNDED, border_style="#ffc857"))
        return out

    summary = Table(box=box.SIMPLE_HEAD, expand=True, header_style="bold")
    summary.add_column("Device type")
    summary.add_column("Count", justify="right", width=5)
    for key, (icon, label, color) in CATEGORY_STYLE.items():
        count = len(report.get(key, []))
        style = f"bold {color}" if count else MUTED
        summary.add_row(Text(f"{icon} {label}", style=style), Text(str(count), style=style))
    summary.add_section()
    summary.add_row(Text("Total", style="bold"), Text(str(total), style="bold"))
    out.append(summary)

    for key, (icon, label, color) in CATEGORY_STYLE.items():
        devices = report.get(key, [])
        if not devices:
            continue
        out.append(Rule(Text(f"{icon} {label} ({len(devices)})", style=f"bold {color}"), style=color))
        for d in devices:
            rows = [("Host", d["hostname"]), ("MAC", d["mac"]), ("Vendor", d["vendor"]),
                    ("Ports", _chips(d["open_ports"], color))]
            if d["services"]:
                rows.append(("Services", Text("\n".join(_clean(x) for x in d["services"]))))
            heading = Text(_clean(d["ip"]), style=f"bold {color}")
            if d["is_self"]:
                heading.append("  \u25cf THIS DEVICE", style="bold #14ff14")
            out.append(Panel(_fields(rows), title=heading, title_align="left",
                             box=box.ROUNDED, border_style=color))
    return out


def host_cards(report: dict, title: str, target: str) -> list:
    now = datetime.now().strftime("%d %b %Y, %H:%M")
    out = [_header(title, f"{target}  \u2022  {now}")]
    if not report:
        out.append(Panel(Text("Host appears offline or is blocking probes."),
                         box=box.ROUNDED, border_style="#ffc857"))
        return out

    icon, _, color = CATEGORY_STYLE[report["category"]]
    rows = [("Type", Text(f"{icon} {report['category']}", style=f"bold {color}")),
            ("Hostname", report["hostname"]), ("MAC", report["mac"]),
            ("Vendor", report["vendor"]), ("OS", report["os_guess"])]
    out.append(Panel(_fields(rows), title=Text("Device", style="bold"), title_align="left",
                     box=box.ROUNDED, border_style=color))

    if report["services"]:
        table = Table(box=box.ROUNDED, expand=True, header_style="bold #14ff14", border_style=MUTED)
        table.add_column("Port", no_wrap=True, style="bold")
        table.add_column("Service", overflow="fold")
        table.add_column("Product / Version", overflow="fold")
        for svc in report["services"]:
            table.add_row(Text(svc["port"]), Text(_clean(svc["service"]) or "-"),
                          Text(_clean(f"{svc['product']} {svc['version']}") or "-"))
        out.append(table)
        for svc in report["services"]:
            if svc["scripts"]:
                details = _fields([(_clean(k), _clean(v)) for k, v in svc["scripts"].items()])
                out.append(Panel(details, title=Text(f"Details: {svc['port']}"), title_align="left",
                                 box=box.ROUNDED, border_style=MUTED))
    else:
        out.append(Panel(Text("No open ports found."), box=box.ROUNDED, border_style=MUTED))

    if report["risk_notes"]:
        notes = Text("\n".join(f"\u25b2 {_clean(n)}" for n in report["risk_notes"]))
        out.append(Panel(notes, title=Text("Check & Harden", style="bold #ffc857"),
                         title_align="left", box=box.HEAVY, border_style="#ffc857"))
    return out


def notice_lines(printed: str) -> Text:
    """Keep the warnings and the 'saved to' messages from the scan output."""
    text = Text()
    for line in printed.splitlines():
        line = line.strip()
        if line.startswith("[+]"):
            text.append("\u2714 " + line[3:].strip() + "\n", style="#3ddc84")
        elif line.startswith("[!]") and "No active hosts" not in line and "appears offline" not in line:
            text.append("\u26a0 " + line[3:].strip() + "\n", style="#ffc857")
    return text


# =====================================================================
#  PORT SETS
# =====================================================================
FAST_PORTS = "22,53,80,135,139,443,445,554,3389,5353,5555,8000,8080,8443,8554,37777"
WIFI_PORTS = "21,22,23,53,80,135,139,443,445,554,3389,5353,5555,5985,7000,8000,8080,8443,8554,9000,34567,37777,62078"
DEEP_PORTS = "1-1024,3306,3389,5353,5555,5900,5985,7000,8000,8080,8443,8554,9000,34567,37777,62078"
CCTV_PORTS = "80,443,554,8000,8080,8443,8554,9000,34567,37777"


# =====================================================================
#  TOUCH-FRIENDLY TEXTUAL UI
# =====================================================================
# =====================================================================
#  HOME PAGE LOGO (CCTV FINDER, stored inside this file - no image needed)
# =====================================================================
LOGO_W, LOGO_H = 240, 144
LOGO_DATA = (
    "c-pOfNtPo?Y-}~dC;AlY|MyzxB)W^1x}c7wmGlHNgOeVS$*k&rVs}+#GMQw+9ge|ZK>W{t|Ih#XumAt=|M?&P@^Amz"
    "{^ZeX@1y5#e~;dCD!JBLT21y;&OO<`spg6=?MXcBHMLj!8m~#El%68~*pF(A_zin~${Fw3do6r~P|BRs{tfmozn}Jz"
    "ct>0T-Y)YOtG$7JXV2JQ_C9IwZF(-eo@y`Y)xN3OF4lf2+ST<Id+RYb{Hnc4v=2|XhR(O0dWVh+v^TIfENR%q^fE_p"
    "xZY-;3z2g&De*FU%hXKFjvw;(@D~=N;u@j}o>RmpRTG?_W4|=)lgjz+<7t1UU2RNQlN#|^_NPKbyq$f1v9Ee*E-yaY"
    "7RausmQ-*d37fzr=^eihQMp#demP;`sx7Gff{8XdgsymH87YKh&n5gl1{Stb)`S<EU?rRUCAG|t%?0~y@7$WbEk4j*"
    "W~*ZIVvn=!G1dXQVH=sp@#zs}&~Dpj;#W-&>=524V=e8np#c!K^gOUB__WNehF}GIV*f<@MY~*FQ^M6?-zj#ACKW_0"
    "k$)FFiN$_mx$6^OpZ0otMD3ETue8HHrcn1<;$BMQOtA`=#davhr2qJ7!&DdV7Q$bj9>)m$U=!GWDN=i}c9E;8Zz}i1"
    "HmAByVhs|uq%>Q1J7U~pC|sj@cWiRa4TrMVVd79IiH3uB9=EHQ*_Od}i7I3JM%^?WqY6Vun(cAp=TcOBj$K*Qqf+de"
    "r-^!b=WSzeADGV`?6<gbwr&+?jK?oEh?keBRA|$#<cAq5)p>2$)Mjguq14z~Xq-J??kjxSCfq*$uNez9)ZWqFtz(z*"
    "MdZeHo_IUU(jI&i&$KB7zQsPpSV}z4vdLvKK5=5h5qNOJMd+i<XNYx_j0KJ~GcZH=5Hp;E!pUZtW)~Wr*6q~|FSZ5A"
    "E-$Xs{%@4mRPQ@^xxbfVRivr3%nf$Rbe7AN@XozqYZGLwP@0}&F|(7g9=5qS38l2>dv9@2VVle%Py4!=t)2l|yo>yN"
    "!p>K$84eQ8FitStg{_0+#UJ~~)}eCH*MjwhZKVyPsj0jyy9)S{S}uaU<-J%=7%2#a#WL;5Jgl_3*j}6_6R&H>;iGJg"
    "O^qv55?|#IMtw_bvOeXDLa6qH2@YozCO&G@0DF4Iz(=%yX$g3K;R@gcV5u@Z1hx`xi@VbJzrD!L9S^M?yGECabI~sz"
    ";Vtho$T8AOnpZKeTA|d9J}yINXg3r8p+&KmBsvkUL=E8#_8TUz8Ninq!3<KN401t#X=%+$J>iOrEydd9<Ba>o@nAq8"
    "YE`9$hI&ztsk9~2ePo(AdTg4JyuRgAMM9YqC^5X{ZDq<6x~;_lYR%ppQd7jn$b;g^-0KTpf@p7YglFjyaxZa%*+cs%"
    "`?x1hEJbryWD79tD)6sfewY^QzKZ*dLz4zJ%67ECaG0%x%9;AYMOVcY^qOus?F2CJ$<U6>V`u-4I_f6xX;*5I5f+d-"
    "3uj9+Wb*PH^ZaJX+i5_#f^yDy;X&0kjXcB4HkhNC!TdlCcauy-FEC&xGxnQ`cl>%k;%RG<Xr^hZM$u<gnifSf$rYO4"
    "S;WDZK%1OsvTSLv|E3;h1;$NYXhLMzkY#!C3ow3+457n~i)G80^?5kaTA?f}AI#h@^$fOOl}_n+`=hnL>zVQl9YIG7"
    "4?H$`9}iRTNOu5pj8hBClo_fP#hQth6xR#0!mz>YxpdUjlTNrZ1Ywj?HhG7MgL9JTdaFDT7LxB&>4o8*xV)J^RU}P|"
    "Xp3Q@a!*|p>>N(*aAiGofDi0C_H(TQWwk&1*1kkOPTS!M4dz}c)__P1DX6-TSU$1g*g~u-pWL(DROOzS(-?D;7ls`+"
    "K|(-<7|0{0<LjFVZ1%EykjXWOipeWNb~DQ*LZ_Eeo~hWWJ$z$N*r!>Z_T}V>b|0)|c>MbCc$|TmLt=ISKZ9K?&{@Pp"
    "9U*o}esnAS2QFKi4i8xwl4n}jxyxHzOa^iGr(hi+D<Yi4SOz|q@5y(q%9$8PGR837ed+QOmgwx#U&<CjwzvWEnwHx7"
    "m~rlmJdUdx-yRlX7y3~IuK3_W>*7|6HW=p@wiR2DvCFi!%ygiM%;M-%c6pzH=cH6U==Bl;nWi0X%!i8WaHQN!q+lbk"
    "yY`qCB)M5O?^;}XJHh5}`2tuq%4?Q!GF7l|e-IXrFfG-i7pR`bRQe~{D(tqjIdMa1U1gvcZqOES<B_#p<h7V+BrX+n"
    "1A2?NEg?U)FYR4pugGkf07b@+4C;}fn7kQ>&@J<UP-?m=o8Pl+02gSl$cQH^J<XUu>GAapN2*+A+KV)86lkAaXVK9@"
    "o>mp!`XwRqqO;7Nw3@tmZuY9VrL*XiahM-qI_?TbOy3NH#e|OsBJ%BQZB3VDb(U!=<w-kb!A55+n94ADBjtTUUQ1hk"
    ")MLp?jXncS25lrgrCp7kXGGUX*yyfsz?exYZdS|zak9eFj6Le%oiCgT$CcVynP1u>*?$F|%TWeuhRm{UR>z)3zzvzf"
    "m2KPUyK7oXU8ZOqL6RA|!E}-GTA+bb`|HmhkCSH+a+HSr!LF(+y4KMxv@Y~qMadfFHQWZL(Y}ndGq}pv{vMvp>VVh>"
    "Sl(^vC1vi}6U#(XR#%!7m2p9v8L#QMnlhX8hr*2lln06tM;{gxcLuG;?@z7otrR-UDD#03whQF34Ph*lxr6kYNEqmO"
    "1SK`)NlNah+D-CSz%&(+3-o>@55T(8`z)`FuqEfWyo3YX1tYq*^Xj&$n%9vhMiy`9-eiryC6Wix$FINnFl}iJ3lKLn"
    "h7R1CBEN_u4Ll0)8UsLjCl8Wfq!TsFt~4NIgg*-fCIRnNhbe*Q_Y9cjgJ2z)|H=XgB&+U=pv`58Yl+7Qa=`|NA#+N="
    "YRvf}qc|RqKTzby`o~^unt-UI1Ij=E4H2+E3^DwKWkOZ3$w@IHGDK`plVT!=g(n7Tg@X}!)tyL)|7NG@gFY*a>#)gD"
    "ucY6D;BcfkR+QJZIS4PYILrL5nNs*Jy8^@Q5D!28_Rc;eFGD^Pa3Cgt+l23-9@FD?Wrc;oeI`zTh>-4-=Ku(R)Uml*"
    "GCa%FWg0`M3}HI1VNHUi7+di5Trk`INdHo_z07wYIlM1YFw^2_Xkh*`=X3K!IOh+Z-%8P-eude*Sr!JBIe9|U6bus6"
    "vF%|h3v3G-o`4S!`z*xB1jER=&=NAm2UJp+`Sq^FiIw@hy*c7EECr8LK<d^G1saxQCVnxi?dK6XgJV0i#~&Tr#~xXQ"
    "<H4+9A}zoHF3QY$k!1y-L0q;nKXza#)7-+?$mGaB3G5Zj$ml3%VLouUF=vG|bip|}wh_6f+~KMyng$#4rr_Yvpf-mm"
    "Y}HUM04MbL+cs+Apg$hrv;~AYBAi2n7OLxsK^5pqndOYC05--{4LKblA!s-Evu9UOITx2%i9Dfpysd>+Zl|K)rKkiX"
    "G8T_a&5tE7?AFmJZ&_)<-;|bC>X5V+nMNjq%z&BW7l1lN8_oI$k1h5e5d<6&)Vanc7zm&_T~}p>n1r+GNP3i#9lG*^"
    "EoYq^%ix+-52In6k+&b7CG<(e2C-^FIQ5%s;8TtO<$oOWOmNm`uF8Kshsi>q3tTY{FRXQeN3BwA=0~L}Q6TccAX~Z$"
    "&ziMY)vZ?NA?~rdL0bqq)?@84f49?K!&pgPgLBMYVVe!nw*zb;^xs$HU$jv$R;SX5<FuLxq(x*<5Exi|RkUG)KpoS6"
    "JIp9Vz&5ekQV~utVG#c1VI_?+Pj>9e-3jSJfjgdW$u&4Sw!9E#0ooB^_bg2*z8zzn-U1~=`t!FV3mIid8({5dpDmw4"
    "Nrj0%L#683x#K)Kh6v*XXeB8?W5~gP6HdsX*5vq2qJ_$pbsz3*G!tPzECRu_w|NO1(<+ETcjjEyDn&q^77bbM`|BS("
    "9z5$jx2Jm}cweF6I*u73hlOiOQdLi^1Z<d2m{7tMsjjrwnFYj5NDr1g7C}K(#m){?lC=WYb1AxtLTMGV;E}lk0MRGa"
    "xtw+pwkc1fzyCmyZC95~R%*=eBrj8-kyKo%^pM5UZwB``)fR}zBp1gKt4g&n;7#rn5f*hhqa=ZY0YMo(!j(5AkWm3M"
    "b0Jial1Cmqz=#%2-cgouw!Fs<ad`Z*z16t|ni&>)2UC3tvqO!L`9YVwkQ*om1I?ZWbHGktxiI981J4Sd+unkhizQ?S"
    "_ZXbvH%sfDW3S9$MOHQHoXdkFn5;{kTOZ*c9$VkrpmQ4~JET1zFRJ3I{vv`dNDz_=KG-ON!*E%O2fcWmbfOt+5SOD^"
    "l~r4S>+XAsz<}mBmQsVbx!$DEsxvCd^s&qNmJC>90d4DX{K?*)^gxI3EQHNigI@ylc+#M>1F%IKD5&Eoa+?rK*{%)P"
    "uGAE6HHEvtV+d13=E!obqA4_<Xoj7L%54D&-bGXXmuW^ADUnrEKuBgHM#*bMR5Q=>cxj>8oLC|CZ*!t`ZV%$}cy(Z~"
    "&E2)=+36097*|yi=vqN74Qvbq9#ZR;8F#F3NToM~Wr~`;B+^(-q^)W!z9ppk1nKhI2gh}GJFPkWIRYA&*Q|5Ubsnm6"
    "TV6O8<a+$*fnJg0;cIi850@6(%XotbA}uHYBtcb~g|Xhf0)lFnpE9jV5welxdV5#3FH_zZ+9O~HxM%fj;dOi+)A1^;"
    "3ZJ&JOWr)GhSX%si)M6$`3E3!nWba4@sgJEy0}LeU1W}`;yo&dRw}mtn=I6-g^z-b<7;vg$p)KKydo~nO=1w9g%vc%"
    "v#U@MiC0CtaR)_DU-?<Z9|pWSjx%NefC_oRPw0r8Epq6gvH1B_;KxH7@Ba4jc*}dZxR!}^cQDx#n^iw#woX%JIytIH"
    "0K9JSTvWRSq_`@aVn>jVL4r%AX)jEmi4-Ub^MEW1WnXc0-AOktuPL#MYv{94Uk1fJRUkB&Y+m;G0ckyQoMD&tEibmx"
    "+^#%?eQnEDWe)&jlb->Kh8?isAvE#@!0`l7yVv*xfv~8}C^Hvg>GWqz@ZqAHo#B?3s9ABEm%b4Igex1v!i?$i@=BAy"
    "8&m96<^+6o?6@OiDO-?nlXl4q=LA(2R1Xwtt~lm_W0R$gU@?qA6ho*Mq9=$eADtcTX+)cu*aOrgGD0c}GG(Ng2sxNf"
    "QVSvkMtO=jgPoc$)lF>WTiz#Q2Fsn6uzr%)1<R1b1AUQ}Vda5y3geu_8JK)u8FH7GX+$DNj>SXl39HnoRujhQ%+nK{"
    "ESwO`F$xGQtJ;3Df?}_=n5!`}<j)XcbSgMDoo>L~+$VXb%lm}9r^F8)5CeOTay2gP{6<<TI^ONDgDvP~p|}jFgUbt|"
    "m;w2N1RkV(NN;ixGc3Cv6OY9bG*O8_6rlZPPVY1b@=+?)8pl7<gkuftOu&2~@C@$<<!uIX*5lWsto_C5ov3>rC@i^B"
    "_e2Sm=ANf}=c}}jBSG9lZXBuD=?6#h9!p+UkQi81+GjZqMxUq&5%3X%jd@K~u$2h~QSE`2fF*%S1y(|Vw(u|%&bVNJ"
    "R+yErj{CM(0c91aaKK)N!nlD_!ct)k@MQ;_#c#3YVP1m~%B~89bQh^*zRLSLzpzw_BRel0Flr?W(Y6EDM>&5i+1G&@"
    "&TzA^!bu8OW3<TF6H2UlXjPfNAiyY9cHh3T;L5T=m$yVKGU74|B&H;xQky;C)EVZ%hJFtw^T%~-9}gKekIEk6Vtg+z"
    "c%ON&3_ny*QcNO3XD3yyiS4O^Os;%R@ftEp{7gTuERT_s2gy{MVjfyx<d}((j8k9o29!h#k6y9=B`<xbNMEM$lJ`WC"
    "HziRDZ)no<0~Exki}nZ%Vc+up+V@wOqzd8+p{Tk&i$aM+Su}{sGzhyXo?)X{s&=DXB(R$MEcRaEqOi)y7jR*S5!60C"
    "zA||y4e^6Vmila7ixdZ@K840Qcy91`9mWl&J7}24E3QNx4ve3djo<edwAmrj9jO<c2>?#4Y9)z28Q>Pygj_`vgPsUs"
    "nMlj5qmY=RnqVOzll+P1Wk#Aqk+Fc;m6yEGyYTEpVWiLJTV5|48bjqR@2|JKYjbIr9pz(8Jx0U=9Hgh6yZ?3AlJWx0"
    "LvBnq7F1c>T2wl1ZyNF{oZ10Y#tMOCrWIzrCKr4T!)Qiw1dQl?Gl3+&4&gJQvR5euXdQh{k_##irg`==gFonFR4PT`"
    "^kB9pbna!P^f=%3LoQKdVfk2I>j=BO0&$x-j%@TGnWVv8GE3q<BakZ0m607I<S<!L<p$hI(11m5BuJ__Qd?jcGGorl"
    "WU)Cd;w|q1c_9xiu+>5z2tFk5<Kbmt@HgxLrwxsKt1`?Nw^F#3@jD>ascb8($ZON*ft^H6DO0U=n90AgODts5icZ7B"
    "UFcn{BGZfFE;1oVDpn-M^x0{8&;$?&0rWFSX9>27#vplHF%*pn91BW?c^#rnP_l^g6!LSP<qTJO-^tKP1kAryy!m)s"
    "BkSw=mHTD!!4oA#7&yl23#fD}ogjxOAC*cDhg*af!1#Lk5nO7?PiVi3k?iEBs#3SJRDfR<YGi`g;UzB?MEuZ#@Z*{H"
    "{auOfgL$&S^b;1Id#XU}T3))#YdSdW6qYwb8s`|SULruybvvB^_XyFGX=8f*VzrRUfC2@KbSaC<0h<jvi>l>hO#n*~"
    "-0syB3;el%ChiEUMnDcUz6nkIE9m`O-pBE49o%CWkYT}asuKz_UzX`sA>I8^R<L183jf)N`4lxZbX8ocIy}S}EW#g?"
    "I09WI38*b75^zeTG*7cticukkB`8w~652!90W5}(&%oqqVuJ<MQooIo6UeVK+V9&WFL_ZH!`s@X8J-=F4+IaF_m}pU"
    "=N4uK#-&agD43Uwbhs6<ZAi?6($aLxFbmIPM1i=e5C@Uss`{v<$ZXuP6)WUFFa>Aqcu1jBc<L0=&jxNVwwEMeF=5R<"
    "Cj}W0w+WL&%`<@Xkk~9@Me^_KPKY%hyFO1jU<pplwu(kX5=ZqOoXY5!oH07wCYH0f5vn)R!ey0NiFlByNmvL0cy)Y}"
    "^|BQ(hEo>Wd~ah39Lf9?$B=OblpAp;jjenT4=+|?s(&EUyQjK^j+e)=%I4DN>9lt$@bHEwk;Bm<1?!6RPFD_!CA|^*"
    "eCVs3S=R{Tm9)YOu8f*E*gC+>fea2Ky&Q{MW(6dxhjP10@a+CkCQ1)dcvT^++<&?ph{aF`oRb|Y4l<fUIR8XmwXASc"
    "M^n~7j<ggp3DGPh=_n^e<Y1Oaq*u`*TYuru3b)0`W2;Pof$N@Nc2;GeCJ22NS;acWR$?!cg9w3y(ZvWRf_v=Sn<pRk"
    "!Dyu#tm@7eJ@~QrA24it>GSlCI8*9D*nPsX4l+*UW1H#>$@`-iLE33;kr9Mxg!jCdi6@D!Fi!?&r<3VHzG4-n3he<A"
    "&3LA{{l!+9igjV1j8ljc9Om(&2_I1OsO`nYAHU$OGy1K}zvr0|)gTmnGkJ~;C!2_4c7FtOtV24wCx$|*duQB1{xijG"
    "%!i>s^gcxSM4D&v$KV=qr6?~V1Qcg-0Nnr>AL*V{QF)QgQsOBM>d8=T6Y+-jd@em-`(~&u$fMTmHnXkN35X`5`W%!m"
    ">(@|W1;iUJ@$>Syg9f@#-T~GQd*H-I^XeIqTAC<E6F9F0CtUnG70wH*sD&%T!fPgTRLNFWwH&V@XKtNfv|y0I;YXM`"
    "o!EuYSx^#udk-AmbJ)2>eb<^78F1Q0M`m*D-LNMOu|td*tTnIffFI*$ife^+cpR5p4T$ng)MxSib6(t0t^_-k5GppL"
    "evB16r9(8`1=)$ZSVevI>L@~XF?;9nI>IamAH-#g;>GC(i>`{-d<c>=0>p%kbUe=XX8_$MJ(poA+?1!kz(3z!+4pyj"
    "*DepmTQJv5ZlRA0KVKb%Q2@Q-D6!1k)v^LdtU&nnYJ;FHP%OjZGb{|YvN<`{<Q2W)U}wtGUFD3BS6c*2)h)(A11XBC"
    "tVOgZkDt`0XD3V57o4*PA+T3V)>P$wz1pB=1;OUDI^rIw)Tf@6rgJWYomyQ~Ww0$3fkg>%>)yLTI!h(<PD#VkXtt;@"
    "qW133up~A}qb&NQs!Efrcw4W`xa>s7qB=ag$G-B)ALLcrC^4)dyv5^3%XK^1vf?q2BgpzEb+;(LXGrF4da9=as$xQ1"
    "yg7pnirQ#e?8urEI;`GgZ{xEwg<#l>9iGR+l#drN7JkJj9@tv@dkB#~Nnt9g;SwN&tHB<>sw;=Xv5vQ!tjG!N(uY)%"
    "bv4C<G|Nfrr(PB*Y-Z%o7DT1DfIhlnG3LU(kO!plF$%Fo@J1qO3uZc@8R7YAFgl;F?Y17tqO!v+2xf25AcwT7aU(n<"
    "d%xMK*jbpiYqGjQWc2aEpIJM6#glcax=<K+7bZoOUIoiWerzFama&#v0SVXfWDAC7)PcBz^#*7{5m?`-)kX1!IJ4*s"
    "V5dep6el}J)~bV3TMQ!`_Gp+v(u695=pUYHX*9=dZmA$gMsH$LgW!M}p}cQ+@^S3`XefTP%Nb4SU@qEAMy6tHsH{X^"
    "+?e1pTxLtWGx%4d7L%r;1X|}G@i^NTM6Xklbjl)oB5Yr^u)2S7P~+Zn^FSB7Nt#IN_iBr!#sLkYz_0=O0wUz~TTX4R"
    ">3A%3@^R_Z@$3i{vy}m_EJw}2v`Lb?HD_LV6F664fT%AbW)@|<s?31HZ+y{$5{oRmlR03mG7|#m=&QHPs)a>p&R+@{"
    "`T{EOt?}LA#ky)Q$B5=<*+U9a6rBV=nnAxgsCjJo^DB^!Oopt<XCU?CMx*;clwc$QV&D;0?sUbd9x<XS0;l;zBG0fi"
    "zMR!<=)IlN#x_AF5Ka#8Myn@5NHaHYqjeNyc(48QwyHI!z?wrV+o8R2a>mK>5}hDI5_Olba{^-EQ1Ji#0gzq(mPi{<"
    "nfz{L>j^*&nqp?U4c#?aOpum5@<fzjokA_MAtD0^%iayzyx%mFH!otE+T@w@C!{!)EmyB*N%dSUiG!C1fn2`(Kw-*_"
    "Tl!QT0(uFSU_vbf4g*$bu(2QAC6O%wc5KNp=1L%oqv>f(XKN8ONd%RLv=#Z1OdbYHWl$PQR2Yk)f`T_;#!;LJK_yEh"
    "#*iM(nF3k;u@o4=qAk$535;DC*8KV0`&<cjyoJSCPIId2!Y&6oQT1kb@}~x<6cceLNT`t$BoboK$-U$33en$4DTTEv"
    "-dWO%xS-xnii{vBJ|yVVlow`ic2VrfN&@#(2VNjaX8P-7rI>IOvD|2XeK#;OeHch5&ha8ASw^VL0h%4LOt8wRH%+*U"
    ";XyIl6&d3I(X!38^A34IMMhf$V5mNv(ug?{rHT{oWJ&ftcF~|~b};qT$;%_nynsE^EorEQnDY$Gnm9;A3X}|kH)4+`"
    "ThC3QP04UU+_P8jz7-Sr12t=y)KAtAq{Nts0mETRP@kv_)9{m<%8I@>OW0ToXqCwt)Ce=N0@$`GLI<9Yb=ApoVRDE4"
    "A;(id4ih6e=)9PwwAPu+LpTp0r$<(e202wVsIZn+C&O3HEt#FFhAoSj%V0e@tHHaV<J*i=rtU6z6A~Yj->kbO&(>Nu"
    "+2Js|QvW%&e-U<~f872tn`0pS6iJ=>ZVNg1GUqx|CV-6Uc}JZ~CGDh{9Spl7IShrv7*IgVYVoB{E}{=wS#mY;sM~5U"
    "ci$dH1uorp81<sG|8QX+RB36sp%N+l^q6V?xrJ19v2^41G}FMQ@f!q~3B!p+$Yj?!h-}+wYAl6uZ#p;X<x(-lP+Njo"
    "D2~ZI_4)Xr0nTDWH8e9R{MeYnp8~A@xpf6K?~Uk!z=}sJ-kv4iRPw7Qp%O^VUJ6W(T(IiT!VC786@H(4kd$z+lh`Ne"
    "P?3aF{Cs@@zW5ZLasKo|v$J;Lzy6-QkO|9vdv@gn4j+5p4o-C;Z;U<$zErKV3v@>@1u07L(JHE<DL;ZWoWE&`BjSW;"
    "!$KxT2A^Mu!)dYOAISUIwIa(c+@BS&%Dk|lT4ef($caKAqb_WI=iC;xhPJ9uf|xA7M%)!y_^v*qz=ONTZ~COn7Uh95"
    "!4Hi`53eiyrlauqDzA+9?O9}R&I+XUDq<lPaZj=*h#E)K7(B28O*K^6I)XT${5x3@_0K=+6QisAgV)}a^?P~0NS0K}"
    "*`BqN1Hu?bbLcc`J_u@>kgF}8H1=MmJBdfA;HIRqfDZA`IMa(<ipL){?Z*F0dDB&1^ex`yH8!%KCURDo#@8rP4kxjY"
    "kyFS+V)t`ry`XT{OXoZQl$i)zw~|F$L(m=ntVuZ_^b3E|5&64SF>~C{{o5eFXx4DkCoF=8zoLG3(6<wl-mc1z;Ec5T"
    "IkINERj&)FeW_?5KpE`Jv%`J0%$MmykBhuUyVzfQsT17f{q6_v*MkSMy%Bep=XZPd0rp5{?UL|}1`B0T2~%N|#rYkn"
    "EPw!QgQ_i6O{-%FZ5ywKQ!(!PRrwy54DBk$h+zkE_Bz47Th{wozx%=a^`xG@e_)bzW-0sIL*A^Z3|Tc#jzvS|o~2;c"
    ">M{ARX^MvrENKE@@m=xa3y65>Req><dBX~EE~kl2G*`oWyc-(EzFPpPl8=BI;mhmI2*i4Gv^28u?v$DTbRU=@XF^IA"
    "kvA`tBu+ytn)F9Ot2aDznK(6%;j$X%&30Yog;=UVj((HZ-s1Aw0JF;U>+*EPBm-pN18W&B8_%IF2G{nRWMcDwl^20R"
    ")buxIfXr(gru3$8K_XSnI90#^er||gL7V$}2;MR9<Z4_F2ay2o=e`ef0!Vs!tzCb1e)8O?)2wi-d-u8!!4aeTQkvzT"
    "oMbrnm%}Nuk8E-7b=AZ_a&b_L&T3$<l`_&tgVT|fmu!y$aua^(Dlc;M*Eqd>S{DX6UDxJRKQT&LV|#CasRSoL<+>iz"
    "%0?i2{l%{x8jCevG~4B~3I|VI##<UlfQY(~I@U=`Q0FKcj(oOfZ{)nri|K8m;Mta6<+W6;Rqs_rmJ?rnS@|mO1N{aJ"
    "S399ej!PgaGgOQ-jk~@+s5i#a@))k;I(UTl>i~QYs5;khnQpnp)43gD0Npu*jTAI^-gn}5VRJthMffW3$?E!0<5LH}"
    "rYk2V03L7G--V6abQv>{_HW04G5d{yN?pdmzPujAjl}k4G@Bk*D>-&kZs-}gMdb`v3i^6@l@ByBP4B3p1>eRbz8|N^"
    "u^3NqjiQEEm(9lwJfJuO2n3*~^ETLtQzMz2n?6Eb`yCs9ME8+O{<6O;dmtCGz0X(EeX;R)t$Ikl8|_IXkn^NSp3Izq"
    "r%6He1u`AiS#mh)W>^en2se4z&7h&T*jHF{A}(oMq6D^AaB(OvEX2UEon&Yag8A_pHCCSwi1DUY1irbd-L#FM;$>#7"
    ";*AF$3ttdXgSeF{OhvIpwt=eko3XYhK`cPuclV1%MvlX@-!~(t%HBk~$aQTF=;x3>05CU%LXFwgxr&18m{-f6SnFdU"
    "<NjXp=DJoT$j2{=c8|aL$H+g814T%dC1|5YX23~6#56`vvx_mwuxPAn`s#j1Rft_#x$4;uB;5Qx+@L1l#}hh0aZNF1"
    "XLSr-@*=|-v*rw_uEW72TX*HV?rkg|<GBnLI0yOms=rUSMW{(lN2HYqb7wUN#W(lM83vUjeIsvF$r+h5CIM$LJlH33"
    "bEmAbSILWs4?f^H4`n3)686_;4|<9w*4QuYB-2gtff3pv8USub{c?U4mQFYkhzu??DX(HU)KB(`#T`u{yvaMD<|Z#d"
    "M&R{!E-QPZudaF^>J_8Ws0#>#2x}%Ek6G{Qb4IU@0J(v@aUR>|Z;2oWR#Zd>eSBlDc#<cwo{}_G1_VBp48ON;vd@Ks"
    "OmFTNAV$~V7IQRtjY0)AFx}lLXN8JjLR>Kx&X*MP4QBlgzjX~OQ!D;uHTKyw*6`x<CG)rPYRpY#XLkbrN}G?NjmY(H"
    "13q70J_|c}Zt@}t^Eu@A!&+0k%S(Rlmt{!B6ZE?~TFr4HeOaCsz9K`GG(w$3W=5D7j#aMO{)K&3xxQ$Qkl=XoF<#c~"
    "xtr*xaQB;zQV4G=zGp{>VdgE7VkO}Domd1TZa-+6pO7^|4Y|Wt<PWuExJh;rvTpYBC`$m%@%HX@P(N816{E~f5^4dO"
    "3tD!JoCGZl`abV?swx`kCNG9wU)}HdeUckk;YC&I4pMc-EX>ABQ-vjb1EWmM_7+mni}xuOvA<5EhCDG@P0c496IIlp"
    "(ll*#y);}c7sGM;r4jBxvmRgMy=nMobc1Ia4lnlerXf|d+{zJNX#5S|ph0tZCm3p)`}sY#Qbt^p?5WO8qjs4;gztxr"
    "+lFB}!4=K92ytA~rklC_j9zKbF_5Bb2muF%dQPD%tVDi!Lj;m`evt@@lW~*xWr*nCqmUiun3}qaeE!RWzd(9Nx}h5v"
    "s_u10CWi6;0g#D>VUA%g?IMnP=-I=W6lPiE{#9OBqK?##^S{hjd{ccYLD`u2fFyT=2E&=>$RVGc$@i@NshRy6px=pT"
    "g+Cg$XJNI)mVYL1Vjb5avWvWrQzJ1j@J3~ie231Kyd2|{2W`Lo^IV~%O}=y%tjemI%w1K!rle$HtqFDbIfF6%%{;)I"
    "IttW33c@qPdslRgzW!lU4uU?ij=-`Q@k@<}cyiO74*)A*UfN?nO&Gt&k+^pFQ2{058qg-gJ<V$(jwC{_21hh#Qe#%-"
    "TT=+t)~y6Z!?UAh7Oe69tf+{+ZIU#CC!>D<pbr25e5wW&dd9oE7U0H7KS`sI?9KPr<Un#kRb!wy32Y4`2?3~N6}N%z"
    "H~PF|PzJMz-0bXCFzB4R>=V&3@<L>{S$~oj4q}lG=KNV+cx2x11Cd~#;aho&-~2(13E`SSMe>FaWwY;9vx+g&uLw&|"
    "s+?tYTlgeNsBt8zj6r7CSPzb%>8kXzk^*sYFBr=E`EhdUB=TG2^G;L$?g9Q3j@AS(Zb;tkhe2apKxA#4p~3vZr+}|F"
    "aCzAwRj8e~!VbJjW1v+FZq3K=F&b1!MLBR%@vte3Pn^t}RBh$>8juGtq5bm%R0Tw+WI4q8`GphI=ZHDM1VnCcJBMsd"
    "<K1kKeTh1@y{3jPW3)KIL>)BNw>J(((%IKU30AYM8pIhCMO4x*43|xV8db*%DM>CM_A$Afvhm6?Jv>3L6iBifw4quI"
    "Z#RHf<vB%|dgasL2h>>fR=78ir`mWTc5)T~n{E$%Ecv9f;1#*NQe0k?z9q|wSQ>8(BPJ3P&Z@~9J`I?}tfY<h8!fOp"
    "%-R!HEzes>eL+A1&+F^^#!;tZ+b!D$hj{fK#zq?P`}eBc^fCKq)j;F?hbxJy@%p4x4eP5atQ1hWtN2xf(pvR?!>;a7"
    "=)LI3NrRii$J_b<%Q-h36uhzbojguV+5_tR&bRvh`r9pn1UjD|Zz6>HX!~$2npWS7(?^Sn*tr)?0K*-jI@vm+wShsc"
    "ZtkobTd?MUGkksk0(>U06%Ee)o-Bw=-`@tJw%dJp0@vr$dy%Dle!hv&8On!W#*8&}NhYyJ5v}t6GKIq@$>3(S3;>Vr"
    "6-ACXsFP$*J6(0mAH@BOtvc_})%JI8S7iN@IL`ep@AvP8z-VIF#Sik9&+=OEV#ywvcPtxmXFY}D)I|={<#+-n)}*ee"
    "*^m<+c{?Yd<UfdO=ttf56Y}<}ytq+W-JY@!`6w@}oZ&s;pU7*t@$maY74^h=7Y!2xjMRy|>6!OAh#$_$XPRTDd5+Mo"
    "pTxzeul*H3x35<O4X@jMmQHj7|L}f*1%CRt@Z;{QM@6?V=#8__x-;Gzhf)-c@Y6IrVRwxqu`rO3f!FWkz1$?r+Vj4Z"
    "_j%c&9|ihJUdxQ%Z}nMTG@BTJLx%9Wi4IA07}UVql5|y8G-y@5uy9*ghacs&EaxJx*^{sGS{Ll!koSiVJSIj={q)Og"
    "N(JMqwu;?d10=go$<bKluI_$L%Wmp%=gkOrZG9zNFLyfD5RTX7_HtfV#KNIx*kAGPX9->o2;2H?x<A*=<d*-pxb3;U"
    ")-kH>y<sen=q7cnClR61;S<%1lr%m?I5ZDBEf`NWZ&PxS7lBb(5Pm|5)%@#KUdxZ_9Rz;1@cjm2fCX*}6yE6R{&uf="
    "0Yf*Wd+j1`LH1Y1_QdS(88d}E;I8Qk8hMt}d+J?wzudfujI%0mem7&hp?`K$$3Ze?Di`-_za75l+58|c!8imMuTQx6"
    "t}S{>#I7%v55B-^bGvdB_N;WxBNWb~n?yvP;Eb|u@xD6-B#Z~uxIj+51xJ^v>K0g`dR@tezR3IacphQDrakyLHLm(5"
    "?{_#9=+T^E{(h|mI*e4`$^lU{HpVxL_<GR|eTw+OMS+))Z%uJnX(#8P_wdP5iT-XilHL85?<%p!Wm7hR&;@^$*RJ^d"
    "-V{x>VZ2}a49q4rZF${$Gy6>oG?Y+-M+%$epqXhgj_gSD-VWZz%?$XHF-2ugNZ9rYw3&QkU!T`aIWNb(ZaNAJ+u{e)"
    "i*cLVyT4dkm&H=2H+P!1Ipgggp{ywEW={EO#hbIb?$+u<32DM}`s5wj;5|652E3)q`Fr>7zjxGb%eu>JRj3;FCwdFt"
    "YZGTD&Tq8+;(j$nh_kCSP)9x5nEs-vMhJlktf+5+q;SsX;DFN4?$_F}nNwfnJ<}yOm|vCS1dU;r*K+nh@Xkg4aeS}s"
    "@5K@>CQOQb+ey>e_WQN@lzR5VxV9J0%VH}0QQlIWYkYA>7k&PEyUsPn|E<raq|fl%aO3RkCNcX|ekU(&uNu`gm6B|z"
    "%l!vQWAD1(Ang~+@d9f<r(dbuUqOx9Ey{QD&Wo|G7kR@+c@Yt#=l64L27UD=?{!N#v<G%|C|u<wI;oKcKD7h$uu-PI"
    "gd6*#7v9nI?tU$Q+|2L1-+YkrzV{zDX{_aDy^pV-XY<n0GB`faa8_R?XCqa~%T_BeF4%F>FZUlDZl4oJB&j6JhO)X#"
    "^VfXpM!IJ`ZQbU&o!v)y?c3+`F7NI@EMCLdhRu3kvgcQ|fH!X(`I=bnrpnM?&~4PjOE#zyery|Yi&3ufs+W{E#wPbk"
    "BMSh(pI0V_MUeQzn=E&~m&s;DVHS6D6mIfbL+C{y#A@xQ@XCXA5fJmmRh$34<Qak*RdM7HI*$F~;LxkQ2?Dc8D{~MO"
    "vFPd}h31vnfM!7wH@af-w7cJO4L82I!SEH$`9kQkPuReKFZHiWa19>OTi(XdnNWN826T>bYgw@CWq&d0KtUGUHM#(g"
    "s_~;2qmg_JqJ}SVIQAy*oR{xm)9Mw>DD@+{p-;%=PtlxpyQR(csVyUQpYmO(*1%eC^76LegI%}a@pDv=Y}j5#W;E3M"
    "e2q`zAj6CMoi}$>?qHR*D$gGUO7S<z@op=|1zF)})S<g4`rW)#Ez0F8uYuKUfaF9q_eAVb`XX=fIRQgy1th-6JLXMZ"
    "bnG5S*pI~c;6X8o^=EX0&U=@4UhWdEtVp$^q$c9bAsuGs=2c#^ivv9GqS3kDUYoDM6Z|<y(`!9=7vh`yy~vAPU`(sa"
    "o)--dAA~udZQ{0@KY%H-?}w$&i@?pthp5LF_{~6lluYQ0y!*qO=r|Ule3iGSO`FLf{~BJsk2B{EpftJ%kZ1U)tYwa$"
    ";3NBSy~t}!f(_0>TYuL8PUc2wBN?6B{WPy(L|#*p_~&8~NbcmAEeSkPXZ;*r(Hj#mnHPCK25f95_(5I^My~Q&T|HiM"
    "4NvnJ8uoY*>_f0RGw)QgOfb9|nehdbBvu{z_5koRvTpo6N@VUlbx-n$+|-#uc#3@Tj;MjRWMVCT)xC%k;f_<x;DZqh"
    "=;Fir5gJ<tuq3po78K*`!x$e~CQz)WFeFZwSp&a7pG&>`2^NTJshZ^P{TygAw&11n9z%KEU~A2Agvqv!UrVX1-`a6~"
    "`%oi+JYlO?g0pk>d>X$ZKJ%bWw0El@S#UlBs|qJ?iW$Md?07A{sJgQ`|Fw^NCOS=&Af8W6a%#jJ@kX&P#-h))OBYZ2"
    "@-H=P6Xi89GpQGP-I!*;fN}HzBD0~0t!S<`XMj2RAe*g9YG^|UMkl}ti<)?fks0E8Yp6V0Lohw25D*5{9Wg+{Ajycq"
    "?3jmvd-HT34rNFk3Hh4RoMO>UGn}=g=@q?;G9W%+FWcw~VM0jgZnaL`Wr$i>-^MA=zE+PpR3DCks8NlBDo~fkW)973"
    "P-_xtz`0MK(}Qt!nz@DsD4=a%h*K(c3fYS@o*f)GjSc|%JV0fhwz1SztIxurPt=w4?woSXKWcz9E~536{uf5schd"
)
QUADS = " ▘▝▀▖▌▞▛▗▚▐▜▄▙▟█"


def _load_logo() -> list:
    raw = zlib.decompress(base64.b85decode(LOGO_DATA))
    palette = [tuple(raw[i:i + 3]) for i in range(0, 48, 3)]
    pix = raw[48:]
    return [[palette[pix[y * LOGO_W + x]] for x in range(LOGO_W)] for y in range(LOGO_H)]


def _resize(img: list, width: int, height: int) -> list:
    out = []
    for y in range(height):
        y0 = y * LOGO_H // height
        y1 = max(y0 + 1, (y + 1) * LOGO_H // height)
        row = []
        for x in range(width):
            x0 = x * LOGO_W // width
            x1 = max(x0 + 1, (x + 1) * LOGO_W // width)
            block = [img[j][i] for j in range(y0, y1) for i in range(x0, x1)]
            row.append(tuple(sum(c) // len(block) for c in zip(*block)))
        out.append(row)
    return out


def _dist(a, b) -> int:
    return sum((i - j) ** 2 for i, j in zip(a, b))


def logo_cells(cols: int) -> list:
    """Turn the logo into rows of (character, foreground, background) cells."""
    rows = max(1, round(cols * LOGO_H / LOGO_W / 2))
    px = _resize(_load_logo(), cols * 2, rows * 2)
    result = []
    for r in range(rows):
        line = []
        for c in range(cols):
            quad = [px[2 * r][2 * c], px[2 * r][2 * c + 1],
                    px[2 * r + 1][2 * c], px[2 * r + 1][2 * c + 1]]
            a, b = max(((p, q) for p in quad for q in quad), key=lambda t: _dist(*t))
            mask, fg, bg = 0, [], []
            for bit, p in enumerate(quad):
                if _dist(p, a) <= _dist(p, b):
                    mask |= 1 << bit
                    fg.append(p)
                else:
                    bg.append(p)
            fg_c = tuple(sum(v) // len(fg) for v in zip(*fg))
            bg_c = tuple(sum(v) // len(bg) for v in zip(*bg)) if bg else fg_c
            line.append((QUADS[mask], fg_c, bg_c))
        result.append(line)
    return result


class Logo(Widget):
    """CCTV FINDER logo that resizes itself to fit the screen."""

    def get_content_height(self, container, viewport, width: int) -> int:
        return max(1, round(min(width, LOGO_W // 2) * LOGO_H / LOGO_W / 2))

    def render(self) -> Text:
        width, height = self.size.width, self.size.height
        cols = min(width, int(height * 2 * LOGO_W / LOGO_H), LOGO_W // 2)
        text = Text(no_wrap=True, overflow="crop")
        if cols < 10:
            return Text("CCTV FINDER", justify="center", style="bold #14ff14")
        if getattr(self, "_logo_cols", None) != cols:
            self._logo_cols, self._logo_cells = cols, logo_cells(cols)
        pad = " " * ((width - cols) // 2)
        for line in self._logo_cells:
            text.append(pad)
            for char, fg, bg in line:
                text.append(char, style="rgb(%d,%d,%d) on rgb(%d,%d,%d)" % (fg + bg))
            text.append("\n")
        return text


def show_scan_state(screen, scan_button: str) -> bool:
    """Draw the latest scan state on a page. False if the page is not built yet."""
    if not screen.query("#log"):
        return False
    log = screen.query_one("#log", RichLog)
    log.clear()
    for card in screen.app.scan_cards:
        log.write(card, expand=True)
    log.scroll_home(animate=False)
    for button in screen.query(scan_button):
        button.disabled = screen.app.scan_busy
    return True


GITHUB_URL = "https://github.com/tonixtoolkitofficial-afk"


def open_github(app) -> None:
    """Open the developer's GitHub profile in the browser."""
    if shutil.which("termux-open-url"):
        subprocess.Popen(["termux-open-url", GITHUB_URL])
    else:
        app.open_url(GITHUB_URL)


class HomeScreen(Screen):
    BINDINGS = [
        ("s", "app.start_scan", "Scan"),
        ("m", "app.open_menu", "Menu"),
        ("q", "app.quit", "Quit"),
    ]
    CSS = """
    HomeScreen { background: #0b0b0b; }
    #page { height: 1fr; }
    #logo { width: 100%; height: auto; margin-top: 1; }
    #devlink { width: 100%; height: 5; margin: 1 1 0 1; text-align: center; text-style: bold;
               background: #24292f; color: white; border: tall #8b949e; }
    #status { width: 100%; height: 4; text-align: center; margin-top: 1; }
    #homebuttons { height: 5; align: center top; margin-bottom: 1; }
    #results { width: 100%; height: auto; padding: 0 1; }
    #homebuttons Button { width: 1fr; max-width: 30; height: 5; margin: 0 1; text-style: bold; }
    #scan { background: #26734a; color: white; border: tall #3fa86e; }
    #menu { background: #6b2338; color: white; border: tall #96405a; }
    """

    def compose(self) -> ComposeResult:
        net = self.app.net
        # The whole page scrolls, so the banner keeps its full size above the results.
        with VerticalScroll(id="page"):
            yield Logo(id="logo")
            yield Button("developer: @TONIX TOOLKIT\n🔗 GitHub Profile ↗\ngithub.com/tonixtoolkitofficial-afk", id="devlink")
            yield Static(
                f"Your IP: {net['local_ip']}\nWi-Fi Subnet: {net['subnet']}",
                id="status",
                markup=False,
            )
            with Horizontal(id="homebuttons"):
                yield Button("🔍 SCAN", id="scan")
                yield Button("☰ MENU", id="menu")
            yield Static(id="results")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#scan", Button).focus()
        self.show_state()

    def on_screen_resume(self) -> None:
        self.show_state()

    def show_state(self) -> None:
        if not self.query("#results"):
            return
        self.query_one("#results", Static).update(Group(*self.app.scan_cards))
        self.query_one("#scan", Button).disabled = self.app.scan_busy

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "scan":
            self.app.action_start_scan()
        elif event.button.id == "devlink":
            open_github(self.app)
        elif event.button.id == "menu":
            await self.app.action_open_menu()


class MenuScreen(Screen):
    BINDINGS = [("escape", "app.pop_screen", "Home")]
    CSS = """
    MenuScreen { layout: vertical; }
    #banner {
        dock: top; height: 5; width: 100%;
        content-align: center middle; text-align: center;
        background: #7f0000; color: white; text-style: bold;
    }
    #info { height: 4; padding: 1 1 0 1; color: #ff8a80; }
    #target { margin: 0 1; height: 3; }
    #log { height: 1fr; border: round #c62828; margin: 1; }
    #buttons {
        dock: bottom; height: 17;
        grid-size: 2; grid-rows: 4; grid-gutter: 0 1;
        padding: 0 1;
    }
    Button.big {
        width: 1fr; height: 100%;
        background: #c62828; color: white; text-style: bold;
        border: tall #ff5252;
    }
    Button.big:hover { background: #e53935; }
    #home { column-span: 2; background: #1f6f3f; border: tall #2fa65f; }
    Button.big:disabled { background: #555555; border: tall #777777; }
    """

    def on_mount(self) -> None:
        self.show_state()

    def on_screen_resume(self) -> None:
        self.show_state()

    def show_state(self) -> None:
        show_scan_state(self, "#fast, #standard, #deep, #custom, #cctv")

    def compose(self) -> ComposeResult:
        yield Static("📡  WI-FI & TARGET IP SECURITY SCANNER  🛡️\ndeveloper: @TONIX TOOLKIT", id="banner")
        yield Static(
            f"Interface: {self.app.net['interface']}  |  Your IP: {self.app.net['local_ip']} [THIS DEVICE]\n"
            f"Auto Target Wi-Fi Subnet: {self.app.net['subnet']}",
            id="info",
            markup=False,
        )
        yield Input(
            placeholder="IP / subnet / range (for Deep, Custom, CCTV)",
            id="target",
        )
        yield RichLog(id="log", wrap=True, markup=False, highlight=False,
                      min_width=20, auto_scroll=False)
        with Grid(id="buttons"):
            yield Button("⚡ FAST Scan", id="fast", classes="big")
            yield Button("📶 Standard Scan", id="standard", classes="big")
            yield Button("🎯 Deep-Scan IP", id="deep", classes="big")
            yield Button("🌐 Custom Range", id="custom", classes="big")
            yield Button("📹 CCTV Audit", id="cctv", classes="big")
            yield Button("🚪 Exit", id="exit", classes="big")
            yield Button("🏠 Home", id="home", classes="big")

    # ---------- helpers ----------
    def log_widget(self) -> RichLog:
        return self.query_one("#log", RichLog)

    # ---------- events ----------
    def on_button_pressed(self, event: Button.Pressed) -> None:
        key = event.button.id
        if key == "exit":
            self.app.exit()
            return
        if key == "home":
            self.app.pop_screen()
            return
        if self.app.scan_busy:
            return

        raw = self.query_one("#target", Input).value.strip()
        target = None

        if key in ("deep", "cctv"):
            if key == "cctv" and not raw:
                raw = "192.168.1.108"
            try:
                ipaddress.IPv4Address(raw)
            except ValueError:
                self.log_widget().write("[!] Invalid IPv4 address. Type it in the box above.")
                return
            target = raw
        elif key == "custom":
            if not raw:
                self.log_widget().write("[!] Enter a subnet or range, e.g. 192.168.0.0/24")
                return
            target = raw

        self.app.start_scan(key, target)


class ScannerApp(App):
    def __init__(self):
        super().__init__()
        self.net = auto_detect_network()
        self.scan_busy = False
        self.scan_cards = []  # latest result, shown on both pages
        self.pages = []

    def on_mount(self) -> None:
        self.pages = [HomeScreen(), MenuScreen()]
        self.install_screen(self.pages[0], name="home")
        self.install_screen(self.pages[1], name="menu")
        self.push_screen("home")

    async def action_open_menu(self) -> None:
        await self.push_screen("menu")

    def action_start_scan(self) -> None:
        """Home page SCAN: run the Standard scan and show it on the home page."""
        self.start_scan("standard", None)

    def start_scan(self, key: str, target: Optional[str]) -> None:
        if self.scan_busy:
            return
        self.scan_busy = True
        self.scan_cards = [Panel(Text("\u23f3 Scanning... please wait.", style="bold #14ff14"),
                                 box=box.ROUNDED, border_style="#14ff14")]
        self._sync_pages()
        self.run_job(key, target)

    def _sync_pages(self) -> None:
        for page in self.pages:
            page.show_state()

    # ---------- background scan ----------
    @work(thread=True, exclusive=True)
    def run_job(self, key: str, target: Optional[str]) -> None:
        buf = io.StringIO()
        cards = []
        try:
            with contextlib.redirect_stdout(buf):
                cards = self._scan_job(key, target)
        except Exception as exc:
            buf.write(f"\n[!] Error: {exc}\n")
        notes = notice_lines(buf.getvalue())
        if notes:
            cards.append(notes)
        self.call_from_thread(self._scan_done, cards)

    def _scan_job(self, key: str, target: Optional[str]) -> list:
        net = self.net
        if key in ("fast", "standard", "custom"):
            where, ports, mode, fname, label, title = {
                "fast": (net["subnet"], FAST_PORTS, "fast", "wifi_fast_scan.json", "Fast scan", "FAST SCAN REPORT"),
                "standard": (net["subnet"], WIFI_PORTS, "standard", "wifi_full_scan.json", "Standard scan", "WI-FI SCAN REPORT"),
                "custom": (target, WIFI_PORTS, "standard", "custom_scan.json", "Custom scan", "CUSTOM SCAN REPORT"),
            }[key]
            scanner = run_nmap_scan(where, ports, mode=mode)
            report = parse_and_display_network(scanner, net["local_ip"])
            self._save_report(fname, report, label)
            return network_cards(report, title, where)

        if key == "deep":
            ports, mode, prefix, label, title = DEEP_PORTS, "deep", "single_ip", "Single IP", "DEEP SCAN REPORT"
        else:
            ports, mode, prefix, label, title = CCTV_PORTS, "cctv_audit", "cctv_audit", "CCTV audit", "CCTV SECURITY AUDIT"
        scanner = run_nmap_scan(target, ports, mode=mode)
        report = parse_and_display_single_ip(scanner, target, title)
        if report:
            self._save_report(f"{prefix}_{target.replace('.', '_')}.json", report, label)
        return host_cards(report, title, target)

    @staticmethod
    def _save_report(fname: str, data, label: str) -> None:
        with open(fname, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        print(f"\n[+] {label} report saved to {fname}")

    def _scan_done(self, cards: list) -> None:
        self.scan_cards = cards
        self.scan_busy = False
        self._sync_pages()


if __name__ == "__main__":
    ScannerApp().run()
