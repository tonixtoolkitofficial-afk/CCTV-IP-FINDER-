<div align="center">

<img src="banner.png" alt="CCTV Finder banner" width="640">

# 📹 CCTV FINDER

### Touch-friendly Wi-Fi & IP security scanner for Termux

*Find the cameras and devices on your own network, see what is exposed, and harden it.*

![Python](https://img.shields.io/badge/Python-3-14ff14?style=for-the-badge&logo=python&logoColor=black)
![Nmap](https://img.shields.io/badge/Engine-Nmap-4cc9f0?style=for-the-badge)
![UI](https://img.shields.io/badge/UI-Textual-c62828?style=for-the-badge)
![Platform](https://img.shields.io/badge/Platform-Termux%20%7C%20Linux-0b0b0b?style=for-the-badge)

**developer: [@TONIX TOOLKIT](https://github.com/tonixtoolkitofficial-afk)**

[Features](#-features) • [Install](#-installation) • [Usage](#-how-to-use) • [Scan Modes](#-scan-modes) • [Reports](#-reports) • [Help](#-troubleshooting)

</div>

---

## 🧭 Overview

**CCTV Finder** is a single-file Python tool that wraps **Nmap** in a clean, tap-friendly terminal interface. It detects your Wi-Fi subnet automatically, scans it, sorts every device by type and shows the results as colour-coded cards. No long commands to remember.

## ✨ Features

- 📱 **Made for touch screens** – large buttons that work well in Termux
- 🧠 **Auto network detection** – finds your IP and subnet by itself
- 🗂️ **Smart device sorting** – cameras, routers, PCs, mobiles and others
- 🎨 **Result cards** – ports, services, vendor and MAC at a glance
- 🛡️ **Hardening notes** – flags exposed camera, Telnet and HTTP ports on single-IP scans
- 💾 **JSON reports** – every successful scan is saved
- 🔓 **Works without root** – falls back to a TCP connect scan
- 🖼️ **Built-in logo** – stored inside the script, drawn in the terminal

## 🧩 How it works

```mermaid
flowchart LR
    A[Detect IP and subnet] --> B[Nmap scan]
    B --> C[Classify devices]
    C --> D[Result cards]
    C --> E[JSON report]
```

## 📦 Requirements

| Requirement | Needed for | Required |
|---|---|:-:|
| Python 3 | Running the tool | ✅ |
| Nmap | Scanning | ✅ |
| `textual` | Interface | ✅ |
| `python-nmap` | Talking to Nmap | ✅ |
| `psutil` | Better netmask detection | ➖ |
| Root | MAC address and OS detection | ➖ |

## 🚀 Installation

```bash
pkg update
pkg install python nmap git
git clone https://github.com/tonixtoolkitofficial-afk/CCTV-Finder.git
cd CCTV-Finder
pip install textual python-nmap
pip install psutil        # optional
python wifi_nmap_inventory.py
```

## 🎮 How to use

**Home page**

1. Check the IP and subnet shown under the logo.
2. Tap **🔍 SCAN** to scan your whole Wi-Fi.
3. Tap **☰ MENU** for more scan types.

**Menu page**

1. Type an IP or range in the box when the mode needs one.
2. Tap a scan button and wait for the cards.
3. Tap **🏠 Home** to go back.

| Key | Action | Where |
|:-:|---|---|
| `s` | Start scan | Home |
| `m` | Open menu | Home |
| `q` | Quit | Home |
| `Esc` | Back to home | Menu |

## 🔬 Scan modes

| Mode | Target | Ports | What you get |
|---|---|---|---|
| 🔍 **SCAN / Standard** | Your subnet | 23 common ports | Devices and service versions |
| ⚡ **FAST** | Your subnet | 16 key ports | Quickest overview |
| 🎯 **Deep-Scan IP** | One IP | 1–1024 + extras | Services and OS guess (root) |
| 🌐 **Custom Range** | Your input | 23 common ports | Devices in that range |
| 📹 **CCTV Audit** | One IP | 10 camera/web ports | Login prompts and Nmap `vuln` checks |

**Input examples**

```text
192.168.1.20        one device  (Deep, CCTV)
192.168.1.0/24      whole subnet (Custom)
192.168.1.1-50      range        (Custom)
```

> 💡 CCTV Audit uses `192.168.1.108` if the box is empty.
> The `vuln` checks are slow and can disturb weak devices.

## 💾 Reports

Reports are saved in the folder you run the tool from.

| Scan | File |
|---|---|
| Standard | `wifi_full_scan.json` |
| Fast | `wifi_fast_scan.json` |
| Custom | `custom_scan.json` |
| Deep | `single_ip_<ip>.json` |
| CCTV Audit | `cctv_audit_<ip>.json` |

> 🔐 Reports contain details of your network. Do not upload them publicly.

## 🧰 Troubleshooting

| Problem | Fix |
|---|---|
| `Missing python-nmap` | `pip install python-nmap` |
| `Missing textual` | `pip install textual` |
| `nmap program was not found` | `pkg install nmap` |
| MAC or OS shows N/A / Unknown | Needs root access |
| No devices found | Check that Wi-Fi is on and you are on the right network |

## 🛡️ Secure your cameras

- Change default usernames and passwords
- Update the camera firmware
- Turn off Telnet, UPnP and unused ports
- Do not expose cameras directly to the internet
- Keep cameras on a separate guest or IoT network

## ⚠️ Legal disclaimer

Use this tool **only** on networks and devices that you own or have written permission to test. Unauthorised scanning may be illegal. The user is fully responsible for how it is used.

---

<div align="center">

### 💚 TONIX TOOLKIT

[![GitHub](https://img.shields.io/badge/Follow-GitHub-24292f?style=for-the-badge&logo=github)](https://github.com/tonixtoolkitofficial-afk)

⭐ **Star this repo if you find it useful** ⭐

</div>
