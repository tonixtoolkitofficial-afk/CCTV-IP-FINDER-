<div align="center">

<img src="banner.png" alt="CCTV Finder banner" width="640">

# 📹 CCTV Finder

**Touch-friendly Wi-Fi & IP security scanner for Termux**

![Python](https://img.shields.io/badge/Python-3-14ff14?style=for-the-badge&logo=python&logoColor=black)
![Platform](https://img.shields.io/badge/Platform-Termux%20%7C%20Linux-0b0b0b?style=for-the-badge)
![UI](https://img.shields.io/badge/UI-Textual-c62828?style=for-the-badge)

**developer: [@TONIX TOOLKIT](https://github.com/tonixtoolkitofficial-afk)**

</div>

---

## ✨ Features

| | Feature | What it does |
|:-:|---|---|
| 🔍 | **One-tap Scan** | Scans your Wi-Fi subnet from the home page |
| ⚡ | **Fast Scan** | Quick check of common ports |
| 🎯 | **Deep Scan** | Services, versions and OS guess for one IP |
| 🌐 | **Custom Range** | Scan a subnet or range you choose |
| 📹 | **CCTV Audit** | Camera ports, login pages and known weaknesses |
| 🗂️ | **Device types** | Sorts routers, cameras, PCs and mobiles |
| 💾 | **Reports** | Saves every result as JSON |

## 🚀 Install (Termux)

```bash
pkg install python nmap git
git clone https://github.com/tonixtoolkitofficial-afk/CCTV-Finder.git
cd CCTV-Finder
pip install -r requirements.txt
python wifi_nmap_inventory.py
```

> `psutil` is optional. If it fails to install, run `pip install textual python-nmap` instead.

## 🎮 Controls

| Key | Action |
|:-:|---|
| `s` | Start scan |
| `m` | Open menu |
| `Esc` | Back to home |
| `q` | Quit |

## ⚠️ Responsible use

Scan **only** networks and devices that you own or have written permission to test.
Unauthorised scanning may be illegal. You are responsible for how you use this tool.

---

<div align="center">

Made with 💚 by **TONIX TOOLKIT**

⭐ Star this repo if you find it useful

</div>
