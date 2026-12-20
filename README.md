<div align="center">

# 🛡️ Dahua Console — Enhanced Edition

### All-in-one security auditing & vulnerability scanner for Dahua devices

**IP Cameras · DVR / NVR / XVR · Video Intercoms (VTO/VTH) · Smart Park & EIMS Servers**

[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green?style=for-the-badge)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-44%20passing-brightgreen?style=for-the-badge)](#-tests)
[![Dependencies](https://img.shields.io/badge/scanner%20mode-zero%20dependencies-success?style=for-the-badge)](#-requirements)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-blue?style=for-the-badge)](#-installation)
[![Stars](https://img.shields.io/github/stars/skipsgpf-commits/DahuaConsole-Enhanced?style=for-the-badge&color=yellow)](https://github.com/skipsgpf-commits/DahuaConsole-Enhanced/stargazers)

**Built on the original [DahuaConsole](https://github.com/mcw0/DahuaConsole) by [bashis](https://github.com/mcw0) — extended with a complete vulnerability scanning engine.**

</div>

---

## ⚠️ Disclaimer — Read Before Using

> [!CAUTION]
> ### I am not responsible for anything.
>
> - This tool is provided for **EDUCATIONAL and AUTHORIZED security testing ONLY**.
> - Scanning or accessing devices and servers **without explicit written permission** from their owner is **ILLEGAL** in most countries.
> - The author(s) of this repository accept **NO liability whatsoever** for any misuse, damage, data loss, service interruption, legal consequences, or any other harm caused directly or indirectly by this tool.
> - **You — and only you — carry full responsibility** for every action you perform with this tool.
>
> The complete legal text is in [**DISCLAIMER.md**](DISCLAIMER.md). By downloading, cloning, or running this tool you agree to it in full.

---

## 📑 Table of Contents

- [Features](#-features)
- [Detected Vulnerabilities](#-detected-vulnerabilities-20-checks)
- [RCE Verification Mode](#-rce-verification-mode---rce)
- [Requirements](#-requirements)
- [Installation](#-installation)
- [Usage](#-usage)
- [Scanner CLI Reference](#-scanner-cli-reference)
- [Python API](#-python-api)
- [Original Debug Console](#-original-debug-console-unchanged)
- [Tests](#-tests)
- [Project Structure](#-project-structure)
- [References](#-references)
- [Credits](#-credits)
- [License](#-license)

---

## ✨ Features

| | Feature | What it does |
|---|---|---|
| 🔍 | **Device fingerprint** `--fingerprint` | Model, serial number, firmware version + build date and realm — with no login (via DVRIP / HTTP / ONVIF) |
| 🌐 | **Network discovery** `--scan` | Automatically finds every Dahua device on a CIDR, IP range or comma-separated list — multi-threaded |
| 🚨 | **Vulnerability scan** `--vulnscan` | Runs 20 checks against publicly documented CVEs, severity-rated, with a single JSON report |
| 🖥️ | **Platform checks** | Audits Dahua *servers* too — Smart Park platform (HTTP) and EIMS — not only devices |
| 💥 | **Benign RCE verification** `--rce` | Safe proof-of-execution for authorized targets (randomized marker upload / local ping timing) |
| 🛡️ | **Lockout protection** | The default-password check stops automatically before it can lock an account |
| 📦 | **Zero dependencies** | All scanner modes run on the Python standard library alone — no pwntools, no pip packages |

---

## 🚨 Detected Vulnerabilities (20 checks)

| Check / CVE | Severity | Description |
|---|---|---|
| CVE-2017-3223 / 7921 / 7927 | **Critical 9.8** | Legacy backdoor (Gen2/Gen3): the user database is downloadable from `/current_config/passwd` or `/current_config/Account1` without authentication, plus pass-the-hash login with the exposed hashes |
| CVE-2017-7925 | **Critical 9.8** | Weak (Gen1) hashes inside the exposed passwd file: dictionary check recovers default passwords (admin / 888888 / 666666 …); the rest are crackable offline |
| CVE-2013-6117 | **Critical 9.8** | Old DVRs (2013): the DVRIP protocol on TCP 37777 answers configuration commands **without login** → firmware, serial, accounts, hashes and DDNS data exposed |
| CVE-2021-33044 | **Critical 9.8** | Authentication bypass via `clientType="NetKeyboard"` (DHIP and HTTP) |
| CVE-2021-33045 | **Critical 9.8** | Authentication bypass via `ipAddr=127.0.0.1, loginType=Loopback` |
| CVE-2021-33046 | **High 8.1** | Password-reset flaw — detected by firmware build date (2017–2021) when credentials are provided |
| CVE-2023-3836 | **Critical 9.8** | **Smart Park platform (server)**: unrestricted file upload via `/emap/devicePoint_addImgIco` and `/publishing/publishing/material/file/video` → RCE. Default: inert `.txt` marker; with `--rce`: marker JSP |
| CVE-2024-13985 | **Critical 10.0** | **EIMS (server)**: unauthenticated OS command injection via `capture_handle.action?captureCommand=` → RCE; verified by local `ping` timing with `--rce` |
| CVE-2025-31700 | **High 8.1** | Buffer overflow with crafted packets (crash / possible RCE) — inferred from device series + firmware build date (before 2025-04-16) |
| CVE-2025-31701 | **High 8.1** | Buffer overflow (same device series and dates as above) |
| CVE-2025-31702 | **Medium 6.8** | Admin password manipulation through the P2P / cloud-update path → privilege escalation (DHCC-SA-202510-001, builds before 2025-07-01) |
| CVE-2026-29114 | **Low 2.3** | Device root-CA certificate obtainable (IPC with builds before 2026-04-15) |
| CVE-2026-29115 | **Medium 6.9** | Authenticated DoS with a crafted packet (IPC/SD, builds before 2026-03-26) — **version-based detection only** |
| CVE-2026-29116 | **High 8.7** | Unauthenticated DoS (all families, builds before 2026-03-26) — **version-based detection only** |
| RTSP-UNAUTH | **Critical 9.1** | Live video stream available without authentication on port 554 |
| RTSP-DEFAULT-CRED | **High 8.1** | RTSP stream accessible with default credentials |
| ONVIF-UNAUTH | **High 7.5** | ONVIF services (GetUsers / GetProfiles / GetDeviceInformation) answer without authentication |
| DEFAULT-CRED | **Critical 9.8** | Dahua default passwords (admin:admin, 888888:888888, 666666:666666 …) |
| BD-CONSOLE | **Medium 5.3** | Debug console bdconsole (TCP/6789) exposed |
| TELNET-OPEN | **Medium 5.3** | Telnet service (TCP/23) exposed |

### Coverage notes

- **CVE-2021-33044 / CVE-2021-33045** were already covered in the previous edition — the checks are the same, nothing is duplicated.
- **CVE-2013-5754** is not a Dahua flaw (it is a JBoss/EJBInvokerServlet issue). The Dahua counterpart — **CVE-2013-6117** — is what the original tool covers and what is implemented here.
- **CVE-2026-29115 / CVE-2026-29116 (DoS)**: detection is **version-based only** — no DoS packets are ever sent, because they crash devices and cut live video. Owners verify the fix through a firmware update.
- The 2025/2026 checks combine the device model (from ONVIF/login) with the firmware build date and are reported as *potentially affected* — cross-check the affected-model list in the Dahua PSIRT advisory for final confirmation.

---

## 💥 RCE Verification Mode (`--rce`)

`--rce` enables proof-of-code-execution **in a strictly benign way** on exploitable findings:

| Vulnerability | Default (no `--rce`) | With `--rce` |
|---|---|---|
| CVE-2023-3836 (Smart Park) | Uploads an inert `.txt` file and reads it back — proves the extension filter is bypassed | Uploads a JSP whose body is only `out.println("<random marker>")`, then reads it back — proves code execution |
| CVE-2024-13985 (EIMS) | Checks that the endpoint exists | Sends `captureCommand=ping -c 4 127.0.0.1` (a harmless localhost ping) and measures the response-time difference — proves blind command injection |

No other payload exists: no reverse shells, no file deletion, no DoS. The marker is randomized for every scan. **Delete the uploaded files afterwards** — the path is printed in the evidence.

---

## 🔧 Requirements

| Mode | Needs |
|---|---|
| Scanner modes (`--scan` / `--vulnscan` / `--fingerprint`) | Python 3.10+ only — standard library, nothing else |
| Full interactive console (`Console.py` console mode) | Python 3.10+ plus `pip install -r requirements.txt` (pwntools, cryptography, requests) |

---

## 📥 Installation

```bash
git clone https://github.com/skipsgpf-commits/DahuaConsole-Enhanced.git
cd DahuaConsole-Enhanced

# Recommended: isolated install, gives you the `dahua-console` / `dahua-scanner` commands
pipx install .

# Or from source inside a virtualenv
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
dahua-console --help

# Or run directly — scanner modes need NO dependencies at all
python3 Console.py --vulnscan --rhost 192.168.1.108
```

Note: `--save` / `--multihost` read and write `dhConsole.json` in the **current directory**.

---

## 🚀 Usage

### 1) Discover and scan a whole network

```bash
# scan a /24 network for Dahua devices
python3 Console.py --scan 192.168.1.0/24

# scan and automatically run the full vulnerability check on every device found
python3 Console.py --scan 192.168.1.0/24 --vulnscan --output report.json

# ranges and comma-separated lists work too
python3 Console.py --scan 10.0.0.1-10.0.0.254 --threads 64
python3 Console.py --scan 192.168.1.10,192.168.1.20
```

### 2) Vulnerability scan of a single device

```bash
python3 Console.py --rhost 192.168.1.108 --vulnscan

# with authenticated checks (enables the firmware build-date rule for CVE-2021-33046)
python3 Console.py --rhost 192.168.1.108 --vulnscan --auth admin:mypassword

# include the intrusive pass-the-hash login verification (2017 backdoor)
python3 Console.py --rhost 192.168.1.108 --vulnscan --force --output result.json
```

### 3) Platform servers + RCE verification

```bash
# Smart Park / EIMS servers: the same --vulnscan runs the platform checks
# automatically when the target answers on HTTP/HTTPS
python3 Console.py --rhost smartpark.example.com --vulnscan

# with benign RCE verification (marker JSP upload / localhost ping delay)
python3 Console.py --rhost smartpark.example.com --vulnscan --rce --output report.json
```

### 4) Fingerprint only

```bash
python3 Console.py --rhost 192.168.1.108 --fingerprint
```

### Example output

```text
+ Device fingerprint: 192.168.1.108
  Device type / realm:   dahua.2000
  Model (ONVIF):        IPC-HDBW1320E-W
  Serial (ONVIF):       4L08A9DPAG00050
  Firmware:             2.400.0000000.16.R, Build: 2017-08-31
  Open ports:          80 (http), 554 (rtsp), 5000 (dhip), 37777 (dvrip)

+ Findings: 192.168.1.108
  [CRITICAL] CVE-2017-3223 / CVE-2017-7921 / CVE-2017-7927  Dahua backdoor (Gen2/Gen3)...
    Evidence  : HTTP 80 /current_config/passwd (Gen2): 1 account(s) exposed: 888888
    Fix       : Update firmware to the latest version from the Dahua download center.
  [CRITICAL] CVE-2021-33044  Authentication bypass via NetKeyboard logon type
    Evidence  : DHIP TCP/5000: global.login with clientType="NetKeyboard" returned result=true
  ...

+ Summary: 7 finding(s) Critical High Medium Low Info
```

---

## 📖 Scanner CLI Reference

| Option | Description |
|---|---|
| `--scan <targets>` | Discover devices: CIDR (`192.168.1.0/24`), range (`10.0.0.1-10.0.0.254`) or comma-separated list |
| `--vulnscan` | Run all vulnerability checks on `--rhost` (or on every device found by `--scan`) |
| `--fingerprint` | Fingerprint the device only, without vulnerability checks |
| `--threads <n>` | Parallel scan threads [default: 32] |
| `--timeout <s>` | Connection timeout in seconds [default: 5] |
| `--auth user:pass` | Credentials that enable authenticated checks (firmware build-date rules) |
| `-f, --force` | Enable intrusive verification (pass-the-hash login proof for the 2017 backdoor) |
| `--rce` | Benign RCE verification — authorized targets only |
| `--output file.json` | Save the report as JSON |

The `dahua_vulnscan.py` module is also usable programmatically:

```python
from dahua_vulnscan import VulnScanner, NetScanner, DahuaFingerprint, Report

fp, findings = VulnScanner('192.168.1.108', timeout=5).run()
Report.print_findings(findings, '192.168.1.108')

devices = NetScanner('192.168.1.0/24').scan()   # -> list of Dahua fingerprints
```

---

## 🖥️ Original Debug Console (unchanged)

All original console functions are preserved exactly as they were:

```text
  -h, --help            show this help message and exit
  --rhost RHOST         Remote Target Address (IP/FQDN)
  --rport RPORT         Remote Target Port
  --proto {dhip,dvrip,3des,http,https}
                        Protocol [Default: dvrip]
  --relay RELAY         ssh://<username>:<password>@<host>:<port>
  --auth AUTH           Credentials (username:password) [Default: None]
  --ssl                 Use SSL for remote connection
  -d, --debug           JSON traffic
  -dd, --ddebug         hexdump traffic
  --dump {config,service,device,discover,log,test,rpc}
                        Dump remote config
  --dump_argv DUMP_ARGV
                        ARGV to --dump (log: entry count; rpc: 'method {json}')
  --test                test w/o login attempt
  --multihost           Connect hosts from "dhConsole.json"
  --save                Save host hash to "dhConsole.json"
  --events              Subscribe to events [Default: False]
  --discover {dhip,dvrip}
                        Discover local devices
  --logon {wsse,loopback,netkeyboard,onvif:plain,onvif:digest,onvif:onvif,plain,ushield,ldap,ad,cms,local,rtsp,basic,old_digest,old_3des,gui}
                        Logon types
  -f, --force           Bypass stops for dangerous commands
  --calls               Debug internal calls
```

### Original examples (CVE-2021-33044 / CVE-2021-33045)

```text
[CVE-2021-33044] NetKeyboard bypass
./Console.py --logon netkeyboard --rhost 192.168.57.20 --proto dhip --rport 5000
./Console.py --logon netkeyboard --rhost 192.168.57.20 --proto http --rport 80

[CVE-2021-33045] Loopback bypass
./Console.py --logon loopback --rhost 192.168.57.20 --proto dhip --rport 5000

[3DES old logon for VTH1510CH (2016 firmware)]
./Console.py --rhost 192.168.1.x --proto 3des --auth admin:admin --logon old_3des --dump config
```

Details: https://github.com/mcw0/PoC/blob/master/Dahua%20authentication%20bypass.txt

### rpc command

`rpc` (interactive) and `--dump rpc` (one-liner) call a single RPC method and print the
reply, e.g. `--dump rpc --dump_argv 'devVideoAnalyse.getCaps {"channel":0}'`.
Read-only methods only (get/list/is/check) unless `--force`; banned methods are always refused.

---

## 🧪 Tests

```bash
python3 -m pytest tests/ -q
# 44 tests: 29 original + 6 scanner e2e + 9 new-CVE rules
```

The scanner tests spin up a **complete mock Dahua device** (DVRIP / DHIP / HTTP / RTSP / ONVIF) on localhost and assert that every finding is detected, plus the login-hash rules validated against the original tool's test vectors. The v2.0 tests add: a 2013-era DVR over DVRIP, a Gen2 device for CVE-2017-7925, a mock Smart Park platform (both upload endpoints + the RCE proof), a mock EIMS server (timing-based injection), and the version / build-date checks.

---

## 📁 Project Structure

```text
DahuaConsole-Enhanced/
├── Console.py               # main entry point — debug console + scanner dispatch
├── dahua_vulnscan.py        # scanning engine: fingerprinting, discovery, 20 checks (single file, stdlib only)
├── dahua.py                 # Dahua protocol implementation (DVRIP / DHIP)
├── net.py                   # networking layer
├── dahua_logon_modes.py     # all supported logon modes
├── connection.py            # connection helpers
├── events.py                # event subscription
├── eventviewer.py           # event viewer CLI
├── pwdmanager.py            # password / hash management
├── relay.py                 # SSH relay support
├── servers.py               # server-side console handling
├── utils.py                 # shared helpers
├── requirements.txt         # dependencies of the full console only
├── pyproject.toml           # packaging (pipx / pip install)
├── DISCLAIMER.md            # full legal disclaimer
├── LICENSE                  # MIT
└── tests/                   # 44 tests, incl. full mock-device e2e
```

---

## 📚 References

- Original tool & research: **bashis** — https://github.com/mcw0/DahuaConsole
- 2017 backdoor PoC: https://github.com/mcw0/PoC/blob/master/dahua-backdoor.txt
- CVE-2021-33044/33045 advisory: https://www.dahuasecurity.com/support/cybersecurity/details/957
- CVE-2021-33046 advisory: https://www.dahuasecurity.com/about-dahua/news-events/notice/security-advisory---access-control-vulnerability-found-in-some-dahua-products
- NVD: https://nvd.nist.gov/vuln/detail/CVE-2021-33044 (also 33045, 33046, 2017-7921, 2017-7925, 2017-7927)
- CVE-2013-6117: https://www.exploit-db.com/exploits/29673 + Metasploit module `depthsecurity/dahua_dvr_auth_bypass`
- CVE-2023-3836: https://nvd.nist.gov/vuln/detail/CVE-2023-3836 (PoC repos: zh-byte/CVE-2023-3836, 1820112015/dahua_upload_POC, qiyeNuLl/dahuaExploit)
- CVE-2024-13985: https://nvd.nist.gov/vuln/detail/CVE-2024-13985 (nuclei template: ahisec/nuclei-tps — dahua-eims-capture-handle-rce)
- CVE-2025-31700/31701 (Dahua advisory 775) and CVE-2025-31702 (DHCC-SA-202510-001): https://www.dahuasecurity.com/about-dahua/trust-center/dahua-psirt
- CVE-2026-29114/29115/29116 (Dahua PSI batch 2026-06): https://www.cve.org/CVERecord?id=CVE-2026-29114

---

## 🤝 Credits

- **bashis (mcw0)** — the original **DahuaConsole** and years of Dahua security research. This repository is an enhanced edition of his work.
- The researchers and teams who documented the public PoCs and advisories referenced above (depthsecurity, zh-byte, 1820112015, qiyeNuLl, ahisec, Dahua PSIRT and others).

> This project is not affiliated with, endorsed by, or connected to **Dahua Technology** in any way. All product names and trademarks are the property of their respective owners.

---

## ⚖️ License

[MIT](LICENSE) — original © 2021 bashis, Enhanced Edition additions © 2026 contributors.
Use of this tool is additionally governed by [DISCLAIMER.md](DISCLAIMER.md).

---

<div align="center">

**⚠️ Authorized use only — I am not responsible for anything.**

If this project helped you, consider giving it a star ⭐

</div>
