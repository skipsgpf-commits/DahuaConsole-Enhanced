"""
End-to-end tests for the v2.0 additions of dahua_vulnscan.py:
CVE-2013-6117 (legacy DVRIP config disclosure), CVE-2017-7925 (weak Gen1
hashes), CVE-2023-3836 (Smart Park unrestricted file upload), CVE-2024-13985
(EIMS capture_handle.action command injection) and the version-based
advisory checks (CVE-2025-31700/31701/31702, CVE-2026-29114/29115/29116).

Ports used: 37779 (legacy dvrip), 8091 (http-7925), 8092 (Smart Park),
8093 (EIMS) - all unprivileged, remapped via port_map.
"""
import json
import re
import socket
import threading
import time

import pytest

import dahua_vulnscan as dvs

PMAP_2013 = {'dvrip': 37779}
PMAP_7925 = {'http': 8091}
PMAP_PARK = {'http': 8092}
PMAP_EIMS = {'http': 8093}

PARK_FILES = {}


# ------------------------------------------------------------- mock servers
def _tcp_server(port, handler):
    def serve():
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', port))
        srv.listen(5)
        srv.settimeout(60)
        while True:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                break
            try:
                handler(conn)
            except Exception:
                pass
            finally:
                conn.close()

    threading.Thread(target=serve, daemon=True).start()


def _read_request(conn):
    buf = b''
    while b'\r\n\r\n' not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            return buf
        buf += chunk
    head, _, body = buf.partition(b'\r\n\r\n')
    length = 0
    for line in head.split(b'\r\n'):
        if line.lower().startswith(b'content-length:'):
            length = int(line.split(b':')[1].strip())
    while len(body) < length:
        chunk = conn.recv(4096)
        if not chunk:
            break
        body += chunk
    return head + b'\r\n\r\n' + body


def _http_respond(conn, body, ctype='text/plain'):
    conn.sendall(('HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\n'
                  'Connection: close\r\n\r\n'.format(ctype, len(body)))
                 .encode('latin-1') + body)


def _first_path(request):
    return request.decode('latin-1', errors='replace').split('\r\n')[0].split(' ')[1]


def _handle_dvrip_2013(conn):
    """Legacy 2013-era DVR: answers unauthenticated config commands."""
    conn.settimeout(3)
    data = conn.recv(1024)
    if not data:
        return
    if data[0] == 0xa1:
        conn.sendall(dvs.DVRIP_2013_DETECT_OK + b'\x00' * 24)
    elif data[0] == 0xa4 and data[8:12] == b'\x08\x00\x00\x00':
        conn.sendall(b'\xb4\x00\x00\x00' + b'\x00' * 4 + b'\x00' * 10 +
                     b'2.608.0000.0' + b'\x00' * 8)
    elif data[0] == 0xa4 and data[8:12] == b'\x07\x00\x00\x00':
        conn.sendall(b'\xb4\x00\x00\x00' + b'\x00' * 4 + b'\x00' * 10 +
                     b'4L08A9DPAG00050' + b'\x00' * 6)
    elif data[0] == 0xa6 and data[8:12] == b'\x09\x00\x00\x00':
        conn.sendall(b'\xb6\x00\x00\x00' + b'\x00' * 4 + b'\x00' * 8 +
                     b'1:admin:6QNMIQGe:1:CtrPanel&&2:888888:4WzwxXxM:1:CtrPanel&&')
    elif data[0] == 0xa3 and data[16:20] == b'\x8c\x00\x00\x00':
        conn.sendall(b'\xb3\x00\x00\x00' + b'\x00' * 4 + b'\x00' * 8 +
                     b'&&G4-IP DDNS&&192.168.1.1&&80&&mydomain&&ddnsuser&&ddnspass&&')


GEN2_DB_7925 = (b'# comment\n'
                b'1:admin:6QNMIQGe:1:CtrPanel:0:0:0\n'
                b'2:888888:4WzwxXxM:1:CtrPanel:0:0:0\n'
                b'3:custom:Xy9zWw12:1:CtrPanel:0:0:0\n')


def _handle_http_7925(conn):
    conn.settimeout(3)
    data = _read_request(conn)
    if not data:
        return
    if _first_path(data).startswith('/current_config/passwd'):
        _http_respond(conn, GEN2_DB_7925)
    else:
        conn.sendall(b'HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found')


def _parse_multipart_files(request):
    """Return [(filename, content), ...] from a multipart POST request."""
    head, _, body = request.partition(b'\r\n\r\n')
    match = re.search(rb'boundary=([\w\-]+)', head)
    if not match:
        return []
    boundary = b'--' + match.group(1)
    files = []
    for part in body.split(boundary):
        part = part.strip(b'\r\n')
        if not part or part == b'--':
            continue
        mfile = re.search(rb'filename="([^"]*)"', part)
        if not mfile:
            continue
        content = part.split(b'\r\n\r\n', 1)[1] if b'\r\n\r\n' in part else b''
        files.append((mfile.group(1).decode(), content))
    return files


def _handle_smartpark(conn):
    conn.settimeout(3)
    data = _read_request(conn)
    if not data:
        return
    path = _first_path(data)
    files = _parse_multipart_files(data)
    if path.startswith('/emap/devicePoint_addImgIco'):
        if files:
            PARK_FILES[files[0][0]] = files[0][1]
            reply = json.dumps({'code': 1, 'data': 'upload/2023/' + files[0][0]})
        else:
            reply = '{"code":0}'
        _http_respond(conn, reply.encode(), 'application/json')
    elif path.startswith('/publishing/publishing/material/file/video'):
        if files:
            PARK_FILES[files[0][0]] = files[0][1]
            reply = json.dumps({'data': {'path': 'video/' + files[0][0]}})
        else:
            reply = '{"code":0}'
        _http_respond(conn, reply.encode(), 'application/json')
    elif path.startswith('/upload/emap/society_new/') or path.startswith('/publishingImg/'):
        filename = path.rsplit('/', 1)[1]
        content = PARK_FILES.get(filename)
        if content is None:
            conn.sendall(b'HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\ngone')
            return
        executed = re.search(rb'out\.println\("([^"]+)"\)', content)
        # simulate JSP execution for .jsp uploads, raw content otherwise
        _http_respond(conn, executed.group(1) if executed else content)
    else:
        conn.sendall(b'HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found')


def _handle_eims(conn):
    conn.settimeout(10)
    data = _read_request(conn)
    if not data:
        return
    path = _first_path(data)
    if path.startswith('/config/asst/system_setPassWordValidate.action/capture_handle.action'):
        if 'captureCommand=ping%20-c%204%20127.0.0.1' in path:
            time.sleep(4)  # the injected command "runs"
        _http_respond(conn, b'capture ok')
    else:
        conn.sendall(b'HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found')


_tcp_server(37779, _handle_dvrip_2013)
_tcp_server(8091, _handle_http_7925)
_tcp_server(8092, _handle_smartpark)
_tcp_server(8093, _handle_eims)
time.sleep(0.3)


@pytest.fixture(autouse=True)
def _reset_uploads():
    PARK_FILES.clear()
    yield


# ---------------------------------------------------------------- tests
def test_cve_2013_6117_disclosure():
    scanner = dvs.VulnScanner('127.0.0.1', timeout=4, port_map=PMAP_2013)
    _, findings = scanner.run(open_ports={37779: True})
    finding = next((f for f in findings if f['cve'] == 'CVE-2013-6117'), None)
    assert finding, 'CVE-2013-6117 not detected: {}'.format(
        [f['cve'] for f in findings])
    evidence = finding['evidence']
    assert '2.608.0000.0' in evidence          # version
    assert '4L08A9DPAG00050' in evidence        # serial
    assert 'admin(6QNMIQGe)' in evidence        # accounts + hashes
    assert 'ddnsuser:ddnspass@192.168.1.1:80' in evidence  # DDNS credentials
    assert finding.get('users') and finding['users'][0]['username'] == 'admin'


def test_cve_2017_7925_weak_hashes():
    scanner = dvs.VulnScanner('127.0.0.1', timeout=4, port_map=PMAP_7925)
    _, findings = scanner.run(open_ports={8091: True})
    cves = [f['cve'] for f in findings]
    finding = next((f for f in findings if f['cve'] == 'CVE-2017-7925'), None)
    assert finding, 'CVE-2017-7925 not detected: {}'.format(cves)
    assert 'CVE-2017-3223 / CVE-2017-7921 / CVE-2017-7927' in cves
    assert 'admin:admin' in finding['evidence']
    assert '888888:888888' in finding['evidence']
    assert 'custom:Xy9zWw12' in finding['evidence']  # unmatched -> crackable


def test_smartpark_upload_default_txt_proof():
    scanner = dvs.VulnScanner('127.0.0.1', timeout=4, port_map=PMAP_PARK, rce=False)
    _, findings = scanner.run(open_ports={8092: True})
    found = [f for f in findings if f['cve'] == 'CVE-2023-3836']
    assert len(found) == 2, 'both endpoints must be found: {}'.format(
        [f['cve'] for f in findings])
    assert all('RCE CONFIRMED' not in f['evidence'] for f in found)
    assert all('.txt upload' in f['evidence'] for f in found)
    # no .jsp payload was uploaded without --rce
    assert not any(name.endswith('.jsp') for name in PARK_FILES)


def test_smartpark_upload_rce_verification():
    scanner = dvs.VulnScanner('127.0.0.1', timeout=4, port_map=PMAP_PARK, rce=True)
    _, findings = scanner.run(open_ports={8092: True})
    found = [f for f in findings if f['cve'] == 'CVE-2023-3836']
    assert len(found) == 2
    assert all('RCE CONFIRMED' in f['evidence'] for f in found)
    assert all(f.get('rce_confirmed') for f in found)
    # the benign .jsp marker files were actually uploaded to the mock
    assert any(name.endswith('.jsp') for name in PARK_FILES)


def test_eims_command_injection_rce():
    scanner = dvs.VulnScanner('127.0.0.1', timeout=8, port_map=PMAP_EIMS, rce=True)
    _, findings = scanner.run(open_ports={8093: True})
    finding = next((f for f in findings if f['cve'] == 'CVE-2024-13985'), None)
    assert finding, 'CVE-2024-13985 not detected: {}'.format(
        [f['cve'] for f in findings])
    assert 'ping -c 4 127.0.0.1' in finding['evidence']
    assert 'baseline' in finding['evidence']
    assert finding.get('rce_confirmed') is True


def _version_findings(model, firmware):
    scanner = dvs.VulnScanner('127.0.0.1', timeout=1)
    scanner.fingerprint = {'model': model, 'firmware': firmware}
    scanner.open_ports = {}
    scanner.check_version_based_cves()
    return [f['cve'] for f in scanner.findings]


def test_version_based_advisories():
    found = _version_findings('IPC-HDW1230E', 'Build: 2025-01-15')
    for cve in ('CVE-2025-31700', 'CVE-2025-31701', 'CVE-2025-31702',
                'CVE-2026-29114', 'CVE-2026-29115', 'CVE-2026-29116'):
        assert cve in found, '{} missing for IPC-1XXX build 2025-01-15'.format(cve)


def test_version_based_series_filtering():
    # 5-series IPC is not in the IPC-1XXX/2XXX advisories
    found = _version_findings('IPC-HX5842', 'Build: 2024-11-01')
    assert 'CVE-2025-31700' not in found
    assert 'CVE-2026-29116' in found  # all-family advisory still applies
    # NVR is only covered by the all-family advisory
    assert _version_findings('NVR5216-4KS2', 'Build: 2025-01-15') == ['CVE-2026-29116']


def test_version_based_cutoff_dates():
    assert _version_findings('IPC-HDBW23A0RN-ZS', 'Build: 2026-06-01') == []
    found = _version_findings('SD2A404XB-GNR', 'Build: 2025-05-01')
    assert 'CVE-2025-31702' in found       # cutoff 2025-07-01
    assert 'CVE-2025-31700' not in found   # cutoff 2025-04-16 already passed
    assert 'CVE-2025-31701' not in found
    assert _version_findings('TPC-AEBF5201-B', 'Build: 2024-06-01') == \
        ['CVE-2025-31702', 'CVE-2026-29116']


def test_2013_packet_layout():
    """The legacy packets must match the public PoCs byte for byte."""
    assert dvs.DVRIP_2013_DETECT == b'\xa1\x00\x00\x00' + b'\x00' * 28
    assert len(dvs.DVRIP_2013_USERS) == 32
    assert dvs.DVRIP_2013_USERS[8:12] == b'\x09\x00\x00\x00'
    assert dvs.DVRIP_2013_DDNS[8:16] == b'config\x00\x00'
    assert dvs.DVRIP_2013_DDNS[16:20] == b'\x8c\x00\x00\x00'
