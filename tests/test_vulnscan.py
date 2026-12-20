"""
End-to-end tests for dahua_vulnscan.py: a mock Dahua device (DVRIP/DHIP/HTTP/
RTSP/ONVIF) is started on 127.0.0.1 and the fingerprinter, vulnerability
scanner and network scanner are run against it.

Ports used: 8080 (http), 5540 (rtsp), 15000 (dhip), 37777 (dvrip), 8899 (onvif)
- all unprivileged, remapped via port_map so no root is needed.
"""
import json
import socket
import threading
import time

import pytest

import dahua_vulnscan as dvs

PMAP = {'http': 8080, 'rtsp': 5540, 'dhip': 15000, 'dvrip': 37777,
        'onvif': 8899, 'https': 8443, 'dvrip_alt': 34567}

REALM = 'Login to dahua.2000:1958557123\r\n'
GEN2_DB = '#comment\n4:888888:4WzwxXxM:1:1:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0:0\n'
GEN3_DB = json.dumps({'Users': [
    {'Name': 'admin', 'Password': '94DB0778856B11C0D0F5455CCC0CE074', 'Group': 'admin'}]})


# ------------------------------------------------------------- mock device
def read_request(conn):
    """Read a complete HTTP request like a real server would."""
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


def _handle_dvrip(conn):
    data = conn.recv(1024)
    if data[0:2] == b'\xa0\x01':  # realm request
        body = REALM.encode('latin-1')
        hdr = b'\xff\x00\x00\x00' + dvs.p32be(len(body)) + b'\x00' * 4 + b'\x00' * 4 + \
            dvs.p32be(len(body)) + b'\x00' * 4 + b'\x00' * 4 + b'\x00' * 4 + b'\x00' * 4
        conn.sendall(hdr + body)
        data = conn.recv(1024)
        if data[0:2] == b'\xa0\x05':  # login -> reject with tries_left=5
            resp = b'\xff\x00\x00\x00' + dvs.p32be(0) + b'\x01\x00\x00\x00' + b'\x00' * 4 + \
                dvs.p32be(0) + b'\x00' * 4 + b'\x00' * 4 + b'\x00' * 4 + b'\x00\x05\x00\x00'
            conn.sendall(resp)


def _handle_dhip(conn):
    data = conn.recv(4096)
    if len(data) >= 32 and data[4:8] == b'DHIP':
        payload = data[32:].decode('latin-1', errors='replace')
        try:
            query = json.loads(payload)
        except ValueError:
            return
        params = query.get('params', {}) or {}
        if query.get('method') == 'global.login':
            if params.get('clientType') == 'NetKeyboard':
                reply = {'id': 1, 'params': {'keepAliveInterval': 60},
                         'result': True, 'session': 12345}
            elif params.get('loginType') == 'Loopback':
                reply = {'id': 1, 'params': {'keepAliveInterval': 60},
                         'result': True, 'session': 12345}
            else:
                reply = {'id': 1, 'error': {'code': 268632079, 'message': 'challenge'},
                         'params': {'random': '1958557123',
                                    'realm': 'Login to dahua.2000',
                                    'encryption': 'Default'},
                         'result': False, 'session': 999}
        else:
            reply = {'id': 1, 'result': False, 'session': 999,
                     'error': {'code': 1, 'message': 'no'}}
        body = json.dumps(reply).encode()
        hdr = b'\x20\x00\x00\x00DHIP' + dvs.p32be(reply.get('session', 0)) + \
            dvs.p32be(1) + dvs.p32be(len(body)) + dvs.p32be(0) + \
            dvs.p32be(len(body)) + dvs.p32be(0)
        conn.sendall(hdr + body)


def _handle_http(conn):
    conn.settimeout(2)
    data = read_request(conn)
    if not data:
        return
    text = data.decode('latin-1', errors='replace')
    first_line = text.split('\r\n')[0]
    try:
        path = first_line.split(' ')[1]
    except IndexError:
        return
    if path.startswith('/current_config/passwd'):
        body = GEN2_DB.encode('latin-1')
        conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n' % len(body) + body)
    elif path.startswith('/current_config/Account1'):
        body = GEN3_DB.encode('latin-1')
        conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n' % len(body) + body)
    else:
        conn.sendall(b'HTTP/1.1 401 Unauthorized\r\n'
                     b'WWW-Authenticate: Digest realm="Login to dahua.2000", nonce="abc"\r\n'
                     b'Content-Length: 0\r\n\r\n')


def _handle_rtsp(conn):
    conn.settimeout(2)
    data = conn.recv(4096)
    if not data:
        return
    text = data.decode('latin-1', errors='replace')
    if text.startswith('OPTIONS'):
        conn.sendall(b'RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, DESCRIBE\r\n'
                     b'Server: Rtsp Server/2.0\r\n\r\n')
    elif text.startswith('DESCRIBE'):
        sdp = b'v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\n' + b'x' * 60
        conn.sendall(b'RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/sdp\r\n'
                     b'Content-Length: %d\r\n\r\n' % len(sdp) + sdp)


def _handle_onvif(conn):
    conn.settimeout(2)
    data = read_request(conn)
    if not data:
        return
    text = data.decode('latin-1', errors='replace')
    if 'GetUsers' in text:
        body = (b'<s:Envelope><s:Body><GetUsersResponse>'
                b'<User><Username>admin</Username></User>'
                b'<User><Username>888888</Username></User>'
                b'</GetUsersResponse></s:Body></s:Envelope>')
        conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\n'
                     b'Content-Length: %d\r\n\r\n' % len(body) + body)
    elif 'GetDeviceInformation' in text:
        body = (b'<s:Envelope><s:Body><GetDeviceInformationResponse>'
                b'<Model>IPC-HDBW1320E</Model>'
                b'<SerialNumber>4L08A9DPAG00050</SerialNumber>'
                b'<FirmwareVersion>2.400.0000000.16.R, Build: 2017-08-31</FirmwareVersion>'
                b'</GetDeviceInformationResponse></s:Body></s:Envelope>')
        conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\n'
                     b'Content-Length: %d\r\n\r\n' % len(body) + body)
    else:
        body = b'<s:Envelope><s:Body><GetProfilesResponse/></s:Body></s:Envelope>'
        conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n' % len(body) + body)


MOCK_SERVICES = (
    (PMAP['dvrip'], _handle_dvrip),
    (PMAP['dhip'], _handle_dhip),
    (PMAP['http'], _handle_http),
    (PMAP['rtsp'], _handle_rtsp),
    (PMAP['onvif'], _handle_onvif),
)


@pytest.fixture(scope='module')
def mock_device():
    """Start the mock Dahua device for the whole module."""
    threads = []

    def serve(port, handler):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', port))
        srv.listen(5)
        srv.settimeout(30)
        while True:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                break
            try:
                handler(conn)
            except OSError:
                pass
            finally:
                conn.close()

    for port, handler in MOCK_SERVICES:
        thread = threading.Thread(target=serve, args=(port, handler), daemon=True)
        thread.start()
        threads.append(thread)
    time.sleep(0.4)
    yield PMAP
    # daemon threads die with the process


# ------------------------------------------------------------------- tests
def test_hash_vectors():
    """Known-answer vectors (from the original DahuaConsole test suite)."""
    assert dvs.dahua_gen1_hash('admin') == '6QNMIQGe'
    assert dvs.dahua_gen1_hash('888888') == '4WzwxXxM'
    assert dvs.dahua_gen1_hash('password') == 'mF95aD4o'
    assert dvs.dahua_gen1_hash('Tr1cky!Pa55') == '3LUWUmPn'
    assert dvs.dahua_gen2_md5_hash(
        'admin', 'admin', 'Login to ABCD', '1234567890') == '3DF03DBC9409480CF69E6EC80E7A231B'
    assert dvs.dahua_dvrip_md5_hash('admin', '9876', '6QNMIQGe') == \
        'E18B33EA51E4F8F0730DD82BB1D4655B'


def test_dhip_framing():
    proto = dvs.DahuaProto('127.0.0.1')
    query = {'id': 1, 'method': 'global.login', 'params': {}, 'session': 0}
    import json as _json
    packet = proto.dhip_packet(5, 7, _json.dumps(query))
    assert packet[:8] == b'\x20\x00\x00\x00DHIP'
    assert packet[8:12] == dvs.p32be(5)          # session
    assert packet[12:16] == dvs.p32be(7)         # call id
    assert packet[16:20] == packet[24:28]        # LEN fields match
    assert len(packet) == 32 + len(_json.dumps(query))


def test_fingerprint(mock_device):
    fp = dvs.DahuaFingerprint('127.0.0.1', timeout=3, port_map=mock_device).collect()
    assert fp['is_dahua'] is True
    assert fp['realm'] == 'dahua.2000'
    assert fp['model'] == 'IPC-HDBW1320E'
    assert fp['serial'] == '4L08A9DPAG00050'
    assert PMAP['dvrip'] in fp['open_ports']
    assert PMAP['dhip'] in fp['open_ports']


def test_vulnscan_all_checks(mock_device):
    scanner = dvs.VulnScanner('127.0.0.1', timeout=3, port_map=mock_device)
    fp, findings = scanner.run()
    cves = [f['cve'] for f in findings]

    assert 'CVE-2017-3223 / CVE-2017-7921 / CVE-2017-7927' in cves
    assert 'CVE-2021-33044' in cves
    assert 'CVE-2021-33045' in cves
    assert 'CVE-2021-33046' in cves          # firmware Build 2017-08-31 in range
    assert 'RTSP-UNAUTH' in cves
    assert 'ONVIF-UNAUTH' in cves

    # Gen2 user database parsed with admin flag
    f2017 = next(f for f in findings if 'CVE-2017' in f['cve'])
    users = f2017.get('users')
    assert users and any(
        u['username'] == '888888' and u['group'] == 'admin' for u in users)

    # mock rejects logins -> no default-cred false positive
    assert 'DEFAULT-CRED' not in cves

    # JSON export shape
    report = dvs.Report.to_json('127.0.0.1', fp, findings)
    assert report['summary']['Critical'] >= 4
    assert report['fingerprint']['model'] == 'IPC-HDBW1320E'


def test_netscan_finds_device(mock_device):
    scanner = dvs.NetScanner('127.0.0.1/32', threads=4, timeout=3)
    devices = scanner.scan()
    assert devices, 'network scanner did not find the mock device'
    assert devices[0]['is_dahua'] is True
    assert devices[0]['realm'] == 'dahua.2000'


def test_parse_targets():
    assert dvs.NetScanner('192.168.1.5').parse_targets() == ['192.168.1.5']
    assert len(dvs.NetScanner('192.168.1.0/30').parse_targets()) == 2  # .1 and .2
    assert dvs.NetScanner('10.0.0.1-10.0.0.3').parse_targets() == \
        ['10.0.0.1', '10.0.0.2', '10.0.0.3']
    assert dvs.NetScanner('1.2.3.4, 5.6.7.8').parse_targets() == ['1.2.3.4', '5.6.7.8']
    with pytest.raises(ValueError):
        dvs.NetScanner('10.0.0.0/8').parse_targets()  # too large
