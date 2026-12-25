#!/usr/bin/env python3
"""Verify simulated Docker macvlan lab devices using nmap and protocol probes."""

import json
import re
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.request
import uuid


MCAST_GROUP = "239.255.255.250"
WSD_PORT = 3702
SSDP_PORT = 1900
MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353
SNMP_PORT = 161
SNMP_OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
SNMP_OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
ALL_LAB_PORTS = "22,23,80,443,445,554,631,3389,5000,5357,8008,8080,8443,9100"


def run_cmd(cmd):
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    return proc.returncode, proc.stdout + proc.stderr


def check_icmp(devices):
    print("\n=== 1. ICMP & TTL Verification (nmap -sn -PE + ping) ===")
    ips = [d["ip"] for d in devices]
    _, nmap_out = run_cmd(["nmap", "-sn", "-PE", "--disable-arp-ping", "-oG", "-", *ips])
    up_ips = set(re.findall(r"Host:\s+([\d.]+)\s+\([^)]*\)\s+Status:\s+Up", nmap_out))

    ok = True
    for d in devices:
        ip = d["ip"]
        expect_up = d["icmp"]
        is_up = ip in up_ips
        ttl_val = None
        if is_up:
            _, pout = run_cmd(["ping", "-c", "1", "-W", "1", ip])
            m = re.search(r"ttl=(\d+)", pout, re.IGNORECASE)
            if m:
                ttl_val = int(m.group(1))
        ttl_ok = (not expect_up) or (ttl_val == d["ttl"])
        passed = (is_up == expect_up) and ttl_ok
        status = "PASS" if passed else "FAIL"
        if not passed:
            ok = False
        print(
            f"  [{status}] {d['name']:16s} ({ip}) "
            f"expected_icmp={expect_up} got_up={is_up} expected_ttl={d['ttl']} got_ttl={ttl_val}"
        )
    return ok


def check_tcp_ports(devices):
    print("\n=== 2. TCP Open Ports Verification (nmap -sT -Pn) ===")
    ips = [d["ip"] for d in devices]
    _, out = run_cmd(["nmap", "-sT", "-Pn", "-p", ALL_LAB_PORTS, "-oG", "-", *ips])

    found_ports = {}
    for line in out.splitlines():
        if line.startswith("Host:") and "Ports:" in line:
            m_ip = re.search(r"Host:\s+([\d.]+)", line)
            if not m_ip:
                continue
            ip = m_ip.group(1)
            open_p = sorted(int(p) for p in re.findall(r"(\d+)/open/tcp", line))
            found_ports[ip] = open_p

    ok = True
    for d in devices:
        ip = d["ip"]
        exp = sorted(d["expected_ports"])
        got = found_ports.get(ip, [])
        passed = set(exp).issubset(set(got))
        status = "PASS" if passed else "FAIL"
        if not passed:
            ok = False
        print(f"  [{status}] {d['name']:16s} ({ip}) expected={exp} got={got}")
    return ok


def check_netbios(devices):
    print("\n=== 3. NetBIOS NBSTAT Verification (nmap -sU -p 137 --script nbstat) ===")
    targets = [d for d in devices if "NETBIOS" in d["protocols"]]
    ok = True
    for d in targets:
        ip = d["ip"]
        _, out = run_cmd(["nmap", "-sU", "-Pn", "-p", "137", "--script", "nbstat", ip])
        name_ok = d["netbios_name"] in out
        mac_ok = d["mac"].upper() in out.upper()
        passed = name_ok and mac_ok
        status = "PASS" if passed else "FAIL"
        if not passed:
            ok = False
        print(
            f"  [{status}] {d['name']:16s} ({ip}) "
            f"name_found={name_ok} ({d['netbios_name']}) mac_found={mac_ok} ({d['mac']})"
        )
    return ok


def build_wsd_probe(ns, wsa_ns, to_addr, types_xml=""):
    body = f"<d:Probe>{types_xml}</d:Probe>" if types_xml else "<d:Probe/>"
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"'
        f' xmlns:wsa="{wsa_ns}" xmlns:d="{ns}">'
        '<soap:Header>'
        f'<wsa:Action>{ns}/Probe</wsa:Action>'
        f'<wsa:MessageID>urn:uuid:{uuid.uuid4()}</wsa:MessageID>'
        f'<wsa:To>{to_addr}</wsa:To>'
        '</soap:Header>'
        f'<soap:Body>{body}</soap:Body>'
        '</soap:Envelope>'
    ).encode("utf-8")


def check_wsd(devices):
    print("\n=== 4. WS-Discovery Verification (multicast Probe + nmap broadcast-wsdd-discover) ===")
    targets = [d for d in devices if "WSD" in d["protocols"]]
    found = {}

    probes = [
        build_wsd_probe(
            "http://schemas.xmlsoap.org/ws/2005/04/discovery",
            "http://schemas.xmlsoap.org/ws/2004/08/addressing",
            "urn:schemas-xmlsoap-org:ws:2005:04:discovery",
        ),
        build_wsd_probe(
            "http://schemas.xmlsoap.org/ws/2005/04/discovery",
            "http://schemas.xmlsoap.org/ws/2004/08/addressing",
            "urn:schemas-xmlsoap-org:ws:2005:04:discovery",
            '<d:Types xmlns:dn="http://www.onvif.org/ver10/network/wsdl">dn:NetworkVideoTransmitter</d:Types>',
        ),
        build_wsd_probe(
            "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01",
            "http://www.w3.org/2005/08/addressing",
            "urn:docs-oasis-open-org:ws-dd:ns:discovery:2009:01",
        ),
    ]

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(0.5)
    try:
        for p in probes:
            sock.sendto(p, (MCAST_GROUP, WSD_PORT))
            time.sleep(0.05)

        deadline = time.time() + 3.0
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(8192)
                found.setdefault(addr[0], []).append(data.decode("utf-8", errors="ignore"))
            except socket.timeout:
                pass
    finally:
        sock.close()

    # Also run nmap broadcast-wsdd-discover for cross-check
    _, nmap_out = run_cmd(["nmap", "--script", "broadcast-wsdd-discover", "--script-timeout", "8s"])
    nmap_found_count = sum(1 for d in targets if d["ip"] in nmap_out)
    print(f"  [INFO] nmap broadcast-wsdd-discover saw {nmap_found_count}/{len(targets)} WSD hosts")

    ok = True
    for d in targets:
        ip = d["ip"]
        resps = found.get(ip, [])
        passed = len(resps) > 0 and any("ProbeMatch" in r for r in resps)
        status = "PASS" if passed else "FAIL"
        if not passed:
            ok = False
        print(f"  [{status}] {d['name']:16s} ({ip}) responses={len(resps)} profile={d.get('wsd_profile')}")
    return ok


def check_ssdp(devices):
    print("\n=== 5. SSDP / UPnP Verification (M-SEARCH + description.xml + nmap broadcast-upnp-info) ===")
    targets = [d for d in devices if "SSDP" in d["protocols"]]
    found = {}

    msearch = (
        "M-SEARCH * HTTP/1.1\r\n"
        f"HOST: {MCAST_GROUP}:{SSDP_PORT}\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: ssdp:all\r\n"
        "\r\n"
    ).encode("utf-8")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(0.5)
    try:
        sock.sendto(msearch, (MCAST_GROUP, SSDP_PORT))
        deadline = time.time() + 3.0
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
                found.setdefault(addr[0], []).append(data.decode("utf-8", errors="ignore"))
            except socket.timeout:
                pass
    finally:
        sock.close()

    _, nmap_out = run_cmd(["nmap", "--script", "broadcast-upnp-info", "--script-timeout", "8s"])
    nmap_found_count = sum(1 for d in targets if d["ip"] in nmap_out)
    print(f"  [INFO] nmap broadcast-upnp-info saw {nmap_found_count}/{len(targets)} SSDP hosts")

    ok = True
    for d in targets:
        ip = d["ip"]
        resps = found.get(ip, [])
        loc = d["ssdp_location"]
        xml_ok = False
        if resps:
            try:
                with urllib.request.urlopen(loc, timeout=2.0) as r:
                    body = r.read().decode("utf-8", errors="ignore")
                    xml_ok = (
                        r.status == 200
                        and "<friendlyName>" in body
                        and "<manufacturer>" in body
                        and "<modelName>" in body
                    )
            except Exception:
                xml_ok = False
        passed = len(resps) > 0 and xml_ok
        status = "PASS" if passed else "FAIL"
        if not passed:
            ok = False
        print(f"  [{status}] {d['name']:16s} ({ip}) responses={len(resps)} xml_ok={xml_ok} ({loc})")
    return ok


def build_mdns_ptr_query(name):
    header = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("utf-8") for p in name.strip(".").split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", 12, 1)


def send_mdns_query_collect(query_bytes, wait_sec=2.0):
    responses = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.settimeout(0.4)
    try:
        sock.sendto(query_bytes, (MDNS_GROUP, MDNS_PORT))
        deadline = time.time() + wait_sec
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
                responses.setdefault(addr[0], []).append(data)
            except socket.timeout:
                pass
    finally:
        sock.close()
    return responses


def check_mdns(devices):
    print("\n=== 6. mDNS Verification (DNS-SD + companion-link + reverse PTR) ===")
    targets = [d for d in devices if "MDNS" in d["protocols"]]
    generic_resps = send_mdns_query_collect(build_mdns_ptr_query("_services._dns-sd._udp.local"), wait_sec=3.0)
    found_ips = set(generic_resps.keys())

    ok = True
    for d in targets:
        ip = d["ip"]
        mode = d.get("mdns_mode", "avahi")
        in_mcast = ip in found_ips

        if mode == "companion":
            direct_resps = send_mdns_query_collect(build_mdns_ptr_query("_companion-link._tcp.local"), wait_sec=2.0)
            payloads = direct_resps.get(ip, [])
            has_model = any(b"iPhone16,1" in p for p in payloads)
            hidden_from_generic = not in_mcast
            passed = hidden_from_generic and has_model
            status = "PASS" if passed else "FAIL"
            if not passed:
                ok = False
            print(
                f"  [{status}] {d['name']:16s} ({ip}) "
                f"mode=companion hidden_from_services={hidden_from_generic} companion_model_ok={has_model}"
            )
        elif mode == "reverse_only":
            rev_name = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
            rev_resps = send_mdns_query_collect(build_mdns_ptr_query(rev_name), wait_sec=2.0)
            payloads = rev_resps.get(ip, [])
            has_host = any(b"iPad-de-Lab" in p for p in payloads)
            hidden_from_generic = not in_mcast
            passed = hidden_from_generic and has_host
            status = "PASS" if passed else "FAIL"
            if not passed:
                ok = False
            print(
                f"  [{status}] {d['name']:16s} ({ip}) "
                f"mode=reverse_only hidden_from_services={hidden_from_generic} ptr_host_ok={has_host}"
            )
        else:
            _, nmap_out = run_cmd(["nmap", "-sU", "-Pn", "-p", "5353", "--script", "dns-service-discovery", ip])
            nmap_lower = nmap_out.lower()
            nmap_ok = any(svc.lower() in nmap_lower for svc in d["mdns_services"])
            passed = in_mcast or nmap_ok
            status = "PASS" if passed else "FAIL"
            if not passed:
                ok = False
            print(f"  [{status}] {d['name']:16s} ({ip}) mode=avahi multicast_reply={in_mcast} nmap_dns_sd={nmap_ok}")
    return ok


def _ber_len(length):
    if length < 0x80:
        return bytes([length])
    chunks = []
    v = length
    while v > 0:
        chunks.append(v & 0xFF)
        v >>= 8
    chunks.reverse()
    return bytes([0x80 | len(chunks)]) + bytes(chunks)


def _ber_tlv(tag, content):
    return bytes([tag & 0xFF]) + _ber_len(len(content)) + content


def _ber_int(value):
    if value == 0:
        return b"\x00"
    byte_len = (value.bit_length() + 8) // 8 if value >= 0 else ((~value).bit_length() + 8) // 8
    return value.to_bytes(byte_len, "big", signed=True)


def _ber_oid(oid):
    arcs = [int(p) for p in oid.strip(".").split(".")]
    out = bytearray()

    def enc_sub(val):
        tmp = [val & 0x7F]
        val >>= 7
        while val > 0:
            tmp.append((val & 0x7F) | 0x80)
            val >>= 7
        tmp.reverse()
        out.extend(tmp)

    enc_sub(arcs[0] * 40 + arcs[1])
    for arc in arcs[2:]:
        enc_sub(arc)
    return bytes(out)


def _ber_read_tlv(data, pos, end):
    if pos >= end:
        raise ValueError("EOF tag")
    tag = data[pos]
    pos += 1
    if pos >= end:
        raise ValueError("EOF length")
    first = data[pos]
    pos += 1
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise ValueError("Indefinite length")
    else:
        n = first & 0x7F
        if n > 4 or pos + n > end:
            raise ValueError("Bad length")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    if pos + length > end:
        raise ValueError("Truncated value")
    return tag, data[pos:pos + length], pos + length


def _ber_decode_oid(raw):
    pos = 0
    end = len(raw)

    def read_sub():
        nonlocal pos
        val = 0
        while True:
            if pos >= end:
                raise ValueError("Truncated OID")
            b = raw[pos]
            pos += 1
            val = (val << 7) | (b & 0x7F)
            if (b & 0x80) == 0:
                return val

    first = read_sub()
    arcs = [0, first] if first < 40 else ([1, first - 40] if first < 80 else [2, first - 80])
    while pos < end:
        arcs.append(read_sub())
    return ".".join(str(a) for a in arcs)


def build_snmp_get_request(version, community, request_id, oids):
    ver_int = 0 if version == "v1" else 1
    vbl = b"".join(_ber_tlv(0x30, _ber_tlv(0x06, _ber_oid(o)) + _ber_tlv(0x05, b"")) for o in oids)
    pdu = (
        _ber_tlv(0x02, _ber_int(request_id))
        + _ber_tlv(0x02, _ber_int(0))
        + _ber_tlv(0x02, _ber_int(0))
        + _ber_tlv(0x30, vbl)
    )
    msg = (
        _ber_tlv(0x02, _ber_int(ver_int))
        + _ber_tlv(0x04, community.encode("utf-8"))
        + _ber_tlv(0xA0, pdu)
    )
    return _ber_tlv(0x30, msg)


def parse_snmp_get_response(data, expected_req_id=None):
    try:
        tag, msg, _ = _ber_read_tlv(data, 0, len(data))
        if tag != 0x30:
            return None
        pos, end = 0, len(msg)
        vt, vr, pos = _ber_read_tlv(msg, pos, end)
        ct, _, pos = _ber_read_tlv(msg, pos, end)
        pt, pdu, _ = _ber_read_tlv(msg, pos, end)
        if vt != 0x02 or ct != 0x04 or pt != 0xA2:
            return None
        p_pos, p_end = 0, len(pdu)
        rt, rr, p_pos = _ber_read_tlv(pdu, p_pos, p_end)
        est, esr, p_pos = _ber_read_tlv(pdu, p_pos, p_end)
        eit, _, p_pos = _ber_read_tlv(pdu, p_pos, p_end)
        vblt, vbl, _ = _ber_read_tlv(pdu, p_pos, p_end)
        if rt != 0x02 or est != 0x02 or eit != 0x02 or vblt != 0x30:
            return None
        req_id = int.from_bytes(rr, "big", signed=True)
        if expected_req_id is not None and req_id != expected_req_id:
            return None
        error_status = int.from_bytes(esr, "big", signed=True)
        values = {}
        vb_pos, vb_end = 0, len(vbl)
        while vb_pos < vb_end:
            it, item, vb_pos = _ber_read_tlv(vbl, vb_pos, vb_end)
            if it != 0x30:
                return None
            ot, oraw, ipos = _ber_read_tlv(item, 0, len(item))
            if ot != 0x06:
                return None
            oid = _ber_decode_oid(oraw)
            val_tag, val_raw, _ = _ber_read_tlv(item, ipos, len(item))
            if val_tag == 0x04:
                values[oid] = val_raw.decode("utf-8", errors="ignore")
            elif val_tag == 0x06:
                values[oid] = _ber_decode_oid(val_raw)
        return {"error_status": error_status, "values": values}
    except (ValueError, IndexError):
        return None


def send_snmp_probe(ip, version, community, oids, timeout=1.5):
    req_id = uuid.uuid4().int & 0x3FFFFFFF
    pkt = build_snmp_get_request(version, community, req_id, oids)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (ip, SNMP_PORT))
        deadline = time.time() + timeout
        while time.time() < deadline:
            remaining = max(0.05, deadline - time.time())
            sock.settimeout(remaining)
            try:
                data, addr = sock.recvfrom(4096)
                if addr[0] != ip:
                    continue
                parsed = parse_snmp_get_response(data, req_id)
                if parsed is not None:
                    return parsed
            except socket.timeout:
                break
        return None
    finally:
        sock.close()


def check_snmp(devices):
    print("\n=== 7. SNMP Verification (UDP 161 probe + nmap snmp-sysdescr) ===")
    targets = [d for d in devices if "SNMP" in d["protocols"]]
    oids = [SNMP_OID_SYS_DESCR, SNMP_OID_SYS_NAME]
    ok = True

    for d in targets:
        ip = d["ip"]
        community = d.get("snmp_community", "public")
        versions = d.get("snmp_versions", ["v2c"])
        primary_ver = versions[0]

        pos_resp = send_snmp_probe(ip, primary_ver, community, oids)
        pos_ok = (
            pos_resp is not None
            and pos_resp["error_status"] == 0
            and bool(pos_resp["values"].get(SNMP_OID_SYS_DESCR))
            and bool(pos_resp["values"].get(SNMP_OID_SYS_NAME))
        )

        neg_resp = send_snmp_probe(ip, primary_ver, "wrongcommunity", oids, timeout=0.6)
        neg_ok = neg_resp is None

        ver_iso_ok = True
        if "v2c" not in versions:
            v2_resp = send_snmp_probe(ip, "v2c", community, oids, timeout=0.6)
            ver_iso_ok = v2_resp is None

        _, nmap_out = run_cmd([
            "nmap", "-sU", "-Pn", "-p", "161",
            "--script", "snmp-sysdescr",
            "--script-args", f"creds.snmp={community},snmp.version={primary_ver}",
            ip,
        ])
        expected_name = d.get("expected_hostname") or ""
        nmap_ok = (
            "System uptime:" in nmap_out
            or "System description" in nmap_out
            or "sysDescr" in nmap_out
            or (bool(expected_name) and expected_name.lower() in nmap_out.lower())
        )

        passed = pos_ok and neg_ok and ver_iso_ok and nmap_ok
        status = "PASS" if passed else "FAIL"
        if not passed:
            ok = False
        print(
            f"  [{status}] {d['name']:16s} ({ip}) "
            f"ver={primary_ver} pos_ok={pos_ok} wrong_comm_dropped={neg_ok} "
            f"ver_isolation_ok={ver_iso_ok} nmap_sysdescr={nmap_ok}"
        )
    return ok


def send_rdns_ptr_query(dns_server, target_ip, timeout=1.5):
    rev_name = ".".join(reversed(target_ip.split("."))) + ".in-addr.arpa"
    tx_id = uuid.uuid4().int & 0xFFFF
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("utf-8") for p in rev_name.split(".")) + b"\x00"
    pkt = header + qname + struct.pack("!HH", 12, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (dns_server, 53))
        data, _ = sock.recvfrom(1024)
        if len(data) < 12:
            return None, None
        resp_tx, flags = struct.unpack("!HH", data[:4])
        if resp_tx != tx_id:
            return None, None
        rcode = flags & 0x0F
        return rcode, data
    except OSError:
        return None, None
    finally:
        sock.close()


def check_rdns(devices):
    print("\n=== 8. Reverse DNS (PTR UDP 53) Verification ===")
    dns_server = "192.168.0.225"
    expected_map = {
        "192.168.0.221": b"workstation-01",
        "192.168.0.228": b"Galaxy-S24-Lab",
        "192.168.0.230": b"iPhone-de-Lab",
        "192.168.0.231": b"iPad-de-Lab",
    }
    ok = True
    for ip, exp in expected_map.items():
        rcode, raw = send_rdns_ptr_query(dns_server, ip)
        passed = rcode == 0 and raw is not None and exp in raw
        if not passed:
            ok = False
        print(f"  [{'PASS' if passed else 'FAIL'}] PTR {ip:15s} rcode={rcode} match={passed}")

    # Negative control: stealth-web must return NXDOMAIN (rcode=3)
    neg_rcode, _ = send_rdns_ptr_query(dns_server, "192.168.0.227")
    neg_ok = neg_rcode == 3
    if not neg_ok:
        ok = False
    print(f"  [{'PASS' if neg_ok else 'FAIL'}] PTR 192.168.0.227   (negative control) rcode={neg_rcode} expected=3")
    return ok


def _http_read_headers(ip, port, path, scheme, method, timeout=2.5):
    raw_sock = None
    sock = None
    try:
        raw_sock = socket.create_connection((ip, port), timeout=timeout)
        raw_sock.settimeout(timeout)
        cert_cn = None
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw_sock, server_hostname=ip)
            sock.settimeout(timeout)
            cert_der = sock.getpeercert(binary_form=True)
            cert_cn = "present" if cert_der else None
        else:
            sock = raw_sock

        host_hdr = ip if ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)) else f"{ip}:{port}"
        req = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            "User-Agent: LabVerifier\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("iso-8859-1")
        sock.sendall(req)

        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 16384:
            chunk = sock.recv(1024)
            if not chunk:
                break
            buf += chunk
        header_block = buf.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", errors="ignore")
        lines = header_block.splitlines()
        if not lines:
            return None, {}, cert_cn
        m = re.match(r"^HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0])
        status = int(m.group(1)) if m else None
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        return status, headers, cert_cn
    except (OSError, ssl.SSLError):
        return None, {}, None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        elif raw_sock is not None:
            try:
                raw_sock.close()
            except OSError:
                pass


def check_http_probes(devices):
    print("\n=== 9. HTTP/HTTPS Probes Verification (HEAD, 405->GET, 301, TLS) ===")
    ok = True
    for d in devices:
        probes = d.get("http_probes") or []
        for p in probes:
            ip = d["ip"]
            port = p["port"]
            path = p.get("path", "/")
            scheme = p.get("expected_scheme", "http")
            exp_method = p.get("expected_method", "HEAD")
            exp_status = p.get("expected_status", 200)
            exp_location = p.get("expected_location")
            exp_server = p.get("expected_server")
            exp_tls = p.get("expect_tls_cert", False)

            used_method = "HEAD"
            status, headers, cert_cn = _http_read_headers(ip, port, path, scheme, "HEAD")
            if status in (400, 405, 501) or status is None:
                used_method = "GET"
                status, headers, cert_cn = _http_read_headers(ip, port, path, scheme, "GET")

            method_ok = used_method == exp_method
            status_ok = status == exp_status
            loc_ok = (not exp_location) or (headers.get("location") == exp_location)
            srv_ok = (not exp_server) or (exp_server.lower() in headers.get("server", "").lower())
            tls_ok = (not exp_tls) or bool(cert_cn)

            passed = method_ok and status_ok and loc_ok and srv_ok and tls_ok
            if not passed:
                ok = False
            print(
                f"  [{'PASS' if passed else 'FAIL'}] {d['name']:16s} {scheme}://{ip}:{port}{path} "
                f"method={used_method}(exp {exp_method}) status={status}(exp {exp_status}) "
                f"server={headers.get('server')!r} loc_ok={loc_ok} tls_ok={tls_ok}"
            )

    # Cross-check with nmap http-headers script on linux-nas:80
    _, nmap_out = run_cmd(["nmap", "-Pn", "-p", "80", "--script", "http-headers", "192.168.0.225"])
    nmap_ok = "LabSim/synology-nas" in nmap_out
    print(f"  [INFO] nmap http-headers cross-check on 192.168.0.225:80 ok={nmap_ok}")
    return ok


def check_ssh_probes(devices):
    print("\n=== 10. SSH Auth Methods Verification (nmap ssh-auth-methods + banner) ===")
    targets = [d for d in devices if d.get("ssh_probe")]
    ok = True
    for d in targets:
        ip = d["ip"]
        cfg = d["ssh_probe"]
        port = cfg.get("port", 22)
        exp_methods = [m.lower() for m in cfg.get("expected_methods", [])]
        forbidden = [m.lower() for m in cfg.get("forbidden_methods", [])]
        exp_banner = cfg.get("expected_banner")

        _, nmap_out = run_cmd([
            "nmap", "-Pn", "-p", str(port),
            "--script", "ssh-auth-methods",
            "--script-args", "ssh.user=labprobe",
            ip,
        ])
        out_lower = nmap_out.lower()
        script_supported = "supported authentication methods" in out_lower

        if script_supported:
            methods_ok = all(m in out_lower for m in exp_methods)
            # Only check forbidden methods inside the ssh-auth-methods block
            auth_section = out_lower.split("supported authentication methods", 1)[1].split("banner", 1)[0]
            forbidden_ok = all(f not in auth_section for f in forbidden)
            banner_ok = (not exp_banner) or (exp_banner.lower() in out_lower)
            passed = methods_ok and forbidden_ok and banner_ok
            detail = f"methods_ok={methods_ok} forbidden_ok={forbidden_ok} banner_ok={banner_ok}"
        else:
            # Fallback banner check if nmap build lacks libssh2
            banner_line = ""
            try:
                with socket.create_connection((ip, port), timeout=2.0) as s:
                    s.settimeout(2.0)
                    banner_line = s.recv(256).decode("utf-8", errors="ignore").strip()
            except OSError:
                pass
            passed = banner_line.startswith("SSH-2.0-")
            detail = f"nmap_script_unavailable=true raw_banner={banner_line!r}"

        if not passed:
            ok = False
        print(f"  [{'PASS' if passed else 'FAIL'}] {d['name']:16s} ({ip}:{port}) {detail}")
    return ok


def check_telnet_probes(devices):
    print("\n=== 11. Telnet Verification (IAC login + silent Denon AVR) ===")
    targets = [d for d in devices if d.get("telnet_probe")]
    ok = True
    for d in targets:
        ip = d["ip"]
        cfg = d["telnet_probe"]
        port = cfg.get("port", 23)
        mode = cfg.get("mode", "")

        if mode == "iac_login":
            passed = False
            detail = ""
            try:
                with socket.create_connection((ip, port), timeout=2.0) as s:
                    s.settimeout(1.5)
                    raw_iac = s.recv(256)
                    has_iac = (255 in raw_iac and 253 in raw_iac and 24 in raw_iac)
                    # Reply WONT TERMINAL-TYPE (24), DONT ECHO (1), DONT SUPPRESS-GO-AHEAD (3)
                    s.sendall(bytes([255, 252, 24, 255, 254, 1, 255, 254, 3]))
                    banner = s.recv(1024).decode("utf-8", errors="ignore")
                    has_banner = "Cisco IOS Software" in banner and "Username:" in banner
                    passed = has_iac and has_banner
                    detail = f"iac_ok={has_iac} banner_ok={has_banner}"
            except OSError as e:
                detail = f"error={e}"
        elif mode == "denon_avr":
            passed = False
            detail = ""
            try:
                with socket.create_connection((ip, port), timeout=2.0) as s:
                    s.settimeout(0.6)
                    silent_connect = False
                    try:
                        chunk = s.recv(256)
                        silent_connect = len(chunk) == 0
                    except socket.timeout:
                        silent_connect = True

                    s.sendall(b"\r\n")
                    silent_crlf = False
                    try:
                        chunk2 = s.recv(256)
                        silent_crlf = len(chunk2) == 0
                    except socket.timeout:
                        silent_crlf = True

                    s.settimeout(1.0)
                    replies = {}
                    for q in ("PW?", "ZM?", "SI?", "MV?"):
                        s.sendall((q + "\r").encode("ascii"))
                        time.sleep(0.1)
                        replies[q] = s.recv(512).decode("ascii", errors="ignore").strip()

                    pw_ok = "PWSTANDBY" in replies.get("PW?", "")
                    zm_ok = "ZMOFF" in replies.get("ZM?", "")
                    si_ok = "SITV" in replies.get("SI?", "")
                    mv_ok = "MV575" in replies.get("MV?", "")
                    passed = silent_connect and silent_crlf and pw_ok and zm_ok and si_ok and mv_ok
                    detail = (
                        f"silent_connect={silent_connect} silent_crlf={silent_crlf} "
                        f"pw={pw_ok} zm={zm_ok} si={si_ok} mv={mv_ok}"
                    )
            except OSError as e:
                detail = f"error={e}"
        else:
            passed = False
            detail = f"unknown mode={mode}"

        if not passed:
            ok = False
        print(f"  [{'PASS' if passed else 'FAIL'}] {d['name']:16s} ({ip}:{port}) mode={mode} {detail}")
    return ok


def main():
    with open("/app/ground_truth.json", "r", encoding="utf-8") as f:
        truth = json.load(f)
    devices = truth["devices"]

    print(f"Verifying {len(devices)} simulated devices on {truth['subnet']}...")
    results = [
        ("ICMP/TTL", check_icmp(devices)),
        ("TCP Ports", check_tcp_ports(devices)),
        ("NetBIOS", check_netbios(devices)),
        ("WS-Discovery", check_wsd(devices)),
        ("SSDP/UPnP", check_ssdp(devices)),
        ("mDNS", check_mdns(devices)),
        ("SNMP", check_snmp(devices)),
        ("Reverse DNS", check_rdns(devices)),
        ("HTTP/HTTPS Probes", check_http_probes(devices)),
        ("SSH Auth Methods", check_ssh_probes(devices)),
        ("Telnet Banner/AVR", check_telnet_probes(devices)),
    ]

    print("\n=== SUMMARY ===")
    all_ok = True
    for name, passed in results:
        print(f"  {'PASS' if passed else 'FAIL'}  {name}")
        if not passed:
            all_ok = False

    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
