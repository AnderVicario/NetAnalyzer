#!/usr/bin/env python3
"""Verify simulated Docker macvlan lab devices using nmap and protocol probes."""

import json
import re
import socket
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
ALL_LAB_PORTS = "22,80,443,445,554,631,3389,5000,5357,8008,8080,8443,9100"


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
                    xml_ok = r.status == 200 and "<friendlyName>" in body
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


def check_mdns(devices):
    print("\n=== 6. mDNS Verification (multicast PTR _services._dns-sd._udp.local + nmap) ===")
    targets = [d for d in devices if "MDNS" in d["protocols"]]
    found_ips = set()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.settimeout(0.5)
    try:
        query = build_mdns_ptr_query("_services._dns-sd._udp.local")
        sock.sendto(query, (MDNS_GROUP, MDNS_PORT))
        deadline = time.time() + 3.0
        while time.time() < deadline:
            try:
                _, addr = sock.recvfrom(4096)
                found_ips.add(addr[0])
            except socket.timeout:
                pass
    finally:
        sock.close()

    ok = True
    for d in targets:
        ip = d["ip"]
        in_mcast = ip in found_ips
        _, nmap_out = run_cmd(["nmap", "-sU", "-Pn", "-p", "5353", "--script", "dns-service-discovery", ip])
        nmap_ok = any(svc in nmap_out for svc in d["mdns_services"])
        passed = in_mcast or nmap_ok
        status = "PASS" if passed else "FAIL"
        if not passed:
            ok = False
        print(f"  [{status}] {d['name']:16s} ({ip}) multicast_reply={in_mcast} nmap_dns_sd={nmap_ok}")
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
