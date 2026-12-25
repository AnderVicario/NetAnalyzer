#!/usr/bin/env python3
"""Simulated LAN device responder supporting TCP, WS-Discovery, SSDP, NetBIOS, and SNMP."""

import os
import re
import socket
import ssl
import struct
import threading
import time
import uuid
import xml.etree.ElementTree as ET


MCAST_GROUP = "239.255.255.250"
WSD_PORT = 3702
SSDP_PORT = 1900
MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353
NETBIOS_PORT = 137
SNMP_PORT = 161
DNS_PORT = 53

OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_CONTACT = "1.3.6.1.2.1.1.4.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_SYS_LOCATION = "1.3.6.1.2.1.1.6.0"

SNMP_TAG_INTEGER = 0x02
SNMP_TAG_OCTET_STRING = 0x04
SNMP_TAG_NULL = 0x05
SNMP_TAG_OID = 0x06
SNMP_TAG_SEQUENCE = 0x30
SNMP_TAG_TIMETICKS = 0x43
SNMP_TAG_NO_SUCH_OBJECT = 0x80
SNMP_TAG_GET_REQUEST = 0xA0
SNMP_TAG_GET_RESPONSE = 0xA2

NS_WSD_2005 = "http://schemas.xmlsoap.org/ws/2005/04/discovery"
NS_WSD_2009 = "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01"
NS_WSA_2004 = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
NS_WSA_2005 = "http://www.w3.org/2005/08/addressing"


def get_env_bool(name, default=False):
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def get_device_mac():
    mac = os.getenv("DEVICE_MAC", "").strip()
    if mac:
        return mac.upper()
    try:
        with open("/sys/class/net/eth0/address", "r", encoding="utf-8") as f:
            return f.read().strip().upper()
    except OSError:
        return "02:42:AC:10:00:FF"


def mac_to_bytes(mac):
    cleaned = re.sub(r"[:\-.\s]", "", mac)
    if len(cleaned) == 12:
        try:
            return bytes.fromhex(cleaned)
        except ValueError:
            pass
    return b"\x02\x42\xac\x10\x00\xff"


def build_upnp_description_xml(ip, hostname, ssdp_profile, device_uuid):
    if ssdp_profile == "smart-tv":
        upnp_port = 8008
        device_type = "urn:schemas-upnp-org:device:MediaRenderer:1"
        friendly_name = "LivingRoom TV"
        manufacturer = "Sony"
        model_name = "BRAVIA-XR-55"
        serial = "TV-LAB-0004"
        services_xml = (
            '    <serviceList>\n'
            '      <service>\n'
            '        <serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType>\n'
            '        <serviceId>urn:upnp-org:serviceId:AVTransport</serviceId>\n'
            '        <SCPDURL>/AVTransport.xml</SCPDURL>\n'
            '        <controlURL>/AVTransport/control</controlURL>\n'
            '        <eventSubURL>/AVTransport/event</eventSubURL>\n'
            '      </service>\n'
            '      <service>\n'
            '        <serviceType>urn:schemas-upnp-org:service:RenderingControl:1</serviceType>\n'
            '        <serviceId>urn:upnp-org:serviceId:RenderingControl</serviceId>\n'
            '        <SCPDURL>/RenderingControl.xml</SCPDURL>\n'
            '        <controlURL>/RenderingControl/control</controlURL>\n'
            '        <eventSubURL>/RenderingControl/event</eventSubURL>\n'
            '      </service>\n'
            '    </serviceList>\n'
        )
    else:
        upnp_port = 5000
        device_type = "urn:schemas-upnp-org:device:MediaServer:1"
        friendly_name = "SYNOLOGY-NAS"
        manufacturer = "Synology"
        model_name = "DS920+"
        serial = "NAS-LAB-0005"
        services_xml = (
            '    <serviceList>\n'
            '      <service>\n'
            '        <serviceType>urn:schemas-upnp-org:service:ContentDirectory:1</serviceType>\n'
            '        <serviceId>urn:upnp-org:serviceId:ContentDirectory</serviceId>\n'
            '        <SCPDURL>/ContentDirectory.xml</SCPDURL>\n'
            '        <controlURL>/ContentDirectory/control</controlURL>\n'
            '        <eventSubURL>/ContentDirectory/event</eventSubURL>\n'
            '      </service>\n'
            '    </serviceList>\n'
        )

    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<root xmlns="urn:schemas-upnp-org:device-1-0">\n'
        '  <specVersion><major>1</major><minor>0</minor></specVersion>\n'
        f'  <URLBase>http://{ip}:{upnp_port}/</URLBase>\n'
        '  <device>\n'
        f'    <deviceType>{device_type}</deviceType>\n'
        f'    <friendlyName>{friendly_name}</friendlyName>\n'
        f'    <manufacturer>{manufacturer}</manufacturer>\n'
        f'    <modelName>{model_name}</modelName>\n'
        f'    <serialNumber>{serial}</serialNumber>\n'
        f'    <UDN>uuid:{device_uuid}</UDN>\n'
        f'    <presentationURL>http://{ip}:{upnp_port}/</presentationURL>\n'
        f'{services_xml}'
        '  </device>\n'
        '</root>\n'
    )


def parse_port_set(raw):
    ports = set()
    if not raw:
        return ports
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            ports.add(int(item))
        except ValueError:
            pass
    return ports


def handle_telnet_client(conn, telnet_mode):
    if telnet_mode == "iac_login":
        # Send RFC 854 IAC negotiation: DO TERMINAL-TYPE (24), WILL ECHO (1), WILL SUPPRESS-GO-AHEAD (3)
        conn.sendall(bytes([255, 253, 24, 255, 251, 1, 255, 251, 3]))
        conn.settimeout(1.0)
        try:
            conn.recv(512)
        except socket.timeout:
            pass
        banner = (
            "\x1b[1;36mCisco IOS Software, C2960 Lab Switch\x1b[0m\r\n"
            "User Access Verification\r\n"
            "Username: "
        )
        conn.sendall(banner.encode("utf-8"))
        conn.settimeout(0.8)
        try:
            cmd = conn.recv(256).decode("utf-8", errors="ignore").strip()
            if cmd and cmd.lower() == "help":
                conn.sendall(b"Available commands: help, exit\r\nUsername: ")
        except socket.timeout:
            pass
        return

    if telnet_mode == "denon_avr":
        # Silent on connect and after CRLF; responds only to Denon/Marantz AVR queries
        conn.settimeout(4.0)
        cmd_buf = ""
        deadline = time.time() + 5.0
        while time.time() < deadline:
            remaining = max(0.1, deadline - time.time())
            conn.settimeout(remaining)
            try:
                chunk = conn.recv(256)
            except socket.timeout:
                break
            if not chunk:
                break
            for b in chunk:
                if b == 13:  # CR
                    cmd = cmd_buf.strip().upper()
                    cmd_buf = ""
                    if cmd == "PW?":
                        conn.sendall(b"PWSTANDBY\r")
                    elif cmd == "ZM?":
                        conn.sendall(b"ZMOFF\r")
                    elif cmd == "SI?":
                        conn.sendall(b"SITV\rSVOFF\r")
                    elif cmd == "MV?":
                        conn.sendall(b"MV575\rMVMAX 91\r")
                elif b != 10:  # ignore LF
                    cmd_buf += chr(b)
        return

    conn.sendall(b"LabSim Telnet\r\nLogin: ")


def handle_tcp_client(conn, port, ip, hostname, ssdp_profile, device_uuid, tcp_opts, ssl_context):
    active_conn = conn
    try:
        conn.settimeout(2.5)
        if port == 22:
            conn.sendall(b"SSH-2.0-OpenSSH_9.2p1 LabSim\r\n")
            return

        if port == 23:
            handle_telnet_client(conn, tcp_opts.get("telnet_mode", ""))
            return

        if port in (443, 8443) and ssl_context is not None:
            active_conn = ssl_context.wrap_socket(conn, server_side=True)
            active_conn.settimeout(2.5)

        if port in (80, 443, 5000, 8008, 8080, 8443):
            try:
                data = active_conn.recv(4096).decode("utf-8", errors="ignore")
            except socket.timeout:
                data = ""
            if not data:
                return
            first_line = data.splitlines()[0] if data.splitlines() else ""
            parts = first_line.split()
            method = parts[0].upper() if len(parts) >= 1 else "GET"
            path = parts[1] if len(parts) >= 2 else "/"
            server_header = tcp_opts.get("http_server_header") or f"LabSim/{hostname}"
            is_head = (method == "HEAD")

            if port in tcp_opts.get("http_redirect_ports", set()):
                location = f"https://{ip}/"
                body = (
                    f"<html><head><title>301 Moved</title></head>"
                    f"<body>Moved to <a href=\"{location}\">{location}</a></body></html>\n"
                ).encode("utf-8")
                resp = (
                    "HTTP/1.1 301 Moved Permanently\r\n"
                    f"Server: {server_header}\r\n"
                    f"Location: {location}\r\n"
                    "Content-Type: text/html; charset=utf-8\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                ).encode("utf-8")
                if not is_head:
                    resp += body
                active_conn.sendall(resp)
                return

            if is_head and port in tcp_opts.get("http_no_head_ports", set()):
                body = b"Method Not Allowed\n"
                resp = (
                    "HTTP/1.1 405 Method Not Allowed\r\n"
                    f"Server: {server_header}\r\n"
                    "Allow: GET\r\n"
                    "Content-Type: text/plain; charset=utf-8\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                ).encode("utf-8")
                active_conn.sendall(resp)
                return

            if "description.xml" in path and ssdp_profile:
                body = build_upnp_description_xml(ip, hostname, ssdp_profile, device_uuid).encode("utf-8")
                ctype = "text/xml; charset=utf-8"
            else:
                scheme = "https" if port in (443, 8443) else "http"
                body = (
                    f"<html><head><title>{hostname}</title></head>"
                    f"<body><h1>{hostname} ({scheme}://{ip}:{port})</h1></body></html>\n"
                ).encode("utf-8")
                ctype = "text/html; charset=utf-8"

            resp = (
                "HTTP/1.1 200 OK\r\n"
                f"Server: {server_header}\r\n"
                f"Content-Type: {ctype}\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("utf-8")
            if not is_head:
                resp += body
            active_conn.sendall(resp)
    except (OSError, ssl.SSLError):
        pass
    finally:
        try:
            active_conn.close()
        except OSError:
            pass
        if active_conn is not conn:
            try:
                conn.close()
            except OSError:
                pass


def start_tcp_listener(port, ip, hostname, ssdp_profile, device_uuid, tcp_opts, ssl_context):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(32)
    tls_note = " (TLS)" if port in (443, 8443) and ssl_context is not None else ""
    print(f"[tcp] Listening on {ip}:{port}{tls_note}", flush=True)
    while True:
        try:
            conn, _ = srv.accept()
            t = threading.Thread(
                target=handle_tcp_client,
                args=(conn, port, ip, hostname, ssdp_profile, device_uuid, tcp_opts, ssl_context),
                daemon=True,
            )
            t.start()
        except OSError:
            break


def parse_wsd_probe(xml_text):
    """Returns (is_probe, discovery_ns, message_id, types_text)."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return False, NS_WSD_2005, None, ""

    is_probe = False
    disc_ns = NS_WSD_2005
    message_id = None
    types_text = ""

    for elem in root.iter():
        tag = elem.tag
        if "}" in tag:
            ns, local = tag[1:].split("}", 1)
        else:
            ns, local = "", tag

        if local == "Probe":
            is_probe = True
            if ns in (NS_WSD_2005, NS_WSD_2009):
                disc_ns = ns
        elif local == "MessageID" and elem.text:
            message_id = elem.text.strip()
        elif local == "Types" and elem.text:
            types_text = elem.text.strip()

    return is_probe, disc_ns, message_id, types_text


def build_wsd_probe_match(disc_ns, relates_to, endpoint_uuid, ip, mac, profile):
    if disc_ns == NS_WSD_2009:
        wsa_ns = NS_WSA_2005
        relates_to_attr = ""
    else:
        wsa_ns = NS_WSA_2004
        relates_to_attr = ""

    extra_ns = ""
    if profile == "windows":
        extra_ns = (
            ' xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof"'
            ' xmlns:pub="http://schemas.microsoft.com/windows/pub/2005/07"'
        )
        types = "wsdp:Device pub:Computer"
        scopes = ""
        xaddrs = f"http://{ip}:5357/{endpoint_uuid}"
    elif profile == "onvif":
        extra_ns = ' xmlns:dn="http://www.onvif.org/ver10/network/wsdl"'
        types = "dn:NetworkVideoTransmitter"
        scopes = (
            "onvif://www.onvif.org/type/video_encoder "
            "onvif://www.onvif.org/name/Front%20Door%20Cam "
            "onvif://www.onvif.org/hardware/IPC-HDW2431T "
            "onvif://www.onvif.org/manufacturer/Hikvision "
            f"onvif://www.onvif.org/MAC/{mac}"
        )
        xaddrs = (
            f"http://{ip}:80/onvif/device_service "
            f"http://{ip}:8080/onvif/device_service"
        )
    else:  # printer
        extra_ns = ' xmlns:wprt="http://schemas.microsoft.com/windows/2006/08/wdp/print"'
        types = "wprt:PrintDeviceType"
        scopes = "urn:printer/name/wsd-printer urn:printer/model/HP%20LaserJet%20Pro%20M404dn"
        xaddrs = f"http://{ip}:80/WSD/DEVICE https://{ip}:443/WSD/DEVICE"

    scopes_elem = f"<d:Scopes>{scopes}</d:Scopes>" if scopes else ""
    relates_elem = (
        f"<wsa:RelatesTo{relates_to_attr}>{relates_to}</wsa:RelatesTo>"
        if relates_to
        else ""
    )

    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<soap:Envelope'
        ' xmlns:soap="http://www.w3.org/2003/05/soap-envelope"'
        f' xmlns:wsa="{wsa_ns}"'
        f' xmlns:d="{disc_ns}"'
        f'{extra_ns}>'
        '<soap:Header>'
        f'<wsa:Action>{disc_ns}/ProbeMatches</wsa:Action>'
        f'<wsa:MessageID>urn:uuid:{uuid.uuid4()}</wsa:MessageID>'
        f'{relates_elem}'
        f'<wsa:To>{wsa_ns}/role/anonymous</wsa:To>'
        '</soap:Header>'
        '<soap:Body>'
        '<d:ProbeMatches>'
        '<d:ProbeMatch>'
        '<wsa:EndpointReference>'
        f'<wsa:Address>urn:uuid:{endpoint_uuid}</wsa:Address>'
        '</wsa:EndpointReference>'
        f'<d:Types>{types}</d:Types>'
        f'{scopes_elem}'
        f'<d:XAddrs>{xaddrs}</d:XAddrs>'
        '<d:MetadataVersion>1</d:MetadataVersion>'
        '</d:ProbeMatch>'
        '</d:ProbeMatches>'
        '</soap:Body>'
        '</soap:Envelope>'
    )


def run_wsd_responder(ip, mac, profile, endpoint_uuid):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("", WSD_PORT))
    mreq = struct.pack("4s4s", socket.inet_aton(MCAST_GROUP), socket.inet_aton(ip))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    print(f"[wsd] Listening on {MCAST_GROUP}:{WSD_PORT} profile={profile}", flush=True)

    while True:
        try:
            data, addr = sock.recvfrom(8192)
            text = data.decode("utf-8", errors="ignore")
            is_probe, disc_ns, msg_id, types_text = parse_wsd_probe(text)
            if not is_probe:
                continue

            if profile == "onvif":
                # Only answer explicit ONVIF NetworkVideoTransmitter probes
                if "NetworkVideoTransmitter" not in types_text:
                    continue
            elif profile == "windows":
                if types_text and not any(k in types_text for k in ("Computer", "Device")):
                    continue
            elif profile == "printer":
                if types_text and not any(k in types_text for k in ("Print", "Device")):
                    continue

            reply = build_wsd_probe_match(disc_ns, msg_id, endpoint_uuid, ip, mac, profile)
            sock.sendto(reply.encode("utf-8"), addr)
            print(f"[wsd] Replied ({profile}) to {addr[0]}:{addr[1]}", flush=True)
        except OSError as e:
            print(f"[wsd] Socket error: {e}", flush=True)


def run_ssdp_responder(ip, profile, device_uuid):
    if profile == "smart-tv":
        location = f"http://{ip}:8008/description.xml"
        server = "Linux/5.15 UPnP/1.1 LivingRoomTV/2.0"
        services = [
            "upnp:rootdevice",
            "urn:schemas-upnp-org:device:MediaRenderer:1",
            "urn:dial-multiscreen-org:service:dial:1",
        ]
    else:  # linux-nas
        location = f"http://{ip}:5000/description.xml"
        server = "Linux/6.1 UPnP/1.1 SynologyDS920+/1.0"
        services = [
            "upnp:rootdevice",
            "urn:schemas-upnp-org:service:ContentDirectory:1",
        ]

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("", SSDP_PORT))
    mreq = struct.pack("4s4s", socket.inet_aton(MCAST_GROUP), socket.inet_aton(ip))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    print(f"[ssdp] Listening on {MCAST_GROUP}:{SSDP_PORT} profile={profile}", flush=True)

    while True:
        try:
            data, addr = sock.recvfrom(4096)
            text = data.decode("utf-8", errors="ignore")
            if not text.startswith("M-SEARCH"):
                continue

            match = re.search(r"(?im)^ST:\s*(.+?)\s*$", text)
            if not match:
                continue
            st_req = match.group(1).strip()

            targets = []
            if st_req == "ssdp:all":
                targets = services
            elif st_req in services:
                targets = [st_req]

            for st in targets:
                usn = f"uuid:{device_uuid}" if st == "upnp:rootdevice" else f"uuid:{device_uuid}::{st}"
                resp = (
                    "HTTP/1.1 200 OK\r\n"
                    "CACHE-CONTROL: max-age=1800\r\n"
                    "EXT:\r\n"
                    f"LOCATION: {location}\r\n"
                    f"SERVER: {server}\r\n"
                    f"ST: {st}\r\n"
                    f"USN: {usn}\r\n"
                    "\r\n"
                )
                sock.sendto(resp.encode("utf-8"), addr)
            if targets:
                print(f"[ssdp] Replied ({profile}) for ST={st_req} to {addr[0]}:{addr[1]}", flush=True)
        except OSError as e:
            print(f"[ssdp] Socket error: {e}", flush=True)


def parse_dns_name_raw(data, offset):
    start = offset
    while offset < len(data):
        length = data[offset]
        offset += 1
        if length == 0:
            return data[start:offset], offset
        if (length & 0xC0) == 0xC0:
            offset += 1
            return data[start:offset], offset
        offset += length
    return data[start:offset], offset


def build_nbstat_response(tx_id, raw_qname, netbios_name, mac_bytes):
    # RFC 1002 NBSTAT positive response
    header = struct.pack("!HHHHHH", tx_id, 0x8400, 0, 1, 0, 0)

    def pad_name(name):
        b = name.upper().encode("ascii", errors="ignore")[:15]
        return b.ljust(15, b" ")

    entry_host = pad_name(netbios_name) + bytes([0x00]) + struct.pack("!H", 0x0400)  # Unique
    entry_group = pad_name("WORKGROUP") + bytes([0x00]) + struct.pack("!H", 0x8400)  # Group

    stats = mac_bytes + (b"\x00" * 40)
    rdata = bytes([2]) + entry_host + entry_group + stats

    rr_header = raw_qname + struct.pack("!HHIH", 0x0021, 0x0001, 0, len(rdata))
    return header + rr_header + rdata


def run_netbios_responder(ip, mac, netbios_name):
    mac_bytes = mac_to_bytes(mac)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", NETBIOS_PORT))
    print(f"[netbios] Listening on {ip}:{NETBIOS_PORT} name={netbios_name} mac={mac}", flush=True)

    while True:
        try:
            data, addr = sock.recvfrom(2048)
            if len(data) < 12:
                continue
            tx_id, flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", data[:12])
            if (flags & 0x8000) != 0 or qdcount < 1:
                continue
            raw_qname, offset = parse_dns_name_raw(data, 12)
            if offset + 4 > len(data):
                continue
            qtype, _ = struct.unpack("!HH", data[offset:offset + 4])
            if qtype != 0x0021:
                continue

            resp = build_nbstat_response(tx_id, raw_qname, netbios_name, mac_bytes)
            sock.sendto(resp, addr)
            print(f"[netbios] Replied ({netbios_name}) to {addr[0]}:{addr[1]}", flush=True)
        except OSError as e:
            print(f"[netbios] Socket error: {e}", flush=True)


def ber_encode_length(length):
    if length < 0x80:
        return bytes([length])
    chunks = []
    val = length
    while val > 0:
        chunks.append(val & 0xFF)
        val >>= 8
    chunks.reverse()
    return bytes([0x80 | len(chunks)]) + bytes(chunks)


def ber_encode_tlv(tag, content):
    return bytes([tag & 0xFF]) + ber_encode_length(len(content)) + content


def ber_encode_int(value):
    if value == 0:
        return b"\x00"
    if value > 0:
        byte_len = (value.bit_length() + 8) // 8
        return value.to_bytes(byte_len, "big", signed=True)
    byte_len = ((~value).bit_length() + 8) // 8
    return value.to_bytes(byte_len, "big", signed=True)


def ber_encode_uint(value):
    if value < 0:
        value = 0
    if value == 0:
        return b"\x00"
    raw = []
    v = value
    while v > 0:
        raw.append(v & 0xFF)
        v >>= 8
    raw.reverse()
    if raw[0] & 0x80:
        raw.insert(0, 0x00)
    return bytes(raw)


def _ber_encode_base128(value):
    parts = [value & 0x7F]
    value >>= 7
    while value > 0:
        parts.append((value & 0x7F) | 0x80)
        value >>= 7
    parts.reverse()
    return bytes(parts)


def ber_encode_oid(oid):
    arcs = [int(p) for p in oid.strip(".").split(".") if p != ""]
    if len(arcs) < 2:
        raise ValueError(f"Invalid OID: {oid}")
    out = bytearray(_ber_encode_base128(arcs[0] * 40 + arcs[1]))
    for arc in arcs[2:]:
        out.extend(_ber_encode_base128(arc))
    return bytes(out)


def ber_read_tlv(data, pos, end):
    if pos >= end:
        raise ValueError("Unexpected end of BER data (tag)")
    tag = data[pos]
    pos += 1
    if pos >= end:
        raise ValueError("Unexpected end of BER data (length)")
    first = data[pos]
    pos += 1
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise ValueError("Indefinite BER length not supported")
    else:
        num_bytes = first & 0x7F
        if num_bytes > 4 or pos + num_bytes > end:
            raise ValueError("Invalid BER length bytes")
        length = int.from_bytes(data[pos:pos + num_bytes], "big", signed=False)
        pos += num_bytes
    val_end = pos + length
    if val_end > end:
        raise ValueError("BER value exceeds buffer bounds")
    return tag, data[pos:val_end], val_end


def ber_decode_int(raw):
    if not raw or len(raw) > 8:
        raise ValueError("Invalid BER integer length")
    return int.from_bytes(raw, "big", signed=True)


def ber_decode_oid(raw):
    if not raw:
        raise ValueError("Empty OID")
    pos = 0
    end = len(raw)

    def read_subid():
        nonlocal pos
        val = 0
        count = 0
        while True:
            if pos >= end or count >= 9:
                raise ValueError("Malformed OID sub-identifier")
            b = raw[pos]
            pos += 1
            count += 1
            val = (val << 7) | (b & 0x7F)
            if (b & 0x80) == 0:
                return val

    first = read_subid()
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    while pos < end:
        arcs.append(read_subid())
        if len(arcs) > 128:
            raise ValueError("OID too long")
    return ".".join(str(a) for a in arcs)


def handle_snmp_request(data, community, allowed_versions, mib_values, start_time):
    try:
        tag, msg_bytes, _ = ber_read_tlv(data, 0, len(data))
        if tag != SNMP_TAG_SEQUENCE:
            return None

        pos = 0
        end = len(msg_bytes)

        v_tag, v_raw, pos = ber_read_tlv(msg_bytes, pos, end)
        if v_tag != SNMP_TAG_INTEGER:
            return None
        version = ber_decode_int(v_raw)
        version_name = "v1" if version == 0 else ("v2c" if version == 1 else None)
        if version_name is None or version_name not in allowed_versions:
            return None

        c_tag, c_raw, pos = ber_read_tlv(msg_bytes, pos, end)
        if c_tag != SNMP_TAG_OCTET_STRING:
            return None
        req_community = c_raw.decode("utf-8", errors="strict")
        if req_community != community:
            return None

        pdu_tag, pdu_bytes, _ = ber_read_tlv(msg_bytes, pos, end)
        if pdu_tag != SNMP_TAG_GET_REQUEST:
            return None

        p_pos = 0
        p_end = len(pdu_bytes)
        r_tag, r_raw, p_pos = ber_read_tlv(pdu_bytes, p_pos, p_end)
        if r_tag != SNMP_TAG_INTEGER:
            return None
        request_id = ber_decode_int(r_raw)

        # Skip error-status and error-index
        es_tag, _, p_pos = ber_read_tlv(pdu_bytes, p_pos, p_end)
        ei_tag, _, p_pos = ber_read_tlv(pdu_bytes, p_pos, p_end)
        if es_tag != SNMP_TAG_INTEGER or ei_tag != SNMP_TAG_INTEGER:
            return None

        vbl_tag, vbl_bytes, _ = ber_read_tlv(pdu_bytes, p_pos, p_end)
        if vbl_tag != SNMP_TAG_SEQUENCE:
            return None

        requested_oids = []
        vb_pos = 0
        vb_end = len(vbl_bytes)
        while vb_pos < vb_end:
            item_tag, item_bytes, vb_pos = ber_read_tlv(vbl_bytes, vb_pos, vb_end)
            if item_tag != SNMP_TAG_SEQUENCE:
                return None
            oid_tag, oid_raw, _ = ber_read_tlv(item_bytes, 0, len(item_bytes))
            if oid_tag != SNMP_TAG_OID:
                return None
            requested_oids.append(ber_decode_oid(oid_raw))

        uptime_ticks = 123456 + max(0, int((time.monotonic() - start_time) * 100))
        error_status = 0
        error_index = 0
        out_varbinds = bytearray()

        for idx, oid in enumerate(requested_oids, start=1):
            encoded_oid = ber_encode_tlv(SNMP_TAG_OID, ber_encode_oid(oid))
            if oid == OID_SYS_UPTIME:
                val_tlv = ber_encode_tlv(SNMP_TAG_TIMETICKS, ber_encode_uint(uptime_ticks))
            elif oid in mib_values:
                val_tag, val_str = mib_values[oid]
                if val_tag == SNMP_TAG_OID:
                    val_tlv = ber_encode_tlv(SNMP_TAG_OID, ber_encode_oid(val_str))
                else:
                    val_tlv = ber_encode_tlv(SNMP_TAG_OCTET_STRING, val_str.encode("utf-8"))
            else:
                if version == 0:
                    if error_status == 0:
                        error_status = 2  # noSuchName
                        error_index = idx
                    val_tlv = ber_encode_tlv(SNMP_TAG_NULL, b"")
                else:
                    val_tlv = ber_encode_tlv(SNMP_TAG_NO_SUCH_OBJECT, b"")

            out_varbinds.extend(ber_encode_tlv(SNMP_TAG_SEQUENCE, encoded_oid + val_tlv))

        resp_pdu_content = (
            ber_encode_tlv(SNMP_TAG_INTEGER, ber_encode_int(request_id))
            + ber_encode_tlv(SNMP_TAG_INTEGER, ber_encode_int(error_status))
            + ber_encode_tlv(SNMP_TAG_INTEGER, ber_encode_int(error_index))
            + ber_encode_tlv(SNMP_TAG_SEQUENCE, bytes(out_varbinds))
        )
        msg_content = (
            ber_encode_tlv(SNMP_TAG_INTEGER, ber_encode_int(version))
            + ber_encode_tlv(SNMP_TAG_OCTET_STRING, req_community.encode("utf-8"))
            + ber_encode_tlv(SNMP_TAG_GET_RESPONSE, resp_pdu_content)
        )
        return ber_encode_tlv(SNMP_TAG_SEQUENCE, msg_content)
    except (ValueError, UnicodeDecodeError):
        return None


def run_snmp_responder(
    ip, community, allowed_versions, sys_descr, sys_oid, sys_name, sys_contact, sys_location
):
    mib_values = {
        OID_SYS_DESCR: (SNMP_TAG_OCTET_STRING, sys_descr),
        OID_SYS_OBJECT_ID: (SNMP_TAG_OID, sys_oid),
        OID_SYS_CONTACT: (SNMP_TAG_OCTET_STRING, sys_contact),
        OID_SYS_NAME: (SNMP_TAG_OCTET_STRING, sys_name),
        OID_SYS_LOCATION: (SNMP_TAG_OCTET_STRING, sys_location),
    }
    start_time = time.monotonic()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", SNMP_PORT))
    versions_str = ",".join(sorted(allowed_versions))
    print(
        f"[snmp] Listening on {ip}:{SNMP_PORT} community={community} versions={versions_str} sysName={sys_name}",
        flush=True,
    )

    while True:
        try:
            data, addr = sock.recvfrom(4096)
            reply = handle_snmp_request(data, community, allowed_versions, mib_values, start_time)
            if reply is not None:
                sock.sendto(reply, addr)
                print(f"[snmp] Replied ({sys_name}) to {addr[0]}:{addr[1]}", flush=True)
        except OSError as e:
            print(f"[snmp] Socket error: {e}", flush=True)


def encode_mdns_name(name):
    cleaned = name.strip(".")
    out = bytearray()
    for label in cleaned.split("."):
        encoded = label.encode("utf-8")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def decode_mdns_name(data, offset):
    labels = []
    pos = offset
    next_pos = None
    jumps = 0
    while pos < len(data):
        length = data[pos]
        if length == 0:
            if next_pos is None:
                next_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(data):
                return "", len(data)
            ptr = ((length & 0x3F) << 8) | data[pos + 1]
            if next_pos is None:
                next_pos = pos + 2
            if ptr >= len(data) or jumps >= 16:
                break
            jumps += 1
            pos = ptr
            continue
        pos += 1
        if pos + length > len(data):
            return "", len(data)
        labels.append(data[pos:pos + length].decode("utf-8", errors="ignore"))
        pos += length
    return ".".join(labels), (next_pos if next_pos is not None else pos)


def parse_mdns_questions(data):
    """Returns list of (qname_lower, qtype, qclass) or None if response/malformed."""
    if len(data) < 12:
        return None
    flags, qdcount = struct.unpack("!HH", data[2:6])
    if (flags & 0x8000) != 0:
        return None
    pos = 12
    questions = []
    for _ in range(qdcount):
        qname, pos = decode_mdns_name(data, pos)
        if not qname or pos + 4 > len(data):
            break
        qtype, qclass = struct.unpack("!HH", data[pos:pos + 4])
        pos += 4
        questions.append((qname.lower().rstrip("."), qtype, qclass))
    return questions


def build_mdns_rr(name, rtype, rclass, ttl, rdata):
    return encode_mdns_name(name) + struct.pack("!HHIH", rtype, rclass, ttl, len(rdata)) + rdata


def build_mdns_response(tx_id, answers):
    header = struct.pack("!HHHHHH", tx_id, 0x8400, 0, len(answers), 0, 0)
    return header + b"".join(answers)


def build_companion_response(tx_id, ip, target_host, instance_name, model, osvers):
    svc_type = "_companion-link._tcp.local"
    full_instance = f"{instance_name}.{svc_type}"
    host_fqdn = f"{target_host}.local"

    txt_items = [f"rpMd={model}".encode("utf-8"), f"osvers={osvers}".encode("utf-8")]
    txt_rdata = b"".join(bytes([len(item)]) + item for item in txt_items)
    srv_rdata = struct.pack("!HHH", 0, 0, 49152) + encode_mdns_name(host_fqdn)
    a_rdata = socket.inet_aton(ip)

    answers = [
        build_mdns_rr(svc_type, 12, 0x0001, 120, encode_mdns_name(full_instance)),
        build_mdns_rr(full_instance, 33, 0x8001, 120, srv_rdata),
        build_mdns_rr(full_instance, 16, 0x8001, 120, txt_rdata),
        build_mdns_rr(host_fqdn, 1, 0x8001, 120, a_rdata),
    ]
    return build_mdns_response(tx_id, answers)


def build_reverse_ptr_response(tx_id, reverse_name, target_host):
    host_fqdn = f"{target_host}.local"
    answers = [
        build_mdns_rr(reverse_name, 12, 0x0001, 120, encode_mdns_name(host_fqdn)),
    ]
    return build_mdns_response(tx_id, answers)


def run_custom_mdns_responder(ip, mac, mode, target_host, companion_instance, companion_model, companion_osvers):
    rev_octets = ".".join(reversed(ip.split(".")))
    reverse_name = f"{rev_octets}.in-addr.arpa".lower()
    svc_type = "_companion-link._tcp.local"
    full_instance = f"{companion_instance}.{svc_type}".lower() if companion_instance else ""
    host_fqdn = f"{target_host}.local".lower()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("", MDNS_PORT))
    mreq = struct.pack("4s4s", socket.inet_aton(MDNS_GROUP), socket.inet_aton(ip))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    print(f"[mdns-custom] Listening on {MDNS_GROUP}:{MDNS_PORT} mode={mode} host={target_host}", flush=True)

    while True:
        try:
            data, addr = sock.recvfrom(4096)
            questions = parse_mdns_questions(data)
            if not questions:
                continue
            tx_id = struct.unpack("!H", data[:2])[0]

            reply = None
            qu_requested = False
            if mode == "companion":
                matched = False
                for qname, qtype, qclass in questions:
                    if qname == "_services._dns-sd._udp.local":
                        continue
                    if qname == svc_type and qtype in (12, 255):
                        matched = True
                    elif full_instance and qname == full_instance and qtype in (16, 33, 255):
                        matched = True
                    elif qname == host_fqdn and qtype in (1, 255):
                        matched = True
                    if matched and (qclass & 0x8000) != 0:
                        qu_requested = True
                if matched:
                    reply = build_companion_response(
                        tx_id, ip, target_host, companion_instance, companion_model, companion_osvers
                    )
            elif mode == "reverse_only":
                matched = False
                for qname, qtype, qclass in questions:
                    if qname == reverse_name and qtype in (12, 255):
                        matched = True
                        if (qclass & 0x8000) != 0:
                            qu_requested = True
                if matched:
                    reply = build_reverse_ptr_response(tx_id, reverse_name, target_host)

            if reply is not None:
                sock.sendto(reply, addr)
                if addr[1] == MDNS_PORT and not qu_requested:
                    try:
                        sock.sendto(reply, (MDNS_GROUP, MDNS_PORT))
                    except OSError:
                        pass
                print(f"[mdns-custom] Replied ({mode}) to {addr[0]}:{addr[1]}", flush=True)
        except OSError as e:
            print(f"[mdns-custom] Socket error: {e}", flush=True)


def build_dns_ptr_reply(data, records_map):
    questions = parse_mdns_questions(data)
    if not questions:
        return None
    tx_id = struct.unpack("!H", data[:2])[0]
    qname, qtype, qclass = questions[0]
    if qtype != 12 or not qname.endswith(".in-addr.arpa"):
        # NXDOMAIN / unsupported
        return struct.pack("!HHHHHH", tx_id, 0x8503, 1, 0, 0, 0) + encode_mdns_name(qname) + struct.pack("!HH", qtype, qclass)

    rev_ip_part = qname[:-len(".in-addr.arpa")]
    octets = rev_ip_part.split(".")
    if len(octets) != 4:
        return struct.pack("!HHHHHH", tx_id, 0x8503, 1, 0, 0, 0) + encode_mdns_name(qname) + struct.pack("!HH", qtype, qclass)
    target_ip = ".".join(reversed(octets))
    question_bytes = encode_mdns_name(qname) + struct.pack("!HH", qtype, qclass)

    fqdn = records_map.get(target_ip)
    if not fqdn:
        # NXDOMAIN (RCODE=3), QR=1, AA=1, RD=1
        return struct.pack("!HHHHHH", tx_id, 0x8503, 1, 0, 0, 0) + question_bytes

    ans = build_mdns_rr(qname, 12, 1, 120, encode_mdns_name(fqdn))
    # NOERROR (RCODE=0), QR=1, AA=1, RD=1
    return struct.pack("!HHHHHH", tx_id, 0x8500, 1, 1, 0, 0) + question_bytes + ans


def run_dns_ptr_responder(ip, records_map):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", DNS_PORT))
    print(f"[rdns] Listening on {ip}:{DNS_PORT} with {len(records_map)} PTR record(s)", flush=True)

    while True:
        try:
            data, addr = sock.recvfrom(1024)
            reply = build_dns_ptr_reply(data, records_map)
            if reply is not None:
                sock.sendto(reply, addr)
                print(f"[rdns] Replied to {addr[0]}:{addr[1]}", flush=True)
        except OSError as e:
            print(f"[rdns] Socket error: {e}", flush=True)


def main():
    ip = os.getenv("DEVICE_IP", "0.0.0.0").strip()
    mac = get_device_mac()
    hostname = os.getenv("DEVICE_HOSTNAME", "lab-device").strip()
    tcp_ports_raw = os.getenv("TCP_PORTS", "").strip()
    ssdp_profile = os.getenv("SSDP_PROFILE", "").strip()
    enable_ssdp = get_env_bool("ENABLE_SSDP", False)
    enable_wsd = get_env_bool("ENABLE_WSD", False)
    wsd_profile = os.getenv("WSD_PROFILE", "windows").strip()
    enable_netbios = get_env_bool("ENABLE_NETBIOS", False)
    netbios_name = os.getenv("NETBIOS_NAME", hostname).strip()
    enable_snmp = get_env_bool("ENABLE_SNMP", False)
    snmp_community = os.getenv("SNMP_COMMUNITY", "public").strip()
    snmp_versions_raw = os.getenv("SNMP_VERSIONS", "v2c,v1").strip()
    snmp_versions = {v.strip().lower() for v in snmp_versions_raw.split(",") if v.strip()}
    if not snmp_versions:
        snmp_versions = {"v2c", "v1"}
    snmp_sys_descr = os.getenv("SNMP_SYS_DESCR", f"Linux {hostname}").strip()
    snmp_sys_oid = os.getenv("SNMP_SYS_OID", "1.3.6.1.4.1.8072.3.2.10").strip()
    snmp_sys_name = os.getenv("SNMP_SYS_NAME", hostname).strip()
    snmp_sys_contact = os.getenv("SNMP_SYS_CONTACT", "admin@lab.local").strip()
    snmp_sys_location = os.getenv("SNMP_SYS_LOCATION", "Docker Lab").strip()
    enable_mdns_custom = get_env_bool("ENABLE_MDNS_CUSTOM", False)
    mdns_custom_mode = os.getenv("MDNS_CUSTOM_MODE", "companion").strip().lower()
    mdns_target_host = os.getenv("MDNS_TARGET_HOST", hostname).strip()
    mdns_companion_instance = os.getenv("MDNS_COMPANION_INSTANCE", hostname).strip()
    mdns_companion_model = os.getenv("MDNS_COMPANION_MODEL", "iPhone16,1").strip()
    mdns_companion_osvers = os.getenv("MDNS_COMPANION_OSVERS", "17.4").strip()
    enable_dns_ptr = get_env_bool("ENABLE_DNS_PTR", False)
    dns_ptr_records_raw = os.getenv("DNS_PTR_RECORDS", "").strip()
    dns_ptr_records = {}
    if dns_ptr_records_raw:
        for pair in dns_ptr_records_raw.split(";"):
            pair = pair.strip()
            if "=" in pair:
                rec_ip, rec_host = pair.split("=", 1)
                rec_ip = rec_ip.strip()
                rec_host = rec_host.strip()
                if rec_ip and rec_host:
                    dns_ptr_records[rec_ip] = rec_host

    enable_real_ssh = get_env_bool("ENABLE_REAL_SSH", False)
    telnet_mode = os.getenv("TELNET_MODE", "").strip().lower()
    http_no_head_ports = parse_port_set(os.getenv("HTTP_NO_HEAD_PORTS", ""))
    http_redirect_ports = parse_port_set(os.getenv("HTTP_REDIRECT_PORTS", ""))
    http_server_header = os.getenv("HTTP_SERVER_HEADER", "").strip()
    tcp_opts = {
        "telnet_mode": telnet_mode,
        "http_no_head_ports": http_no_head_ports,
        "http_redirect_ports": http_redirect_ports,
        "http_server_header": http_server_header,
    }

    ssl_context = None
    if os.path.isfile("/tmp/lab_cert.pem") and os.path.isfile("/tmp/lab_key.pem"):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile="/tmp/lab_cert.pem", keyfile="/tmp/lab_key.pem")
            ssl_context = ctx
        except (OSError, ssl.SSLError) as e:
            print(f"[tls] Failed to load lab certificate: {e}", flush=True)

    device_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{hostname}.{ip}"))

    threads = []
    if tcp_ports_raw:
        for p_str in tcp_ports_raw.split(","):
            p_str = p_str.strip()
            if not p_str:
                continue
            port = int(p_str)
            if port == 22 and enable_real_ssh:
                print(f"[tcp] Port 22 owned by sshd on {ip}", flush=True)
                continue
            t = threading.Thread(
                target=start_tcp_listener,
                args=(port, ip, hostname, ssdp_profile if enable_ssdp else "", device_uuid, tcp_opts, ssl_context),
                daemon=True,
            )
            t.start()
            threads.append(t)

    if enable_wsd:
        t = threading.Thread(
            target=run_wsd_responder,
            args=(ip, mac, wsd_profile, device_uuid),
            daemon=True,
        )
        t.start()
        threads.append(t)

    if enable_ssdp:
        t = threading.Thread(
            target=run_ssdp_responder,
            args=(ip, ssdp_profile, device_uuid),
            daemon=True,
        )
        t.start()
        threads.append(t)

    if enable_netbios:
        t = threading.Thread(
            target=run_netbios_responder,
            args=(ip, mac, netbios_name),
            daemon=True,
        )
        t.start()
        threads.append(t)

    if enable_snmp:
        t = threading.Thread(
            target=run_snmp_responder,
            args=(
                ip,
                snmp_community,
                snmp_versions,
                snmp_sys_descr,
                snmp_sys_oid,
                snmp_sys_name,
                snmp_sys_contact,
                snmp_sys_location,
            ),
            daemon=True,
        )
        t.start()
        threads.append(t)

    if enable_mdns_custom:
        t = threading.Thread(
            target=run_custom_mdns_responder,
            args=(
                ip,
                mac,
                mdns_custom_mode,
                mdns_target_host,
                mdns_companion_instance,
                mdns_companion_model,
                mdns_companion_osvers,
            ),
            daemon=True,
        )
        t.start()
        threads.append(t)

    if enable_dns_ptr:
        t = threading.Thread(
            target=run_dns_ptr_responder,
            args=(ip, dns_ptr_records),
            daemon=True,
        )
        t.start()
        threads.append(t)

    print(f"[device_sim] {hostname} ({ip}, {mac}) ready with {len(threads)} listener(s)", flush=True)
    stop_event = threading.Event()
    stop_event.wait()


if __name__ == "__main__":
    main()
