#!/usr/bin/env python3
"""Simulated LAN device responder supporting TCP, WS-Discovery, SSDP, and NetBIOS."""

import os
import re
import socket
import struct
import threading
import uuid
import xml.etree.ElementTree as ET


MCAST_GROUP = "239.255.255.250"
WSD_PORT = 3702
SSDP_PORT = 1900
NETBIOS_PORT = 137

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
        device_type = "urn:schemas-upnp-org:device:MediaRenderer:1"
        friendly_name = "LivingRoom TV"
        manufacturer = "Sony"
        model_name = "BRAVIA-XR-55"
        serial = "TV-LAB-0004"
    else:
        device_type = "urn:schemas-upnp-org:device:MediaServer:1"
        friendly_name = "Synology NAS"
        manufacturer = "Synology"
        model_name = "DS920+"
        serial = "NAS-LAB-0005"

    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<root xmlns="urn:schemas-upnp-org:device-1-0">\n'
        '  <specVersion><major>1</major><minor>0</minor></specVersion>\n'
        f'  <URLBase>http://{ip}/</URLBase>\n'
        '  <device>\n'
        f'    <deviceType>{device_type}</deviceType>\n'
        f'    <friendlyName>{friendly_name}</friendlyName>\n'
        f'    <manufacturer>{manufacturer}</manufacturer>\n'
        f'    <modelName>{model_name}</modelName>\n'
        f'    <serialNumber>{serial}</serialNumber>\n'
        f'    <UDN>uuid:{device_uuid}</UDN>\n'
        f'    <presentationURL>http://{ip}/</presentationURL>\n'
        '  </device>\n'
        '</root>\n'
    )


def handle_tcp_client(conn, port, ip, hostname, ssdp_profile, device_uuid):
    try:
        conn.settimeout(2.0)
        if port == 22:
            conn.sendall(b"SSH-2.0-OpenSSH_9.2p1 LabSim\r\n")
            return

        if port in (80, 5000, 8008, 8080):
            try:
                data = conn.recv(2048).decode("utf-8", errors="ignore")
            except socket.timeout:
                data = ""
            if not data:
                return
            first_line = data.splitlines()[0] if data.splitlines() else ""
            parts = first_line.split()
            path = parts[1] if len(parts) >= 2 else "/"

            if "description.xml" in path and ssdp_profile:
                body = build_upnp_description_xml(ip, hostname, ssdp_profile, device_uuid).encode("utf-8")
                ctype = "text/xml; charset=utf-8"
            else:
                body = (
                    f"<html><head><title>{hostname}</title></head>"
                    f"<body><h1>{hostname} ({ip}:{port})</h1></body></html>\n"
                ).encode("utf-8")
                ctype = "text/html; charset=utf-8"

            resp = (
                "HTTP/1.1 200 OK\r\n"
                f"Server: LabSim/{hostname}\r\n"
                f"Content-Type: {ctype}\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("utf-8") + body
            conn.sendall(resp)
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def start_tcp_listener(port, ip, hostname, ssdp_profile, device_uuid):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(32)
    print(f"[tcp] Listening on {ip}:{port}", flush=True)
    while True:
        try:
            conn, _ = srv.accept()
            t = threading.Thread(
                target=handle_tcp_client,
                args=(conn, port, ip, hostname, ssdp_profile, device_uuid),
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

    device_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{hostname}.{ip}"))

    threads = []
    if tcp_ports_raw:
        for p_str in tcp_ports_raw.split(","):
            p_str = p_str.strip()
            if not p_str:
                continue
            port = int(p_str)
            t = threading.Thread(
                target=start_tcp_listener,
                args=(port, ip, hostname, ssdp_profile if enable_ssdp else "", device_uuid),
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

    print(f"[device_sim] {hostname} ({ip}, {mac}) ready with {len(threads)} listener(s)", flush=True)
    stop_event = threading.Event()
    stop_event.wait()


if __name__ == "__main__":
    main()
