#!/usr/bin/env python3
"""Evaluate NetAnalyzer's latest scan results against docker-lab/ground_truth.json."""

import argparse
import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET


APP_PACKAGE = "com.av19.netanalyzer"


def extract_pv(field):
    if isinstance(field, dict):
        return field.get("value")
    if isinstance(field, str):
        return field
    return None


def load_scan_history_from_adb(serial=None):
    cmd = ["adb"]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(["shell", "run-as", APP_PACKAGE, "cat", "shared_prefs/app_preferences.xml"])
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to read app_preferences.xml via adb: {proc.stderr.strip() or proc.stdout.strip()}")

    root = ET.fromstring(proc.stdout)
    for elem in root.findall("string"):
        if elem.attrib.get("name") == "scan_history" and elem.text:
            return json.loads(elem.text)
    return []


def load_scan_history_from_file(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict) and "scan_history" in data:
        return data["scan_history"]
    if isinstance(data, list):
        return data
    raise ValueError("Unsupported JSON format: expected list or object with 'scan_history'")


def main():
    parser = argparse.ArgumentParser(description="Evaluate NetAnalyzer scan efficiency vs ground_truth.json")
    parser.add_argument("--file", help="Path to exported scan_history JSON file")
    parser.add_argument("--serial", help="ADB device serial (optional)")
    parser.add_argument("--index", type=int, default=0, help="Scan history index (0 = most recent)")
    parser.add_argument(
        "--truth",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "ground_truth.json"),
        help="Path to ground_truth.json",
    )
    args = parser.parse_args()

    with open(args.truth, "r", encoding="utf-8") as f:
        truth = json.load(f)

    if args.file:
        history = load_scan_history_from_file(args.file)
    else:
        history = load_scan_history_from_adb(args.serial)

    if not history:
        print("No scan records found in NetAnalyzer history. Run a scan in the app first.")
        sys.exit(1)

    record = history[args.index]
    devices_list = record.get("devices", [])
    by_ip = {d.get("ip"): d for d in devices_list if d.get("ip")}

    lab_devices = truth["devices"]
    found_count = 0
    total_exp_ports = 0
    total_found_ports = 0
    meta_checks = 0
    meta_hits = 0
    missing_devices = []

    print(f"\nScan #{args.index} | duration={record.get('durationSec')}s | total_lan_devices={record.get('deviceCount')}")
    print("=" * 110)
    print(f"{'Device':16s} {'IP':14s} {'Found':6s} {'Host':6s} {'OS':6s} {'Model':6s} {'Vendor':7s} {'MAC':5s} {'TTL':6s} {'Ports':12s}")
    print("-" * 110)

    for gt in lab_devices:
        ip = gt["ip"]
        got = by_ip.get(ip)
        exp_ports = set(gt["expected_ports"])
        total_exp_ports += len(exp_ports)

        if not got:
            missing_devices.append(gt)
            print(
                f"{gt['name']:16s} {ip:14s} {'NO':6s} {'-':6s} {'-':6s} {'-':6s} {'-':7s} {'-':5s} {'-':6s} "
                f"0/{len(exp_ports)}"
            )
            for k in ("expected_hostname", "expected_os", "expected_model", "expected_vendor"):
                if gt.get(k):
                    meta_checks += 1
            continue

        found_count += 1
        got_ports = set(got.get("openPorts") or [])
        matched_ports = exp_ports & got_ports
        total_found_ports += len(matched_ports)

        got_host = extract_pv(got.get("hostname")) or ""
        got_os = extract_pv(got.get("os")) or ""
        got_model = extract_pv(got.get("model")) or ""
        got_vendor = got.get("vendor") or ""
        got_mac = (got.get("mac") or "").upper()
        got_ttl = got.get("ttl")

        def check_meta(expected, actual):
            nonlocal meta_checks, meta_hits
            if not expected:
                return "-"
            meta_checks += 1
            if actual and expected.lower() in actual.lower():
                meta_hits += 1
                return "OK"
            return "MISS"

        host_s = check_meta(gt.get("expected_hostname"), got_host)
        os_s = check_meta(gt.get("expected_os"), got_os)
        model_s = check_meta(gt.get("expected_model"), got_model)
        vendor_s = check_meta(gt.get("expected_vendor"), got_vendor)
        mac_s = "OK" if got_mac == gt["mac"].upper() else ("MISS" if got_mac else "N/A")
        ttl_s = (
            "OK" if gt["icmp"] and got_ttl == gt["ttl"]
            else ("N/A" if not gt["icmp"] else (str(got_ttl) if got_ttl is not None else "MISS"))
        )

        print(
            f"{gt['name']:16s} {ip:14s} {'YES':6s} {host_s:6s} {os_s:6s} {model_s:6s} "
            f"{vendor_s:7s} {mac_s:5s} {ttl_s:6s} {len(matched_ports)}/{len(exp_ports)}"
        )

    print("=" * 110)
    disc_recall = (found_count / len(lab_devices) * 100.0) if lab_devices else 0.0
    port_recall = (total_found_ports / total_exp_ports * 100.0) if total_exp_ports else 0.0
    meta_pct = (meta_hits / meta_checks * 100.0) if meta_checks else 0.0

    print(f"Discovery Recall      : {found_count}/{len(lab_devices)} ({disc_recall:.1f}%)")
    print(f"Open Port Recall      : {total_found_ports}/{total_exp_ports} ({port_recall:.1f}%)")
    print(f"Metadata Completeness : {meta_hits}/{meta_checks} ({meta_pct:.1f}%)")

    if missing_devices:
        print("\nMissing devices:")
        for m in missing_devices:
            print(f"  - {m['name']} ({m['ip']}) expected protocols: {', '.join(m['protocols'])}")
        print(
            "\nTip: If multicast-only devices (e.g. onvif-camera without TCP enabled) are missed on Android,\n"
            "check whether WifiManager.MulticastLock is acquired during scanning."
        )


if __name__ == "__main__":
    main()
