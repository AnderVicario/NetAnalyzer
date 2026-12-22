#!/usr/bin/env python3
"""Formats LabBenchmarkInstrumentedTest JSON output into Markdown and appends CSV history."""

import argparse
import csv
import datetime
import json
import os
import sys


def main():
    parser = argparse.ArgumentParser(description="Format NetAnalyzer lab benchmark report")
    parser.add_argument("input_json", help="Path to latest_report.json")
    parser.add_argument("--md-out", default="", help="Path to write Markdown report")
    parser.add_argument("--csv-out", default="", help="Path to append CSV history")
    args = parser.parse_args()

    with open(args.input_json, "r", encoding="utf-8") as f:
        report = json.load(f)

    ts_ms = report.get("timestamp", 0)
    dt = (
        datetime.datetime.fromtimestamp(ts_ms / 1000.0).strftime("%Y-%m-%d %H:%M:%S")
        if ts_ms
        else datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )
    device_model = report.get("deviceModel", "Unknown")
    android_ver = report.get("androidVersion", "?")
    profiles = report.get("profiles", [])

    lines = [
        "## NetAnalyzer Lab Benchmark Report",
        "",
        f"- **Fecha:** {dt}",
        f"- **Dispositivo:** {device_model} (Android {android_ver})",
        "",
        "| Perfil | Estado | Duración | Recall | Inesperados | Puertos | Metadatos | Notas |",
        "|---|---|---:|---:|---:|---:|---:|---|",
    ]

    csv_rows = []
    for p in profiles:
        name = p.get("profile", "?")
        passed = bool(p.get("passed", False))
        status = "PASS" if passed else "FAIL"
        duration = p.get("durationSec", 0)
        found = p.get("foundCount", 0)
        expected = p.get("expectedCount", 0)
        unexpected = len(p.get("unexpectedIps", []))
        ports_found = p.get("portsFound", 0)
        ports_exp = p.get("portsExpected", 0)
        meta_hits = p.get("metaHits", 0)
        meta_checks = p.get("metaChecks", 0)
        failures = p.get("failures", [])

        recall_str = f"{found}/{expected}"
        ports_str = f"{ports_found}/{ports_exp}" if ports_exp > 0 else "-"
        meta_str = f"{meta_hits}/{meta_checks}" if meta_checks > 0 else "-"
        notes = "; ".join(failures) if failures else "OK"

        lines.append(
            f"| `{name}` | **{status}** | {duration}s | {recall_str} | {unexpected} | {ports_str} | {meta_str} | {notes} |"
        )
        csv_rows.append(
            [dt, device_model, android_ver, name, status, duration, found, expected, unexpected, ports_found, ports_exp, meta_hits, meta_checks]
        )

    md_text = "\n".join(lines) + "\n"
    print(md_text)

    if args.md_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.md_out)), exist_ok=True)
        with open(args.md_out, "w", encoding="utf-8") as f:
            f.write(md_text)

    if args.csv_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.csv_out)), exist_ok=True)
        write_header = not os.path.exists(args.csv_out)
        with open(args.csv_out, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            if write_header:
                writer.writerow([
                    "timestamp", "device", "android", "profile", "status",
                    "duration_sec", "found", "expected", "unexpected",
                    "ports_found", "ports_expected", "meta_hits", "meta_checks",
                ])
            writer.writerows(csv_rows)

    all_passed = all(bool(p.get("passed", False)) for p in profiles)
    sys.exit(0 if all_passed else 1)


if __name__ == "__main__":
    main()
