#!/usr/bin/env python3
"""
Analyze beacon periods from MCFP labelled Zeek conn.log files.
Skips linuxmirai (too large).
"""
import os
import numpy as np
from collections import defaultdict

DATA_DIR = "/home/ioht22/contiki-ng/FYP/pcaps/mcfp_labels"

# Files to analyze (skip linuxmirai)
FILES = {
    "mirai1": ("mirai1_conn.log.labeled", 23),      # 23 tab fields
    "mirai34": ("mirai34_conn.log.labeled", 23),     # 23 tab fields
    "torii1": ("torii1_conn.log.labeled", 21),       # 21 tab fields, label in last field
    "torii2": ("torii2_conn.log.labeled", 21),       # 21 tab fields, label in last field
    "mirai33": ("mirai33_conn.log.labeled", 21),     # 21 tab fields, large file
}


def extract_label(parts, nfields):
    """Extract label and detailed label based on file format."""
    if nfields == 23:
        label = parts[21] if len(parts) > 21 else "-"
        det = parts[22] if len(parts) > 22 else "-"
    else:
        # 21 tab fields: last field is "tunnel_parents   label   detailed-label" space-separated
        last = parts[20] if len(parts) > 20 else ""
        subfields = last.split()
        if len(subfields) >= 2:
            label = subfields[1]
            det = subfields[2] if len(subfields) >= 3 else "-"
        else:
            label = "-"
            det = "-"
    return label, det


def format_time(seconds):
    if seconds < 1:
        return f"{seconds*1000:.1f}ms"
    elif seconds < 60:
        return f"{seconds:.2f}s"
    elif seconds < 3600:
        return f"{seconds/60:.2f}min"
    else:
        return f"{seconds/3600:.2f}hr"


def main():
    print("=" * 80)
    print("MCFP Botnet Beacon Period Analysis")
    print("=" * 80)

    for botnet_name, (filename, nfields) in FILES.items():
        filepath = os.path.join(DATA_DIR, filename)
        if not os.path.exists(filepath):
            print(f"\n[SKIP] {filename} - file not found")
            continue

        file_size_mb = os.path.getsize(filepath) / (1024 * 1024)
        print(f"\n{'=' * 80}")
        print(f"Botnet: {botnet_name.upper()}")
        print(f"File: {filename} ({file_size_mb:.1f} MB)")
        print(f"{'=' * 80}")

        max_lines = None
        if file_size_mb > 500:
            max_lines = 5_000_000
            print(f"[NOTE] Large file - sampling first {max_lines:,} data lines")

        # Parse
        flows = defaultdict(list)  # (src, dst, dport, proto) -> [timestamps]
        label_counts = defaultdict(int)
        det_label_counts = defaultdict(int)
        line_count = 0

        with open(filepath, 'r', errors='replace') as f:
            for line in f:
                if line.startswith('#'):
                    continue
                line_count += 1
                if max_lines and line_count > max_lines:
                    break

                parts = line.strip().split('\t')
                label, det = extract_label(parts, nfields)
                label_counts[label] += 1
                if label == "Malicious":
                    det_label_counts[det] += 1

                if label != "Malicious":
                    continue

                try:
                    ts = float(parts[0])
                except ValueError:
                    continue

                flow_key = (parts[2], parts[4], parts[5], parts[6])
                flows[flow_key].append(ts)

        print(f"\nTotal data lines parsed: {line_count:,}")
        print(f"Label distribution:")
        for lbl, cnt in sorted(label_counts.items(), key=lambda x: -x[1]):
            print(f"  {lbl}: {cnt:,}")
        print(f"Detailed malicious labels:")
        for lbl, cnt in sorted(det_label_counts.items(), key=lambda x: -x[1]):
            print(f"  {lbl}: {cnt:,}")

        # Analyze beacon periods
        results = []
        for flow_key, timestamps in flows.items():
            if len(timestamps) < 3:
                continue
            timestamps.sort()
            iats = np.diff(timestamps)
            if len(iats) < 2:
                continue
            results.append({
                'key': flow_key,
                'count': len(timestamps),
                'mean': np.mean(iats),
                'median': np.median(iats),
                'std': np.std(iats),
                'cv': np.std(iats) / np.mean(iats) if np.mean(iats) > 0 else float('inf'),
            })

        if not results:
            print("\n  No flows with ≥3 connections for beacon analysis!")
            # Show all malicious flows even with few connections
            for fk, ts_list in sorted(flows.items(), key=lambda x: -len(x[1])):
                src, dst, dport, proto = fk
                ts_list.sort()
                if len(ts_list) >= 2:
                    iats = np.diff(ts_list)
                    print(f"  {src} -> {dst}:{dport}/{proto}  n={len(ts_list)}  IATs: {[f'{x:.2f}s' for x in iats]}")
                else:
                    print(f"  {src} -> {dst}:{dport}/{proto}  n={len(ts_list)}")
            continue

        results.sort(key=lambda x: -x['count'])

        print(f"\nMalicious flows with ≥3 connections: {len(results)}")
        print(f"\n{'Src IP':<20} {'Dst IP':<20} {'DPort':<8} {'Proto':<6} {'N':<6} {'Mean IAT':<12} {'Median IAT':<12} {'Std IAT':<12} {'CV':<8}")
        print("-" * 110)
        for r in results[:20]:
            s,d,p,pr = r['key']
            print(f"{s:<20} {d:<20} {p:<8} {pr:<6} {r['count']:<6} {format_time(r['mean']):<12} {format_time(r['median']):<12} {format_time(r['std']):<12} {r['cv']:<8.3f}")

        # Beacon period summary
        print(f"\n--- BEACON PERIOD SUMMARY: {botnet_name.upper()} ---")

        # C&C flows are the most interesting for beaconing
        cc_flows = [r for r in results if r['cv'] < 1.0]
        if cc_flows:
            medians = [r['median'] for r in cc_flows]
            print(f"  Flows with regular pattern (CV < 1.0): {len(cc_flows)}")
            print(f"  Median beacon period: {format_time(np.median(medians))}")
            print(f"  Mean beacon period: {format_time(np.mean(medians))}")
            print(f"  Range: {format_time(min(medians))} - {format_time(max(medians))}")
        else:
            print(f"  No highly regular flows found (CV < 1.0)")
            if results:
                top = results[0]
                s,d,p,pr = top['key']
                print(f"  Most active: {s} -> {d}:{p}/{pr}")
                print(f"    Median IAT: {format_time(top['median'])}, CV={top['cv']:.3f}")

    print(f"\n{'=' * 80}")
    print("Analysis complete.")
    print("=" * 80)


if __name__ == "__main__":
    main()
