#!/usr/bin/env python3
"""TCP NDJSON listener for central monitoring PC.

Run this on a separate monitoring machine. It listens for newline-delimited JSON
alerts sent by the gateway and prints human-readable summaries.
"""

import argparse
import json
import socket
from datetime import datetime


def format_alert(alert: dict) -> str:
    ts = alert.get("timestamp", "unknown")
    flow_id = alert.get("flow_id", {})
    src = flow_id.get("src_ip", "?")
    dst = flow_id.get("dst_ip", "?")
    dport = flow_id.get("dst_port", "?")
    proto = flow_id.get("protocol", "?")

    ml_pred = alert.get("ml_pred", "unknown")
    ml_proba = alert.get("ml_proba", 0.0)
    rep_score = alert.get("reputation_score", 0.0)
    action = alert.get("action", "allow")

    reasons = alert.get("ml_top_reasons", [])
    reason_text = "; ".join(
        f"{r.get('feature', '?')}={r.get('value', '?')} ({r.get('why', '')})"
        for r in reasons[:3]
    )
    if not reason_text:
        reason_text = "no feature explanations"

    return (
        f"[{ts}] {src} -> {dst}:{dport} ({proto}) | "
        f"ML={ml_pred} p={ml_proba:.3f} | rep={rep_score:.3f} | "
        f"action={action} | reasons: {reason_text}"
    )


def handle_client(conn: socket.socket, addr: tuple[str, int]) -> None:
    print(f"[INFO] Connected: {addr[0]}:{addr[1]}")
    with conn:
        file_obj = conn.makefile("r", encoding="utf-8")
        for line in file_obj:
            line = line.strip()
            if not line:
                continue
            try:
                alert = json.loads(line)
                print(format_alert(alert))
            except json.JSONDecodeError as exc:
                now = datetime.utcnow().isoformat(timespec="seconds") + "Z"
                print(f"[{now}] [WARN] Invalid JSON from {addr[0]}:{addr[1]}: {exc}")
    print(f"[INFO] Disconnected: {addr[0]}:{addr[1]}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Central monitor TCP NDJSON listener")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=9000, help="Bind port (default: 9000)")
    args = parser.parse_args()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((args.host, args.port))
        server.listen(16)
        print(f"[INFO] Monitor listening on {args.host}:{args.port}")

        while True:
            conn, addr = server.accept()
            handle_client(conn, addr)


if __name__ == "__main__":
    main()
