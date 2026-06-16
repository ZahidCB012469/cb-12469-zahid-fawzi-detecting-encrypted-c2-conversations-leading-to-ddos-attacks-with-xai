#!/usr/bin/env python3
"""Gateway-side alert sender example for central monitor integration.

This script demonstrates the exact payload shape to send from gateway detection
logic to a separate monitor PC using TCP NDJSON.
"""

import argparse
import json
import socket
from datetime import datetime


def build_alert() -> dict:
    """Build one example alert payload.

    Replace the placeholder values with real outputs from your gateway pipeline:
    - ml_pred / ml_proba from improved model inference
    - reputation_score from reputation engine
    - reputation_inputs: only raw features needed by reputation system
    - ml_top_reasons: top feature values and short reason text
    """
    ml_pred = "C2"
    ml_proba = 0.982
    reputation_score = 0.910

    action = "block" if ml_pred == "C2" else "allow"

    return {
        "timestamp": datetime.utcnow().isoformat(timespec="seconds") + "Z",
        "flow_id": {
            "src_ip": "fd00::212:7401:1:101",
            "dst_ip": "fd00::1",
            "dst_port": 5683,
            "protocol": "UDP",
        },
        "ml_pred": ml_pred,
        "ml_proba": ml_proba,
        "reputation_score": reputation_score,
        "reputation_inputs": {
            "flow_periodicity": 0.91,
            "directionality_ratio": 0.18,
            "iat_std": 0.014,
            "unique_endpoints": 1,
        },
        "ml_top_reasons": [
            {
                "feature": "iat_std",
                "value": 0.014,
                "why": "low jitter indicates regular beacon intervals",
            },
            {
                "feature": "flow_periodicity",
                "value": 0.91,
                "why": "high periodicity suggests callback pattern",
            },
            {
                "feature": "directionality_ratio",
                "value": 0.18,
                "why": "request-heavy asymmetry matches C2 polling",
            },
        ],
        "action": action,
    }


def send_alert(host: str, port: int, alert: dict) -> None:
    payload = (json.dumps(alert, separators=(",", ":")) + "\n").encode("utf-8")
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.sendall(payload)


def main() -> None:
    parser = argparse.ArgumentParser(description="Gateway alert sender example")
    parser.add_argument("--monitor-host", required=True, help="Central monitor IP/hostname")
    parser.add_argument("--monitor-port", type=int, default=9000, help="Central monitor TCP port")
    args = parser.parse_args()

    alert = build_alert()
    send_alert(args.monitor_host, args.monitor_port, alert)
    print("Alert sent successfully.")


if __name__ == "__main__":
    main()
