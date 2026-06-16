#!/usr/bin/env python3
"""Live gateway detector for Cooja traffic.

Captures packets on a gateway interface (e.g. tun0 from border router),
aggregates flow-level behavioral features, runs the improved ML model,
and streams alerts to a central monitor PC over TCP NDJSON.
"""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from statistics import mean, pstdev
from typing import Dict, List, Optional, Set, Tuple

import joblib
import numpy as np
import pandas as pd
from scapy.all import DNS, DNSQR, DNSRR, IP, IPv6, TCP, UDP, sniff

try:
    import shap
    HAS_SHAP = True
except ImportError:
    HAS_SHAP = False


@dataclass
class FlowState:
    initiator_ip: str
    responder_ip: str
    dst_port: int
    protocol: str
    start_ts: float
    last_ts: float
    packet_count_fwd: int = 0
    packet_count_bwd: int = 0
    byte_count_fwd: int = 0
    byte_count_bwd: int = 0
    iats: List[float] = field(default_factory=list)
    packet_sizes: List[int] = field(default_factory=list)
    dns_query_count: int = 0
    dns_response_count: int = 0

    def update(self, ts: float, src_ip: str, pkt_len: int, is_dns_q: bool, is_dns_r: bool) -> None:
        if ts > self.last_ts:
            self.iats.append(ts - self.last_ts)
        self.last_ts = ts
        self.packet_sizes.append(pkt_len)

        if src_ip == self.initiator_ip:
            self.packet_count_fwd += 1
            self.byte_count_fwd += pkt_len
        else:
            self.packet_count_bwd += 1
            self.byte_count_bwd += pkt_len

        if is_dns_q:
            self.dns_query_count += 1
        if is_dns_r:
            self.dns_response_count += 1


def parse_packet(packet) -> Optional[Tuple[str, str, int, str, float, int, bool, bool]]:
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
    elif IPv6 in packet:
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst
    else:
        return None

    proto = None
    dport = 0
    if UDP in packet:
        proto = "UDP"
        dport = int(packet[UDP].dport)
    elif TCP in packet:
        proto = "TCP"
        dport = int(packet[TCP].dport)
    else:
        return None

    ts = float(packet.time)
    pkt_len = int(len(packet))

    is_dns_q = DNS in packet and DNSQR in packet and int(packet[DNS].qr) == 0
    is_dns_r = DNS in packet and DNSRR in packet and int(packet[DNS].qr) == 1

    return src_ip, dst_ip, dport, proto, ts, pkt_len, is_dns_q, is_dns_r


def flow_key(src_ip: str, dst_ip: str, dport: int, proto: str) -> Tuple[str, str, int, str]:
    # Merge both directions of same endpoint pair for a single flow state.
    a, b = sorted([src_ip, dst_ip])
    return a, b, dport, proto


def periodicity_score(iats: List[float]) -> float:
    if len(iats) < 2:
        return 0.0
    m = mean(iats)
    if m <= 0:
        return 0.0
    s = pstdev(iats)
    cv = s / m if m > 0 else 0.0
    score = 1.0 / (1.0 + cv)
    return max(0.0, min(1.0, score))


def stats(values: List[float]) -> Tuple[float, float, float, float]:
    if not values:
        return 0.0, 0.0, 0.0, 0.0
    if len(values) == 1:
        v = float(values[0])
        return v, v, v, 0.0
    return float(mean(values)), float(min(values)), float(max(values)), float(pstdev(values))


def explain_features(features: Dict[str, float]) -> List[Dict[str, object]]:
    reasons = []

    iat_std = float(features.get("iat_std", 0.0))
    if iat_std < 0.03:
        reasons.append(
            {
                "feature": "iat_std",
                "value": round(iat_std, 6),
                "why": "low jitter indicates highly regular callback timing",
            }
        )

    periodicity = float(features.get("flow_periodicity", 0.0))
    if periodicity > 0.8:
        reasons.append(
            {
                "feature": "flow_periodicity",
                "value": round(periodicity, 6),
                "why": "high periodicity suggests beacon-like communication",
            }
        )

    directionality = float(features.get("directionality_ratio", 0.0))
    if abs(directionality - 0.5) > 0.25:
        reasons.append(
            {
                "feature": "directionality_ratio",
                "value": round(directionality, 6),
                "why": "strong asymmetry matches polling/response patterns",
            }
        )

    if not reasons:
        reasons.append(
            {
                "feature": "packet_size_std",
                "value": round(float(features.get("packet_size_std", 0.0)), 6),
                "why": "combined timing and size behavior considered by ML model",
            }
        )

    return reasons[:3]


def shap_reasons(
    explainer,
    x_scaled,
    x_raw: pd.DataFrame,
    expected_features: List[str],
) -> List[Dict[str, object]]:
    if explainer is None:
        return explain_features(x_raw.iloc[0].to_dict())

    try:
        shap_vals = explainer.shap_values(x_scaled)

        if isinstance(shap_vals, list):
            if len(shap_vals) > 1:
                c2_vals = shap_vals[1][0]
            else:
                c2_vals = shap_vals[0][0]
        else:
            arr = np.array(shap_vals)
            if arr.ndim == 3 and arr.shape[0] == 1 and arr.shape[2] >= 2:
                c2_vals = arr[0, :, 1]
            elif arr.ndim == 2:
                c2_vals = arr[0]
            elif arr.ndim == 1:
                c2_vals = arr
            else:
                return explain_features(x_raw.iloc[0].to_dict())

        top_idx = np.argsort(np.abs(c2_vals))[-3:][::-1]
        reasons = []
        for i in top_idx:
            impact = float(c2_vals[i])
            feat = expected_features[i]
            val = float(x_raw.iloc[0][feat])
            reasons.append(
                {
                    "feature": feat,
                    "value": round(val, 6),
                    "why": f"SHAP impact {impact:.6f} toward class 1 (C2)",
                }
            )
        return reasons
    except Exception:
        return explain_features(x_raw.iloc[0].to_dict())


def send_alert(host: str, port: int, payload: Dict[str, object]) -> None:
    wire = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    with socket.create_connection((host, port), timeout=4) as sock:
        sock.sendall(wire)


def maybe_block(src_ip: str, dst_ip: str, blocked: Set[Tuple[str, str]], dry_run: bool) -> Optional[str]:
    key = (src_ip, dst_ip)
    if key in blocked:
        return None

    cmd = ["ip6tables", "-A", "FORWARD", "-s", src_ip, "-d", dst_ip, "-j", "DROP"]

    if dry_run:
        blocked.add(key)
        return "dry-run: " + " ".join(cmd)

    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        blocked.add(key)
        return "applied: " + " ".join(cmd)
    except Exception as exc:
        return f"block-failed: {exc}"


def build_feature_row(
    flow: FlowState,
    endpoint_tracker: Dict[str, Set[str]],
    expected_features: List[str],
) -> Dict[str, float]:
    duration = max(flow.last_ts - flow.start_ts, 0.0)
    iat_mean, iat_min, iat_max, iat_std = stats(flow.iats)
    ps_mean, ps_min, ps_max, ps_std = stats(flow.packet_sizes)

    total_pkts = flow.packet_count_fwd + flow.packet_count_bwd
    directionality_ratio = float(flow.packet_count_fwd) / total_pkts if total_pkts else 0.0

    dns_freq = flow.dns_query_count / duration if duration > 0 else 0.0

    unique_endpoints = float(len(endpoint_tracker.get(flow.initiator_ip, set())))

    row = {
        "flow_duration": duration,
        "packet_count_fwd": float(flow.packet_count_fwd),
        "packet_count_bwd": float(flow.packet_count_bwd),
        "byte_count_fwd": float(flow.byte_count_fwd),
        "byte_count_bwd": float(flow.byte_count_bwd),
        "iat_mean": iat_mean,
        "iat_min": iat_min,
        "iat_max": iat_max,
        "iat_std": iat_std,
        "packet_size_mean": ps_mean,
        "packet_size_min": ps_min,
        "packet_size_max": ps_max,
        "packet_size_std": ps_std,
        "flow_periodicity": periodicity_score(flow.iats),
        "directionality_ratio": directionality_ratio,
        "dns_query_count": float(flow.dns_query_count),
        "dns_response_count": float(flow.dns_response_count),
        "dns_query_frequency": dns_freq,
        "unique_endpoints": unique_endpoints,
    }

    # Keep exactly what the model expects.
    return {k: float(row.get(k, 0.0)) for k in expected_features}


def main() -> None:
    parser = argparse.ArgumentParser(description="Live Cooja gateway detector")
    parser.add_argument("--iface", required=True, help="Capture interface (e.g. tun0)")
    parser.add_argument("--model", default="/home/ioht22/contiki-ng/FYP/live_rf_timing_model.joblib")
    parser.add_argument("--scaler", default="/home/ioht22/contiki-ng/FYP/live_rf_timing_scaler.joblib")
    parser.add_argument("--features", default="/home/ioht22/contiki-ng/FYP/live_rf_timing_features.joblib")
    parser.add_argument("--monitor-host", required=True, help="Central monitor host/IP")
    parser.add_argument("--monitor-port", type=int, default=12000)
    parser.add_argument("--inactive-timeout", type=float, default=8.0, help="Emit flow if idle this many seconds")
    parser.add_argument("--enable-block", action="store_true")
    parser.add_argument("--dry-run-block", action="store_true")
    args = parser.parse_args()

    model = joblib.load(args.model)
    scaler = joblib.load(args.scaler)
    expected_features = list(joblib.load(args.features))
    explainer = shap.TreeExplainer(model) if HAS_SHAP else None

    flows: Dict[Tuple[str, str, int, str], FlowState] = {}
    endpoint_tracker: Dict[str, Set[str]] = defaultdict(set)
    blocked_pairs: Set[Tuple[str, str]] = set()

    print(f"[INFO] Interface: {args.iface}")
    print(f"[INFO] Model: {args.model}")
    print(f"[INFO] Monitor: {args.monitor_host}:{args.monitor_port}")
    print("[INFO] Live detection started")

    def on_packet(packet) -> None:
        parsed = parse_packet(packet)
        if parsed is None:
            return

        src_ip, dst_ip, dport, proto, ts, pkt_len, is_dns_q, is_dns_r = parsed
        key = flow_key(src_ip, dst_ip, dport, proto)

        if key not in flows:
            flows[key] = FlowState(
                initiator_ip=src_ip,
                responder_ip=dst_ip,
                dst_port=dport,
                protocol=proto,
                start_ts=ts,
                last_ts=ts,
            )

        endpoint_tracker[src_ip].add(dst_ip)
        flows[key].update(ts, src_ip, pkt_len, is_dns_q, is_dns_r)

    while True:
        sniff(iface=args.iface, prn=on_packet, store=False, timeout=1)

        now = time.time()
        stale_keys = [k for k, v in flows.items() if (now - v.last_ts) >= args.inactive_timeout]

        for key in stale_keys:
            flow = flows.pop(key)
            features = build_feature_row(flow, endpoint_tracker, expected_features)
            X = pd.DataFrame([features], columns=expected_features)

            X_scaled = scaler.transform(X)
            ml_pred = int(model.predict(X_scaled)[0])

            final_is_c2 = ml_pred == 1
            action = "block" if final_is_c2 and args.enable_block else "allow"

            block_note = None
            if action == "block":
                block_note = maybe_block(flow.initiator_ip, flow.responder_ip, blocked_pairs, args.dry_run_block)

            alert = {
                "timestamp": datetime.utcnow().isoformat(timespec="seconds") + "Z",
                "flow_id": {
                    "src_ip": flow.initiator_ip,
                    "dst_ip": flow.responder_ip,
                    "dst_port": flow.dst_port,
                    "protocol": flow.protocol,
                },
                "ml_pred": ml_pred,
                "ml_top_reasons": shap_reasons(explainer, X_scaled, X, expected_features),
                "action": action,
            }

            if block_note:
                alert["block_note"] = block_note

            try:
                send_alert(args.monitor_host, args.monitor_port, alert)
            except Exception as exc:
                print(f"[WARN] failed to send alert: {exc}")

            print(
                f"[FLOW] {flow.initiator_ip}->{flow.responder_ip}:{flow.dst_port} "
                f"ml_pred={ml_pred} action={action}"
            )


if __name__ == "__main__":
    main()
