import sys
import logging
import joblib
import pandas as pd
import numpy as np
from collections import defaultdict
from scapy.all import sniff, IP, IPv6, TCP, UDP
import warnings

try:
    import shap
    HAS_SHAP = True
except ImportError:
    HAS_SHAP = False
    print("[!] SHAP library not found, explainability will be disabled.")

warnings.filterwarnings("ignore")
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

MODEL_PATH = "/home/ioht22/contiki-ng/FYP/live_rf_timing_model.joblib"
SCALER_PATH = "/home/ioht22/contiki-ng/FYP/live_rf_timing_scaler.joblib"
FEATURES_PATH = "/home/ioht22/contiki-ng/FYP/live_rf_timing_features.joblib"

INTERFACE = "tun0"
MIN_PKTS_PER_INFERENCE = 12
REPUTATION_C2_THRESHOLD = 0.65

print("Loading Machine Learning Model...")
try:
    model = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)
    FEATURES = list(joblib.load(FEATURES_PATH))
except Exception as e:
    print(f"Failed to load timing model artifacts: {e}")
    sys.exit(1)

if HAS_SHAP:
    print("Initializing SHAP Explainer...")
    try:
        explainer = shap.TreeExplainer(model)
    except Exception as e:
        print(f"Failed to initialize TreeExplainer: {e}")
        HAS_SHAP = False

active_flows = defaultdict(
    lambda: {"fwd": [], "bwd": [], "start_time": None, "last_time": None}
)


def extract_features(flow_data):
    fwd_packets = flow_data["fwd"]
    bwd_packets = flow_data["bwd"]

    if len(fwd_packets) + len(bwd_packets) < MIN_PKTS_PER_INFERENCE:
        return None

    all_packets = fwd_packets + bwd_packets
    all_packets.sort(key=lambda x: x["timestamp"])

    timestamps = [p["timestamp"] for p in all_packets]
    if len(timestamps) < 2:
        return None

    iats = np.diff(timestamps)
    duration = timestamps[-1] - timestamps[0]
    total_packets = len(all_packets)

    iat_mean = float(np.mean(iats)) if len(iats) > 0 else 0.0
    iat_min = float(np.min(iats)) if len(iats) > 0 else 0.0
    iat_max = float(np.max(iats)) if len(iats) > 0 else 0.0
    iat_std = float(np.std(iats)) if len(iats) > 0 else 0.0

    directionality_ratio = (
        float(len(fwd_packets)) / float(total_packets) if total_packets > 0 else 0.0
    )
    flow_periodicity = iat_std / iat_mean if iat_mean > 0 else 0.0

    return {
        "flow_duration": float(duration),
        "packet_count_fwd": float(len(fwd_packets)),
        "packet_count_bwd": float(len(bwd_packets)),
        "iat_mean": iat_mean,
        "iat_std": iat_std,
        "iat_max": iat_max,
        "iat_min": iat_min,
        "flow_periodicity": float(flow_periodicity),
        "directionality_ratio": float(directionality_ratio),
    }


def get_shap_reasons(x_scaled, x_raw):
    if not HAS_SHAP:
        return []

    try:
        shap_vals = explainer.shap_values(x_scaled)

        if isinstance(shap_vals, list):
            if len(shap_vals) > 1:
                c2_shap = np.array(shap_vals[1])[0]
            else:
                c2_shap = np.array(shap_vals[0])[0]
        else:
            arr = np.array(shap_vals)
            if arr.ndim == 3:
                if arr.shape[0] == 1 and arr.shape[2] >= 2:
                    c2_shap = arr[0, :, 1]
                elif arr.shape[1] == 1 and arr.shape[0] >= 2:
                    c2_shap = arr[1, 0, :]
                else:
                    c2_shap = arr[0, :, 0]
            elif arr.ndim == 2:
                c2_shap = arr[0]
            elif arr.ndim == 1:
                c2_shap = arr
            else:
                return []

        top_indices = np.argsort(np.abs(c2_shap))[-3:][::-1]
        reasons = []
        for idx in top_indices:
            impact = float(c2_shap[idx])
            feat_name = FEATURES[idx]
            feat_val = float(x_raw[0, idx])
            direction = "C2" if impact >= 0 else "Benign"
            reasons.append(
                f"{feat_name}={feat_val:.4f} (push->{direction}, shap={impact:.4f})"
            )
        return reasons
    except Exception as e:
        return [f"SHAP error: {e}"]


def reputation_predict(features):
    """Rule-based reputation detector used as a secondary signal.

    ML prediction remains primary. This score is only consulted when ML predicts benign.
    """
    directionality = float(features.get("directionality_ratio", 0.0))
    iat_std = float(features.get("iat_std", 0.0))
    periodicity_cv = float(features.get("flow_periodicity", 0.0))
    fwd = float(features.get("packet_count_fwd", 0.0))
    bwd = float(features.get("packet_count_bwd", 0.0))
    total = max(fwd + bwd, 1.0)

    # Higher score => more beacon-like behavior
    low_jitter_score = max(0.0, 1.0 - min(iat_std / 1.5, 1.0))
    low_cv_score = max(0.0, 1.0 - min(periodicity_cv / 1.2, 1.0))
    asymmetry_score = min(abs(directionality - 0.5) * 2.0, 1.0)
    low_reply_score = max(0.0, 1.0 - min(bwd / total, 1.0))

    rep_score = (
        0.35 * low_jitter_score
        + 0.30 * asymmetry_score
        + 0.20 * low_cv_score
        + 0.15 * low_reply_score
    )
    rep_pred = 1 if rep_score >= REPUTATION_C2_THRESHOLD else 0

    details = {
        "low_jitter": low_jitter_score,
        "asymmetry": asymmetry_score,
        "low_cv": low_cv_score,
        "low_reply": low_reply_score,
    }
    return rep_pred, rep_score, details


def process_packet(packet):
    try:
        if IPv6 in packet:
            src_ip = packet[IPv6].src
            dst_ip = packet[IPv6].dst
        elif IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
        else:
            return

        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            proto = "TCP"
        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            proto = "UDP"
        else:
            src_port = 0
            dst_port = 0
            proto = "OTHER"

        if "fe80" in str(src_ip) or "fe80" in str(dst_ip):
            return

        print(f" [+] Packet Captured: {src_ip} -> {dst_ip} ({proto}) len={len(packet)}")

        if (str(src_ip), src_port) < (str(dst_ip), dst_port):
            f_key = (src_ip, dst_ip, src_port, dst_port, proto)
            direction = "fwd"
        else:
            f_key = (dst_ip, src_ip, dst_port, src_port, proto)
            direction = "bwd"

        timestamp = float(packet.time)
        pkt_len = len(packet)

        flow = active_flows[f_key]
        if flow["start_time"] is None:
            flow["start_time"] = timestamp

        flow["last_time"] = timestamp
        flow[direction].append({"timestamp": timestamp, "length": pkt_len})

        total_pkts = len(flow["fwd"]) + len(flow["bwd"])
        if total_pkts < MIN_PKTS_PER_INFERENCE:
            return

        features = extract_features(flow)
        if features is None:
            return

        df = pd.DataFrame([features])
        for col in FEATURES:
            if col not in df.columns:
                df[col] = 0.0

        X = df[FEATURES]
        X_scaled = scaler.transform(X)

        prediction = int(model.predict(X_scaled)[0])

        src, dst, sp, dp, pr = f_key
        flow_name = f"{src}:{sp} <-> {dst}:{dp} [{pr}]"

        if prediction == 1:
            print(f"    => [!] ML PREDICTION=1 (C2) | Flow: {flow_name} | Pkts: {total_pkts}")
        else:
            print(f"    => [*] ML PREDICTION=0 (Benign) | Flow: {flow_name} | Pkts: {total_pkts}")

        rep_pred, rep_score, rep_details = reputation_predict(features)
        if rep_pred == 1:
            print(
                f"    => [R] REPUTATION PREDICTION=1 (C2) | Score: {rep_score:.3f} | "
                f"Flow: {flow_name}"
            )
        else:
            print(
                f"    => [R] REPUTATION PREDICTION=0 (Benign) | Score: {rep_score:.3f} | "
                f"Flow: {flow_name}"
            )
        print(
            "       => REP components: "
            f"low_jitter={rep_details['low_jitter']:.3f}, "
            f"asymmetry={rep_details['asymmetry']:.3f}, "
            f"low_cv={rep_details['low_cv']:.3f}, "
            f"low_reply={rep_details['low_reply']:.3f}"
        )

        # Final decision policy requested by user:
        # - If ML says C2, final is C2.
        # - If ML says benign, consult reputation prediction.
        final_pred = 1 if prediction == 1 else rep_pred
        final_source = "ML-priority" if prediction == 1 else "Reputation fallback"
        if final_pred == 1:
            print(f"    => [!] FINAL DECISION=1 (C2) | Source: {final_source}")
        else:
            print(f"    => [*] FINAL DECISION=0 (Benign) | Source: {final_source}")

        reasons = get_shap_reasons(X_scaled, X.to_numpy(dtype=float))
        if reasons:
            print(f"       => SHAP: {' | '.join(reasons)}")

        # Reset after each inference window.
        active_flows[f_key] = {"fwd": [], "bwd": [], "start_time": None, "last_time": None}

    except Exception:
        import traceback
        traceback.print_exc()


print("\n=======================================================")
print("   REAL-TIME GATEWAY INFERENCE SCRIPT RUNNING")
print("=======================================================")
print(
    f"[*] Mode: ML binary + reputation secondary (ML prioritized), "
    f"min_pkts={MIN_PKTS_PER_INFERENCE}, rep_c2_threshold={REPUTATION_C2_THRESHOLD}"
)
print(f"[*] Loaded timing feature set ({len(FEATURES)}): {FEATURES}")
print(f"[*] Listening on {INTERFACE} for IPv6 packets...\n")

sniff(iface=INTERFACE, prn=process_packet, store=False)
