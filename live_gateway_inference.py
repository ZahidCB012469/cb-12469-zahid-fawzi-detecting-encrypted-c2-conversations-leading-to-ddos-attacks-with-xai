import sys
import logging
import joblib
import pandas as pd
import numpy as np
import os
import ipaddress
import json
from collections import defaultdict
from urllib import request, parse
# pyrefly: ignore [missing-import]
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


def load_env_file(env_path: str) -> None:
    if not os.path.exists(env_path):
        return

    try:
        with open(env_path, "r", encoding="utf-8") as env_file:
            for raw_line in env_file:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue

                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")

                if key and key not in os.environ:
                    os.environ[key] = value
    except OSError as exc:
        print(f"[!] Could not read {env_path}: {exc}")

MODEL_PATH = "/home/ioht22/contiki-ng/FYP/live_rf_timing_model.joblib"
SCALER_PATH = "/home/ioht22/contiki-ng/FYP/live_rf_timing_scaler.joblib"
FEATURES_PATH = "/home/ioht22/contiki-ng/FYP/live_rf_timing_features.joblib"

INTERFACE = "tun0"
MIN_PKTS_PER_INFERENCE = 12
REPUTATION_C2_THRESHOLD = 60.0

load_env_file(os.path.join(os.path.dirname(__file__), ".env"))

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
VT_API_KEY = os.getenv("VT_API_KEY", "").strip()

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

abuse_cache = {}
vt_ip_cache = {}
vt_domain_cache = {}
vt_hash_cache = {}


def normalize_text(value: str) -> str:
    text = "" if value is None else str(value).strip()
    return text if text and text.lower() != "nan" else ""


def normalize_hash(value: str) -> str:
    return normalize_text(value).lower()


def is_public_ip(ip_text: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(str(ip_text))
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        )
    except Exception:
        return False


def http_get_json(url: str, headers: dict = None, timeout: int = 20):
    req = request.Request(url, headers=headers or {}, method="GET")
    with request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="ignore")
        return json.loads(raw) if raw else {}


def vt_score_from_stats(stats: dict) -> float:
    if not isinstance(stats, dict) or len(stats) == 0:
        return None
    malicious = float(stats.get("malicious", 0))
    suspicious = float(stats.get("suspicious", 0))
    harmless = float(stats.get("harmless", 0))
    undetected = float(stats.get("undetected", 0))
    total = malicious + suspicious + harmless + undetected
    if total <= 0:
        return None
    score = ((malicious + 0.5 * suspicious) / total) * 100.0
    return float(np.clip(score, 0, 100))


def query_abuseipdb(ip_text: str):
    ip_text = normalize_text(ip_text)
    if ip_text in abuse_cache:
        return abuse_cache[ip_text]
    if not ABUSEIPDB_API_KEY or not ip_text or not is_public_ip(ip_text):
        abuse_cache[ip_text] = None
        return None

    base = "https://api.abuseipdb.com/api/v2/check"
    q = parse.urlencode({"ipAddress": ip_text, "maxAgeInDays": 90, "verbose": ""})
    url = f"{base}?{q}"
    headers = {"Accept": "application/json", "Key": ABUSEIPDB_API_KEY}
    try:
        data = http_get_json(url, headers=headers)
        payload = data.get("data", {})
        score = float(payload.get("abuseConfidenceScore", 0.0))
        out = {
            "source": "abuseipdb",
            "indicator": ip_text,
            "score": float(np.clip(score, 0, 100)),
            "raw": payload,
        }
        abuse_cache[ip_text] = out
        return out
    except Exception:
        abuse_cache[ip_text] = None
        return None


def query_vt_ip(ip_text: str):
    ip_text = normalize_text(ip_text)
    if ip_text in vt_ip_cache:
        return vt_ip_cache[ip_text]
    if not VT_API_KEY or not ip_text or not is_public_ip(ip_text):
        vt_ip_cache[ip_text] = None
        return None

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{parse.quote(str(ip_text))}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        data = http_get_json(url, headers=headers)
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        score = vt_score_from_stats(stats)
        out = {
            "source": "virustotal_ip",
            "indicator": ip_text,
            "score": score,
            "raw": stats,
        }
        vt_ip_cache[ip_text] = out
        return out
    except Exception:
        vt_ip_cache[ip_text] = None
        return None


def query_vt_domain(domain_text: str):
    domain_text = normalize_text(domain_text).lower()
    if domain_text in vt_domain_cache:
        return vt_domain_cache[domain_text]
    if not VT_API_KEY or not domain_text:
        vt_domain_cache[domain_text] = None
        return None

    url = f"https://www.virustotal.com/api/v3/domains/{parse.quote(domain_text)}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        data = http_get_json(url, headers=headers)
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        score = vt_score_from_stats(stats)
        out = {
            "source": "virustotal_domain",
            "indicator": domain_text,
            "score": score,
            "raw": stats,
        }
        vt_domain_cache[domain_text] = out
        return out
    except Exception:
        vt_domain_cache[domain_text] = None
        return None


def query_vt_hash(hash_text: str, label: str):
    hash_text = normalize_hash(hash_text)
    cache_key = f"{label}:{hash_text}"
    if cache_key in vt_hash_cache:
        return vt_hash_cache[cache_key]
    if not VT_API_KEY or not hash_text:
        vt_hash_cache[cache_key] = None
        return None

    url = f"https://www.virustotal.com/api/v3/files/{parse.quote(hash_text)}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        data = http_get_json(url, headers=headers)
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        score = vt_score_from_stats(stats)
        out = {
            "source": "virustotal_file",
            "indicator": hash_text,
            "label": label,
            "score": score,
            "raw": stats,
        }
        vt_hash_cache[cache_key] = out
        return out
    except Exception:
        vt_hash_cache[cache_key] = None
        return None


def extract_reputation_indicators(packet):
    """Best-effort extraction of SNI/JA3/JA3S from packet metadata.

    If not available in packet decode, return empty strings and rely on IP reputation.
    """
    sni = ""
    ja3 = ""
    ja3s = ""

    # Some parsing stacks expose these attributes directly.
    for attr in ("sni", "server_name"):
        try:
            value = getattr(packet, attr, "")
            if normalize_text(value):
                sni = normalize_text(value)
                break
        except Exception:
            pass

    for attr in ("ja3", "ja3_hash"):
        try:
            value = getattr(packet, attr, "")
            if normalize_hash(value):
                ja3 = normalize_hash(value)
                break
        except Exception:
            pass

    for attr in ("ja3s", "ja3s_hash"):
        try:
            value = getattr(packet, attr, "")
            if normalize_hash(value):
                ja3s = normalize_hash(value)
                break
        except Exception:
            pass

    return sni, ja3, ja3s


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


def reputation_predict(src_ip: str, dst_ip: str, sni: str, ja3: str, ja3s: str):
    """API-based reputation detector using IP/SNI/JA3/JA3S indicators."""
    src_ip = normalize_text(src_ip)
    dst_ip = normalize_text(dst_ip)
    sni = normalize_text(sni)
    ja3 = normalize_hash(ja3)
    ja3s = normalize_hash(ja3s)

    src_abuse = query_abuseipdb(src_ip)
    dst_abuse = query_abuseipdb(dst_ip)
    src_vt_ip = query_vt_ip(src_ip)
    dst_vt_ip = query_vt_ip(dst_ip)
    sni_vt = query_vt_domain(sni)
    ja3_vt = query_vt_hash(ja3, "ja3")
    ja3s_vt = query_vt_hash(ja3s, "ja3s")

    scores = {
        "src_abuseipdb_score": (
            src_abuse["score"] if src_abuse and src_abuse.get("score") is not None else None
        ),
        "dst_abuseipdb_score": (
            dst_abuse["score"] if dst_abuse and dst_abuse.get("score") is not None else None
        ),
        "src_vt_ip_score": (
            src_vt_ip["score"] if src_vt_ip and src_vt_ip.get("score") is not None else None
        ),
        "dst_vt_ip_score": (
            dst_vt_ip["score"] if dst_vt_ip and dst_vt_ip.get("score") is not None else None
        ),
        "sni_vt_score": sni_vt["score"] if sni_vt and sni_vt.get("score") is not None else None,
        "ja3_vt_score": ja3_vt["score"] if ja3_vt and ja3_vt.get("score") is not None else None,
        "ja3s_vt_score": (
            ja3s_vt["score"] if ja3s_vt and ja3s_vt.get("score") is not None else None
        ),
    }

    weights = {
        "src_abuseipdb_score": 0.14,
        "dst_abuseipdb_score": 0.14,
        "src_vt_ip_score": 0.12,
        "dst_vt_ip_score": 0.12,
        "sni_vt_score": 0.16,
        "ja3_vt_score": 0.16,
        "ja3s_vt_score": 0.16,
    }

    weighted_parts = []
    for key, weight in weights.items():
        value = scores[key]
        if value is not None:
            weighted_parts.append((weight, value))

    if weighted_parts:
        w_sum = sum(weight for weight, _ in weighted_parts)
        rep_score = sum(weight * score for weight, score in weighted_parts) / w_sum
    else:
        rep_score = 0.0

    rep_pred = 1 if rep_score >= REPUTATION_C2_THRESHOLD else 0
    indicator_key = " | ".join([src_ip, dst_ip, sni, ja3, ja3s])

    details = {
        "indicator_key": indicator_key,
        "scores": scores,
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

        sni, ja3, ja3s = extract_reputation_indicators(packet)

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

        rep_pred, rep_score, rep_details = reputation_predict(src, dst, sni, ja3, ja3s)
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
            "       => Reputation indicators: "
            f"src_ip={src}, dst_ip={dst}, sni={normalize_text(sni) or '-'}, "
            f"ja3={normalize_hash(ja3) or '-'}, ja3s={normalize_hash(ja3s) or '-'}"
        )
        print(
            "       => REP API scores: "
            f"{rep_details['scores']}"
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
    f"[*] Mode: ML binary + API reputation secondary (ML prioritized), "
    f"min_pkts={MIN_PKTS_PER_INFERENCE}, rep_c2_threshold={REPUTATION_C2_THRESHOLD}"
)
print(f"[*] ABUSEIPDB_API_KEY loaded: {bool(ABUSEIPDB_API_KEY)}")
print(f"[*] VT_API_KEY loaded: {bool(VT_API_KEY)}")
print("[*] Reputation indicators: src_ip, dst_ip, sni, ja3, ja3s")
print(f"[*] Loaded timing feature set ({len(FEATURES)}): {FEATURES}")
print(f"[*] Listening on {INTERFACE} for IPv6 packets...\n")

sniff(iface=INTERFACE, prn=process_packet, store=False)
