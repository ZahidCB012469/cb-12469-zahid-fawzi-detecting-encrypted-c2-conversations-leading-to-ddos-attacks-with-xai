import sys
import time
import logging
import joblib
import pandas as pd
import numpy as np
from collections import defaultdict
from scapy.all import sniff, IP, IPv6, TCP, UDP
import warnings
import shap

# Suppress warnings
warnings.filterwarnings('ignore')
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

print("Loading Machine Learning Model...")
# Load the Option 2 Timing model and Scaler
try:
    model = joblib.load('/home/ioht22/contiki-ng/FYP/live_rf_timing_model.joblib')
    scaler = joblib.load('/home/ioht22/contiki-ng/FYP/live_rf_timing_scaler.joblib')
    FEATURES = joblib.load('/home/ioht22/contiki-ng/FYP/live_rf_timing_features.joblib')
    
    # Initialize the SHAP explainer
    explainer = shap.TreeExplainer(model)
    
    print(" Successfully loaded Option 2 Timing Model, Scaler, and SHAP Explainer.")
except Exception as e:
    print(f"Failed to load Option 2 model/scaler: {e}")
    sys.exit(1)

active_flows = defaultdict(lambda: {'fwd': [], 'bwd': [], 'start_time': None, 'last_time': None, 'predicted': False})

def extract_features(flow_key, flow_data):
    fwd_packets = flow_data['fwd']
    bwd_packets = flow_data['bwd']
    
    if len(fwd_packets) + len(bwd_packets) < 3:
        return None
        
    all_packets = fwd_packets + bwd_packets
    all_packets.sort(key=lambda x: x['timestamp'])
    
    timestamps = [p['timestamp'] for p in all_packets]
    fwd_lengths = [p['length'] for p in fwd_packets]
    bwd_lengths = [p['length'] for p in bwd_packets]
    all_lengths = fwd_lengths + bwd_lengths
    
    duration = timestamps[-1] - timestamps[0] if len(timestamps) > 1 else 0
    
    iats = np.diff(timestamps)
    iat_mean = np.mean(iats) if len(iats) > 0 else 0
    iat_min = np.min(iats) if len(iats) > 0 else 0
    iat_max = np.max(iats) if len(iats) > 0 else 0
    iat_std = np.std(iats) if len(iats) > 0 else 0
    
    pkt_mean = np.mean(all_lengths)
    pkt_min = np.min(all_lengths)
    pkt_max = np.max(all_lengths)
    pkt_std = np.std(all_lengths)
    
    total_packets = len(fwd_packets) + len(bwd_packets)
    directionality_ratio = len(fwd_packets) / total_packets if total_packets > 0 else 1.0
    flow_periodicity = iat_std / iat_mean if iat_mean > 0 else 0
    
    row = {
        'flow_duration': duration,
        'packet_count_fwd': len(fwd_packets),
        'packet_count_bwd': len(bwd_packets),
        'byte_count_fwd': sum(fwd_lengths),
        'byte_count_bwd': sum(bwd_lengths) if bwd_lengths else 0,
        'iat_mean': iat_mean,
        'iat_min': iat_min,
        'iat_max': iat_max,
        'iat_std': iat_std,
        'packet_size_mean': pkt_mean,
        'packet_size_min': pkt_min,
        'packet_size_max': pkt_max,
        'packet_size_std': pkt_std,
        'flow_periodicity': flow_periodicity,
        'directionality_ratio': directionality_ratio,
        'dns_query_count': 0,
        'dns_response_count': 0,
        'dns_query_frequency': 0,
        'unique_endpoints': 1
    }
    return row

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
            proto = 'TCP'
        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            proto = 'UDP'
        else:
            src_port = 0
            dst_port = 0
            proto = 'OTHER'
            
        if "fe80" in str(src_ip) or "fe80" in str(dst_ip):
            return

        print(f" [+] Packet Captured: {src_ip} -> {dst_ip} ({proto}) len={len(packet)}")

        # Ensure canonical logic exactly matches the training script (Tuple format!)
        if (str(src_ip), src_port) < (str(dst_ip), dst_port):
            flow_key = (src_ip, dst_ip, src_port, dst_port, proto)
            direction = 'fwd'
        else:
            flow_key = (dst_ip, src_ip, dst_port, src_port, proto)
            direction = 'bwd'
            
        timestamp = float(packet.time)
        length = len(packet)
        
        flow = active_flows[flow_key]
        if flow['start_time'] is None:
            flow['start_time'] = timestamp

        flow['last_time'] = timestamp
        flow[direction].append({'timestamp': timestamp, 'length': length})
        
        total_pkts = len(flow['fwd']) + len(flow['bwd'])
        
        if total_pkts >= 3:
            features = extract_features(flow_key, flow)
            if features:
                # 1. Load into DataFrame
                df = pd.DataFrame([features], columns=FEATURES)
                
                # 2. Scale the features identically to Option 2 training
                X_scaled = scaler.transform(df)
                
                # 3. Simple Binary Prediction
                prediction = model.predict(X_scaled)[0]
                
                # 4. Generate SHAP Explanations
                shap_vals = explainer.shap_values(X_scaled)
                # Some SHAP versions return a list of arrays (one for each class), others a single array. 
                # For binary RF, class 1 is usually index 1.
                if isinstance(shap_vals, list):
                    c2_shap = shap_vals[1][0]
                else:
                    # If it's a newer SHAP version with a 2D/3D array, extract the C2 class
                    c2_shap = shap_vals[0, :, 1] if len(shap_vals.shape) == 3 else shap_vals[0]

                # Get the top 3 driving features for this specific decision
                top_indices = np.argsort(np.abs(c2_shap))[-3:][::-1]
                top_reasons = []
                for i in top_indices:
                    feat_name = FEATURES[i]
                    feat_val = df.iloc[0, i]
                    impact = c2_shap[i]
                    direction_str = "increased" if impact > 0 else "decreased"
                    top_reasons.append(f"{feat_name}={feat_val:.2f} ({direction_str} risk)")
                
                reason_str = " | ".join(top_reasons)
                
                src, dst, sp, dp, pr = flow_key
                flow_name = f"{src}:{sp} <-> {dst}:{dp} [{pr}]"
                
                if prediction == 1 or str(prediction) in ["C&C", "C2", "Beacon", "Malicious"]:
                    print(f"    => [!] ML DETECTED C2: {flow_name} | Pkts: {total_pkts}")
                    print(f"       => SHAP Why? {reason_str}")
                else:
                    print(f"    => [*] ML DETECTED BENIGN: {flow_name} | Pkts: {total_pkts}")
                    print(f"       => SHAP Why? {reason_str}")

    except Exception as e:
        print(f"Error processing packet: {e}")

print("\n=======================================================")
print("   REAL-TIME IOT GATEWAY BEACONING DETECTOR ")
print("=======================================================")
print("[*] Listening on Interface: tun0")
print("[*] Waiting for IPv6 network traffic from Motes...\n")

sniff(iface="tun0", prn=process_packet, store=False)
