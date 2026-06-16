import joblib, pandas as pd, numpy as np

# Replicate the live gateway feature extractor logic exactly
def extract_features(timestamps):
    iats = np.diff(timestamps)
    iat_mean = np.mean(iats)
    iat_std = np.std(iats)
    iat_max = np.max(iats)
    iat_min = np.min(iats)
    duration = timestamps[-1] - timestamps[0]
    
    total_packets = len(timestamps)
    # in gateway logic, all udp traffic 202->1 is bwd=12, fwd=0
    packet_count_bwd = total_packets
    packet_count_fwd = 0
    directionality_ratio = packet_count_fwd / total_packets
    flow_periodicity = iat_std / iat_mean if iat_mean>0 else 0
    
    features = {
        'flow_duration': duration,
        'packet_count_fwd': packet_count_fwd,
        'packet_count_bwd': packet_count_bwd,
        'iat_mean': iat_mean,
        'iat_std': iat_std,
        'iat_max': iat_max,
        'iat_min': iat_min,
        'flow_periodicity': flow_periodicity,
        'directionality_ratio': directionality_ratio
    }
    return features

model = joblib.load('/home/ioht22/contiki-ng/FYP/live_rf_timing_model.joblib')
scaler = joblib.load('/home/ioht22/contiki-ng/FYP/live_rf_timing_scaler.joblib')
FEATURES = joblib.load('/home/ioht22/contiki-ng/FYP/live_rf_timing_features.joblib')

# Try 203: 12 packets separated by 5 seconds
ts_203 = [i * 5.0 for i in range(12)]
f203 = extract_features(ts_203)
df203 = pd.DataFrame([[f203[k] for k in FEATURES]], columns=FEATURES)

# Try 202: 12 packets separated by random intervals 20-60 secs. Average ~40s.
ts_202 = [0]
for i in range(11):
    ts_202.append(ts_202[-1] + np.random.uniform(20, 60))
f202 = extract_features(ts_202)
df202 = pd.DataFrame([[f202[k] for k in FEATURES]], columns=FEATURES)

print("203 Beacon:", model.predict_proba(scaler.transform(df203))[0])
print("202 Benign:", model.predict_proba(scaler.transform(df202))[0])

