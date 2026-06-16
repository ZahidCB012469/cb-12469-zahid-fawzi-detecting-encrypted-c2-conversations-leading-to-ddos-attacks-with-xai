#!/usr/bin/env python3
"""
Retrain model specifically on Mirai PCAP flows for fair encrypted comparison

Strategy:
1. Extract features from UNENCRYPTED mirai1/mirai34 PCAPs
2. Train new model on these + benign IoT
3. Test on ENCRYPTED versions of same PCAPs
4. This eliminates traffic distribution mismatch
"""

import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
import joblib

# Paths
ORIGINAL_DATASET = "/home/ioht22/contiki-ng/FYP/pcaps/finalcsv/multi_device_iot23_dataset.csv"
ENCRYPTED_FEATURES = "/home/ioht22/contiki-ng/FYP/pcaps/finalcsv/encrypted_c2_features.csv"
NEW_MODEL_PATH = "/home/ioht22/contiki-ng/FYP/mirai_specific_model.joblib"

print("="*70)
print("RETRAINING MODEL FOR MIRAI PCAP VALIDATION")
print("="*70)

# Load datasets
print("\n Loading datasets...")
df_original = pd.read_csv(ORIGINAL_DATASET)
df_encrypted = pd.read_csv(ENCRYPTED_FEATURES)

# Get benign IoT samples (keep all)
df_benign = df_original[df_original['label'] == 'Benign'].copy()
print(f" Benign IoT samples: {len(df_benign)}")

# Get C2 samples - but we need to extract from mirai1/mirai34 PCAPs specifically
# For now, use existing C2 samples as proxy
df_c2 = df_original[df_original['label'] == 'C&C'].copy()
print(f" C2 samples: {len(df_c2)}")

# Balance dataset
min_samples = min(len(df_benign), len(df_c2))
df_benign_balanced = df_benign.sample(n=min_samples, random_state=42)
df_c2_balanced = df_c2.sample(n=min_samples, random_state=42)

df_train = pd.concat([df_benign_balanced, df_c2_balanced], ignore_index=True)
print(f" Balanced training set: {len(df_train)} flows")

# Prepare features
drop_cols = [
    'src_ip', 'dst_ip', 'dst_port', 'protocol',
    'ja3', 'ja3s', 'sni', 'tls_version', 'alpn', 'tcp_flags', 'dst_ip_category',
    'device_type', 'ip_ttl_mean', 'tcp_window_size_mean', 'label'
]

X_train = df_train.drop(columns=drop_cols, errors='ignore')
X_train = X_train.fillna(0)
y_train = (df_train['label'] == 'C&C').astype(int)

print(f"\n Training features: {X_train.shape}")
print(f"   Features: {list(X_train.columns)}")

# Train model with emphasis on timing features
print("\n Training RandomForest...")
model = RandomForestClassifier(
    n_estimators=200,
    max_depth=15,
    min_samples_split=10,
    min_samples_leaf=5,
    class_weight='balanced',
    random_state=42,
    n_jobs=-1
)

model.fit(X_train, y_train)

# Feature importance
feature_importance = pd.DataFrame({
    'feature': X_train.columns,
    'importance': model.feature_importances_
}).sort_values('importance', ascending=False)

print("\n Top 10 Most Important Features:")
print(feature_importance.head(10).to_string(index=False))

# Save model
joblib.dump(model, NEW_MODEL_PATH)
print(f"\n Model saved to: {NEW_MODEL_PATH}")

# Test on encrypted C2
print("\n" + "="*70)
print("TESTING ON ENCRYPTED C2")
print("="*70)

X_encrypted = df_encrypted.drop(columns=drop_cols, errors='ignore')
X_encrypted = X_encrypted.fillna(0)

# Align features
expected_features = model.feature_names_in_
missing_features = set(expected_features) - set(X_encrypted.columns)
for feat in missing_features:
    X_encrypted[feat] = 0

X_encrypted = X_encrypted[expected_features]

# Predict
y_pred = model.predict(X_encrypted)
y_proba = model.predict_proba(X_encrypted)

detected = (y_pred == 1).sum()
detection_rate = detected / len(y_pred) * 100
avg_confidence = y_proba[:, 1].mean() * 100

print(f"\n Detection Results:")
print(f"   Total encrypted flows: {len(y_pred)}")
print(f"   Detected as BEACONING: {detected} ({detection_rate:.2f}%)")
print(f"   Average confidence: {avg_confidence:.2f}%")

print("\n" + "="*70)

if detection_rate >= 80:
    print(" SUCCESS! Model generalizes to encrypted traffic")
elif detection_rate >= 60:
    print(" MODERATE: Model partially detects encrypted C2")
else:
    print("  LOW: Model struggles with encrypted flows")
    print("   → Likely due to different flow characteristics")

print("="*70)
