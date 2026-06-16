#!/usr/bin/env python3
"""
Multi-Algorithm Benchmark on the Fair Balanced Dataset.

Uses the EXACT same dataset construction and GroupShuffleSplit methodology
as train_fair_balanced_rf.ipynb to ensure consistent, reproducible results.

Benchmarks: Random Forest (RF), Gradient Boosting (GB), XGBoost (XGB), MLP.
Outputs classification reports + resource metrics for each.
"""

import os
import time
import json
import psutil
import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.metrics import (
    classification_report, confusion_matrix,
    accuracy_score, precision_score, recall_score, f1_score
)

try:
    from xgboost import XGBClassifier
    HAS_XGB = True
except ImportError:
    HAS_XGB = False
    print("[!] xgboost not found, skipping XGB benchmark.")

# ──────────────────────────────────────────────
# 1. Load the fair balanced dataset
# ──────────────────────────────────────────────
TARGET_SAMPLES = 1362

benign_path = "/home/ioht22/contiki-ng/FYP/pcaps/finalcsv/timed_benign_features_expanded.csv"
c2_path = "/home/ioht22/contiki-ng/FYP/pcaps/finalcsv/unencrypted_mirai_features.csv"

df_benign = pd.read_csv(benign_path)
df_c2 = pd.read_csv(c2_path)

print(f"Original datasets:\n - Benign: {len(df_benign):,} flows\n - C&C:    {len(df_c2):,} flows\n")

# Undersample to 1,362 each
df_benign_sampled = df_benign.sample(n=TARGET_SAMPLES, random_state=42)
df_c2_sampled = df_c2.sample(n=TARGET_SAMPLES, random_state=42)

common_cols = [
    'src_ip', 'dst_ip', 'dst_port', 'protocol',
    'flow_duration', 'packet_count_fwd', 'packet_count_bwd',
    'byte_count_fwd', 'byte_count_bwd', 'iat_mean', 'iat_std',
    'iat_max', 'iat_min', 'packet_size_mean', 'packet_size_std',
    'packet_size_max', 'packet_size_min', 'flow_periodicity',
    'directionality_ratio', 'label'
]

df_balanced = pd.concat([
    df_benign_sampled[common_cols],
    df_c2_sampled[common_cols]
], ignore_index=True)

print(f"Balanced dataset: {len(df_balanced):,} flows")
print(df_balanced['label'].value_counts())

# ──────────────────────────────────────────────
# 2. Prepare features (identical to notebook)
# ──────────────────────────────────────────────
df_balanced = df_balanced.replace([np.inf, -np.inf], np.nan).fillna(0)
df_balanced['session_id'] = df_balanced.groupby(
    ['src_ip', 'dst_ip', 'dst_port', 'protocol']
).ngroup()

y = df_balanced['label'].apply(lambda x: 1 if x in ['C&C', 'Malicious'] else 0)
groups = df_balanced['session_id']

drop_cols = ['label', 'session_id', 'src_ip', 'dst_ip', 'dst_port', 'protocol']
X = df_balanced.drop(columns=drop_cols)

feature_cols = list(X.columns)
print(f"\nFeature columns ({len(feature_cols)}): {feature_cols}")
print(f"Total sessions: {groups.nunique():,}")

# GroupShuffleSplit (same seed as notebook)
gss = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=42)
train_idx, test_idx = next(gss.split(X, y, groups))

X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
y_train, y_test = y.iloc[train_idx], y.iloc[test_idx]

scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)

print(f"Train: {X_train.shape[0]:,} flows | Test: {X_test.shape[0]:,} flows\n")

# ──────────────────────────────────────────────
# 3. Define models
# ──────────────────────────────────────────────
models = {
    "RF": RandomForestClassifier(
        n_estimators=200, max_depth=15, min_samples_split=10,
        min_samples_leaf=5, class_weight='balanced',
        random_state=42, n_jobs=-1
    ),
    "GB": GradientBoostingClassifier(
        n_estimators=200, max_depth=5, learning_rate=0.1,
        random_state=42
    ),
    "MLP": MLPClassifier(
        hidden_layer_sizes=(128, 64, 32), activation='relu',
        solver='adam', max_iter=500, random_state=42
    ),
}

if HAS_XGB:
    models["XGB"] = XGBClassifier(
        n_estimators=200, max_depth=5, learning_rate=0.1,
        use_label_encoder=False, eval_metric='logloss',
        random_state=42, n_jobs=-1
    )

# ──────────────────────────────────────────────
# 4. Benchmark each model
# ──────────────────────────────────────────────
results = {}

for name, clf in models.items():
    print(f"{'='*60}")
    print(f"  Benchmarking: {name}")
    print(f"{'='*60}")

    proc = psutil.Process()

    # ── Train ──
    mem_before = proc.memory_info().rss
    t0 = time.perf_counter()
    clf.fit(X_train_scaled, y_train)
    train_time = time.perf_counter() - t0
    mem_after_train = proc.memory_info().rss
    train_mem_mb = (mem_after_train - mem_before) / (1024**2)

    # ── Predict ──
    t1 = time.perf_counter()
    preds = clf.predict(X_test_scaled)
    inference_time = time.perf_counter() - t1

    # ── Throughput (latency per flow) ──
    # warm‑up
    _ = clf.predict(X_test_scaled)
    N_RUNS = 100
    t2 = time.perf_counter()
    for _ in range(N_RUNS):
        clf.predict(X_test_scaled)
    total_infer = time.perf_counter() - t2
    latency_per_flow_ms = (total_infer / (X_test_scaled.shape[0] * N_RUNS)) * 1000
    throughput = (X_test_scaled.shape[0] * N_RUNS) / total_infer

    # ── Metrics ──
    acc = accuracy_score(y_test, preds)
    prec = precision_score(y_test, preds, zero_division=0)
    rec = recall_score(y_test, preds, zero_division=0)
    f1 = f1_score(y_test, preds, zero_division=0)
    cm = confusion_matrix(y_test, preds)
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    report = classification_report(
        y_test, preds,
        target_names=['Benign (0)', 'C&C Botnet (1)'],
        zero_division=0
    )

    print(report)
    print(f"Confusion Matrix: TN={tn}, FP={fp}, FN={fn}, TP={tp}")
    print(f"Accuracy:  {acc*100:.2f}%")
    print(f"Precision: {prec*100:.2f}%")
    print(f"Recall:    {rec*100:.2f}%")
    print(f"F1-Score:  {f1*100:.2f}%")
    print(f"FPR:       {fpr*100:.4f}%")
    print(f"Train time:        {train_time:.4f} s")
    print(f"Train mem delta:   {train_mem_mb:.2f} MB")
    print(f"Latency/flow:      {latency_per_flow_ms:.6f} ms")
    print(f"Throughput:        {throughput:.2f} flows/s")
    print()

    results[name] = {
        "accuracy": round(acc * 100, 2),
        "precision": round(prec * 100, 2),
        "recall": round(rec * 100, 2),
        "f1": round(f1 * 100, 2),
        "fpr": round(fpr * 100, 4),
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
        "train_time_s": round(train_time, 4),
        "train_mem_delta_mb": round(train_mem_mb, 2),
        "latency_per_flow_ms": round(latency_per_flow_ms, 6),
        "throughput_flows_per_s": round(throughput, 2),
    }

# ──────────────────────────────────────────────
# 5. Save results
# ──────────────────────────────────────────────
output_path = "/home/ioht22/contiki-ng/FYP/benchmark_results_new.json"
with open(output_path, "w") as f:
    json.dump(results, f, indent=2)
print(f"\nResults saved to: {output_path}")

# Also a nice summary table
print(f"\n{'='*80}")
print(f"{'Model':<8}{'Acc%':<10}{'Prec%':<10}{'Rec%':<10}{'F1%':<10}{'FPR%':<12}{'Train(s)':<12}{'Lat/flow(ms)':<15}{'Throughput':<12}")
print(f"{'='*80}")
for name, m in results.items():
    print(f"{name:<8}{m['accuracy']:<10}{m['precision']:<10}{m['recall']:<10}{m['f1']:<10}{m['fpr']:<12}{m['train_time_s']:<12}{m['latency_per_flow_ms']:<15}{m['throughput_flows_per_s']:<12}")
print(f"{'='*80}")
