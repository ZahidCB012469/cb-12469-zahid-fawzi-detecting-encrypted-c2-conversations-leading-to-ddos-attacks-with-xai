#!/usr/bin/env python3
"""
Create Final Combined Dataset
Combines all three PCAP datasets and creates a comprehensive final dataset
with balanced class distribution and JA3/JA3S prioritization.
"""

import pandas as pd
import numpy as np
from pathlib import Path

print("="*80)
print("CREATING FINAL COMBINED DATASET")
print("="*80)

# Define paths
base_path = Path("/home/ioht22/contiki-ng/FYP/pcaps")
datasetcsv_path = base_path / "datasetcsv"

# Load all three datasets
print("\n Loading datasets...")

# PCAP 1: 2018-12-21
pcap1_path = datasetcsv_path / "encrypted_c2_detection_dataset.csv"
df_pcap1 = pd.read_csv(pcap1_path)
df_pcap1['source_pcap'] = '2018-12-21'
print(f" PCAP 1 (2018-12-21): {len(df_pcap1)} flows")

# PCAP 2: 2018-10-02
pcap2_path = datasetcsv_path / "2018-10-02_encrypted_c2_detection_dataset.csv"
df_pcap2 = pd.read_csv(pcap2_path)
df_pcap2['source_pcap'] = '2018-10-02'
print(f" PCAP 2 (2018-10-02): {len(df_pcap2)} flows")

# PCAP 3: Friday Working Hours
pcap3_path = base_path / "friday_working_hours_encrypted_c2_detection_dataset.csv"
df_pcap3 = pd.read_csv(pcap3_path)
df_pcap3['source_pcap'] = 'Friday-WorkingHours'
print(f" PCAP 3 (Friday-WorkingHours): {len(df_pcap3)} flows")

# Combine all datasets
print(f"\n Combining datasets...")
df_combined_all = pd.concat([df_pcap1, df_pcap2, df_pcap3], ignore_index=True)
print(f"Total combined flows: {len(df_combined_all)}")

# Display label distribution
print(f"\n Combined Label Distribution (All Data):")
for label, count in df_combined_all['label'].value_counts().items():
    percentage = (count / len(df_combined_all)) * 100
    print(f"  {label}: {count:,} ({percentage:.2f}%)")

print(f"\n Distribution by Source PCAP:")
print(df_combined_all.groupby(['source_pcap', 'label']).size().unstack(fill_value=0))

# Save full combined dataset
output_full = base_path / "full_combined_c2_detection_dataset.csv"
df_combined_all.to_csv(output_full, index=False)
print(f"\n Full combined dataset saved: {output_full}")
print(f"   Total: {len(df_combined_all):,} flows")

# ============================================================================
# CREATE BALANCED FINAL DATASET
# ============================================================================
print("\n" + "="*80)
print("CREATING BALANCED FINAL DATASET")
print("="*80)

def create_balanced_dataset_all_sources(df, target_samples_per_class=None):
    """
    Create balanced dataset with equal samples per class, prioritizing JA3/JA3S
    """
    # Separate by label
    df_c2 = df[df['label'] == 'C2'].copy()
    df_suspected = df[df['label'] == 'C2_Suspected'].copy()
    df_benign = df[df['label'] == 'Benign'].copy()
    
    print(f"\nOriginal distribution:")
    print(f"  C2: {len(df_c2):,}")
    print(f"  C2_Suspected: {len(df_suspected):,}")
    print(f"  Benign: {len(df_benign):,}")
    
    # Determine target size (minimum class or specified)
    if target_samples_per_class is None:
        target_size = min(len(df_c2), len(df_suspected), len(df_benign))
    else:
        target_size = target_samples_per_class
    
    print(f"\nTarget samples per class: {target_size:,}")
    
    def sample_class(df_class, n, class_name):
        """Sample from class, prioritizing rows with JA3/JA3S"""
        if len(df_class) <= n:
            print(f"  {class_name}: Using all {len(df_class):,} samples")
            return df_class
        
        # Prioritize rows with actual JA3/JA3S (not "None")
        has_ja3 = (df_class['ja3'] != 'None') & (df_class['ja3s'] != 'None')
        df_with_ja3 = df_class[has_ja3]
        df_without_ja3 = df_class[~has_ja3]
        
        print(f"  {class_name}: {len(df_with_ja3):,} with JA3/JA3S, {len(df_without_ja3):,} without")
        
        if len(df_with_ja3) >= n:
            # Sufficient rows with JA3/JA3S
            sampled = df_with_ja3.sample(n=n, random_state=42)
            ja3_coverage = 100.0
        else:
            # Take all with JA3/JA3S and fill remainder
            remaining = n - len(df_with_ja3)
            sampled_without = df_without_ja3.sample(n=remaining, random_state=42)
            sampled = pd.concat([df_with_ja3, sampled_without])
            ja3_coverage = (len(df_with_ja3) / n) * 100
        
        print(f"  {class_name}: Sampled {len(sampled):,} (JA3/JA3S coverage: {ja3_coverage:.1f}%)")
        return sampled
    
    # Sample each class
    df_c2_sampled = sample_class(df_c2, target_size, "C2")
    df_suspected_sampled = sample_class(df_suspected, target_size, "C2_Suspected")
    df_benign_sampled = sample_class(df_benign, target_size, "Benign")
    
    # Combine
    df_balanced = pd.concat([df_c2_sampled, df_suspected_sampled, df_benign_sampled], 
                            ignore_index=True)
    
    # Shuffle
    df_balanced = df_balanced.sample(frac=1, random_state=42).reset_index(drop=True)
    
    return df_balanced

# Create balanced dataset
df_final_balanced = create_balanced_dataset_all_sources(df_combined_all)

print(f"\n Final Balanced Dataset:")
print(f"  Total rows: {len(df_final_balanced):,}")
for label, count in df_final_balanced['label'].value_counts().items():
    percentage = (count / len(df_final_balanced)) * 100
    print(f"  {label}: {count:,} ({percentage:.2f}%)")

# Analyze JA3/JA3S coverage
ja3_coverage = (df_final_balanced['ja3'] != 'None').sum()
ja3s_coverage = (df_final_balanced['ja3s'] != 'None').sum()
both_coverage = ((df_final_balanced['ja3'] != 'None') & 
                 (df_final_balanced['ja3s'] != 'None')).sum()

print(f"\n TLS Fingerprint Coverage:")
print(f"  JA3 fingerprints: {ja3_coverage:,} ({ja3_coverage/len(df_final_balanced)*100:.1f}%)")
print(f"  JA3S fingerprints: {ja3s_coverage:,} ({ja3s_coverage/len(df_final_balanced)*100:.1f}%)")
print(f"  Both JA3 & JA3S: {both_coverage:,} ({both_coverage/len(df_final_balanced)*100:.1f}%)")

print(f"\n Source PCAP Distribution in Final Dataset:")
print(df_final_balanced['source_pcap'].value_counts())

# Save final balanced dataset
output_final = base_path / "final_balanced_c2_detection_dataset.csv"
df_final_balanced.to_csv(output_final, index=False)
print(f"\n Final balanced dataset saved: {output_final}")

# ============================================================================
# GENERATE STATISTICS
# ============================================================================
print("\n" + "="*80)
print("DATASET STATISTICS")
print("="*80)

print(f"\n Feature Statistics:")
print(f"  Total features: {len(df_final_balanced.columns)}")
print(f"  Numeric features: {df_final_balanced.select_dtypes(include=[np.number]).shape[1]}")
print(f"  Categorical features: {df_final_balanced.select_dtypes(exclude=[np.number]).shape[1]}")

print(f"\n Flow Characteristics:")
print(f"  Avg flow duration: {df_final_balanced['flow_duration'].mean():.2f}s")
print(f"  Avg packets per flow: {(df_final_balanced['packet_count_fwd'] + df_final_balanced['packet_count_bwd']).mean():.1f}")
print(f"  Avg bytes per flow: {(df_final_balanced['byte_count_fwd'] + df_final_balanced['byte_count_bwd']).mean():.0f}")

print(f"\n Protocol Distribution:")
print(df_final_balanced['protocol'].value_counts())

print(f"\n Encryption Analysis:")
tls_count = (df_final_balanced['tls_version'] != 'None').sum()
print(f"  TLS flows: {tls_count:,} ({tls_count/len(df_final_balanced)*100:.1f}%)")

print(f"\n Top 10 Destination Ports:")
port_counts = df_final_balanced['dst_port'].value_counts().head(10)
for port, count in port_counts.items():
    print(f"  Port {port}: {count:,}")

print("\n" + "="*80)
print("DATASET CREATION COMPLETE!")
print("="*80)
print(f"\n Output Files:")
print(f"  1. Full Combined: {output_full}")
print(f"     - {len(df_combined_all):,} total flows")
print(f"  2. Final Balanced: {output_final}")
print(f"     - {len(df_final_balanced):,} balanced flows")
print(f"     - Equal class distribution for ML training")
print(f"     - Prioritized JA3/JA3S fingerprints")
