import pandas as pd
import os
import numpy as np

# Define paths
C2_DATASET_PATH = '/home/ioht22/contiki-ng/FYP/pcaps/balanced_real_only/balanced_real_1759.csv'
BENIGN_DATASET_PATH = '/home/ioht22/contiki-ng/FYP/pcaps/datasetcsv/friday_working_hours_balanced_training_dataset.csv'
OUTPUT_DIR = '/home/ioht22/contiki-ng/FYP/pcaps/mixed_dataset'
OUTPUT_FILE = os.path.join(OUTPUT_DIR, 'mixed_c2_friday_benign.csv')

def create_mixed_dataset():
    print("Loading datasets...")
    
    # 1. Load C2 Data (Malicious IoT)
    df_c2_source = pd.read_csv(C2_DATASET_PATH)
    # Filter for C2 only (Malicious)
    # Note: The label in this file is 'C&C' or 'C2' depending on the version. Let's check.
    # Based on previous read, it was 'C&C'.
    df_malicious = df_c2_source[df_c2_source['label'].isin(['C&C', 'C2', 'Malicious'])]
    
    print(f"Loaded Malicious IoT flows: {len(df_malicious)}")
    
    # 2. Load Benign Data (PC Traffic - Friday)
    df_benign_source = pd.read_csv(BENIGN_DATASET_PATH)
    df_benign = df_benign_source[df_benign_source['label'] == 'Benign']
    
    print(f"Loaded Benign PC flows: {len(df_benign)}")
    
    # 3. Balance the dataset
    # We want 1:1 balance.
    n_samples = len(df_malicious)
    
    if len(df_benign) < n_samples:
        print(f"Warning: Not enough benign samples ({len(df_benign)}) to match malicious ({n_samples}). Using all benign.")
        n_samples = len(df_benign)
        df_malicious = df_malicious.sample(n=n_samples, random_state=42)
    else:
        print(f"Sampling {n_samples} benign flows to match malicious count.")
        df_benign = df_benign.sample(n=n_samples, random_state=42)
        
    # 4. Align Columns
    # The Friday dataset has extra columns (c2_suspicion_score, c2_indicators) and different order.
    # We will use the columns from the C2 dataset as the standard.
    common_columns = [col for col in df_c2_source.columns if col in df_benign.columns]
    
    # Ensure 'label' is included (it might be in different positions)
    if 'label' not in common_columns:
        common_columns.append('label')
        
    print(f"Common columns found: {len(common_columns)}")
    
    df_malicious = df_malicious[common_columns]
    df_benign = df_benign[common_columns]
    
    # 5. Combine
    df_combined = pd.concat([df_malicious, df_benign], axis=0)
    
    # Shuffle
    df_combined = df_combined.sample(frac=1, random_state=42).reset_index(drop=True)
    
    # 6. Save
    print(f"Saving combined dataset to {OUTPUT_FILE}...")
    df_combined.to_csv(OUTPUT_FILE, index=False)
    print("Done!")
    print(f"Final Dataset Shape: {df_combined.shape}")
    print(f"Final Class Distribution:\n{df_combined['label'].value_counts()}")

if __name__ == "__main__":
    create_mixed_dataset()
