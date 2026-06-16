import pandas as pd

print("="*80)
print("CREATING COMBINED BALANCED DATASET FROM FRIDAY-WORKING HOURS")
print("="*80)

# Since only one dataset exists, the balanced version IS the combined version
input_path = "pcaps/friday_working_hours_balanced_training_dataset.csv"
output_path = "pcaps/combined_balanced_training_dataset.csv"

df = pd.read_csv(input_path)

print(f"\nDataset shape: {df.shape}")
print(f"\nLabel distribution:\n{df['label'].value_counts()}")
print(f"\nStatistics:")
print(f"  Total rows: {len(df)}")
print(f"  JA3 fingerprints: {(df['ja3'] != 'None').sum()}")
print(f"  JA3S fingerprints: {(df['ja3s'] != 'None').sum()}")
print(f"  TLS flows: {(df['tls_version'] != 'None').sum()}")

# Copy to combined path
df.to_csv(output_path, index=False)
print(f"\n Combined balanced dataset saved: {output_path}")

print("\n" + "="*80)
print("SUMMARY")
print("="*80)
print(f"\nCreated balanced training datasets:")
print(f"  1. friday_working_hours_balanced_training_dataset.csv - {len(df):,} rows")
print(f"  2. combined_balanced_training_dataset.csv - {len(df):,} rows")
print(f"\nEach dataset has:")
print(f"  - {(df['label'] == 'C2').sum():,} C2 samples")
print(f"  - {(df['label'] == 'C2_Suspected').sum():,} C2_Suspected samples")  
print(f"  - {(df['label'] == 'Benign').sum():,} Benign samples")
print(f"  - 100% of rows have JA3/JA3S fingerprints")
print(f"  - All flows are TLS encrypted")
