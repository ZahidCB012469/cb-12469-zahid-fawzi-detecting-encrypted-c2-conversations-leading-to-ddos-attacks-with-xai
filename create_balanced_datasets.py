import pandas as pd
import numpy as np

def create_balanced_dataset(csv_path, output_path, prioritize_ja3=True):
    """
    Create a balanced dataset with equal samples from each class.
    Prioritizes rows with actual JA3/JA3S values if prioritize_ja3=True.
    """
    print(f"\nLoading dataset: {csv_path}")
    df = pd.read_csv(csv_path)
    
    print(f"Original dataset shape: {df.shape}")
    print(f"Original label distribution:\n{df['label'].value_counts()}")
    
    # Check JA3/JA3S availability
    df['has_ja3'] = (df['ja3'] != 'None') | (df['ja3s'] != 'None')
    print(f"\nRows with JA3/JA3S: {df['has_ja3'].sum()}")
    
    # Separate by label
    c2_df = df[df['label'] == 'C2'].copy()
    suspected_df = df[df['label'] == 'C2_Suspected'].copy()
    benign_df = df[df['label'] == 'Benign'].copy()
    
    print(f"\nC2 rows: {len(c2_df)} (with JA3/JA3S: {c2_df['has_ja3'].sum()})")
    print(f"C2_Suspected rows: {len(suspected_df)} (with JA3/JA3S: {suspected_df['has_ja3'].sum()})")
    print(f"Benign rows: {len(benign_df)} (with JA3/JA3S: {benign_df['has_ja3'].sum()})")
    
    # Determine minimum class size
    min_samples_per_class = min(len(c2_df), len(suspected_df), len(benign_df))
    print(f"\nTarget samples per class: {min_samples_per_class}")
    
    def sample_class(class_df, n_samples):
        """Sample from a class, prioritizing JA3/JA3S if available"""
        if prioritize_ja3:
            with_ja3 = class_df[class_df['has_ja3'] == True]
            without_ja3 = class_df[class_df['has_ja3'] == False]
            
            if len(with_ja3) >= n_samples:
                sampled = with_ja3.sample(n=n_samples, random_state=42)
            else:
                remaining = n_samples - len(with_ja3)
                if len(without_ja3) >= remaining:
                    sampled = pd.concat([
                        with_ja3,
                        without_ja3.sample(n=remaining, random_state=42)
                    ])
                else:
                    sampled = class_df.sample(n=min(n_samples, len(class_df)), random_state=42)
        else:
            sampled = class_df.sample(n=min(n_samples, len(class_df)), random_state=42)
        
        return sampled
    
    # Sample from each class
    c2_sampled = sample_class(c2_df, min_samples_per_class)
    suspected_sampled = sample_class(suspected_df, min_samples_per_class)
    benign_sampled = sample_class(benign_df, min_samples_per_class)
    
    print(f"\nSampled C2: {len(c2_sampled)} (with JA3/JA3S: {c2_sampled['has_ja3'].sum()})")
    print(f"Sampled C2_Suspected: {len(suspected_sampled)} (with JA3/JA3S: {suspected_sampled['has_ja3'].sum()})")
    print(f"Sampled Benign: {len(benign_sampled)} (with JA3/JA3S: {benign_sampled['has_ja3'].sum()})")
    
    # Combine
    balanced_df = pd.concat([c2_sampled, suspected_sampled, benign_sampled], ignore_index=True)
    
    # Remove helper column
    balanced_df = balanced_df.drop(columns=['has_ja3'])
    
    # Shuffle
    balanced_df = balanced_df.sample(frac=1, random_state=42).reset_index(drop=True)
    
    print(f"\nBalanced dataset shape: {balanced_df.shape}")
    print(f"Balanced label distribution:\n{balanced_df['label'].value_counts()}")
    
    # Save
    balanced_df.to_csv(output_path, index=False)
    print(f"\n Balanced dataset saved: {output_path}")
    
    # Statistics
    print(f"\nDataset Statistics:")
    print(f"  Total rows: {len(balanced_df)}")
    print(f"  Features: {len(balanced_df.columns)}")
    print(f"  JA3 fingerprints: {(balanced_df['ja3'] != 'None').sum()}")
    print(f"  JA3S fingerprints: {(balanced_df['ja3s'] != 'None').sum()}")
    print(f"  SNI values: {(balanced_df['sni'] != 'None').sum()}")
    print(f"  TLS flows: {(balanced_df['tls_version'] != 'None').sum()}")
    
    return balanced_df

# Process all available datasets
print("="*80)
print("CREATING BALANCED TRAINING DATASETS")
print("="*80)

datasets = [
    ("pcaps/friday_working_hours_encrypted_c2_detection_dataset.csv", 
     "pcaps/friday_working_hours_balanced_training_dataset.csv"),
    ("pcaps/encrypted_c2_detection_dataset.csv", 
     "pcaps/balanced_training_dataset.csv"),
    ("pcaps/2018-10-02_encrypted_c2_detection_dataset.csv", 
     "pcaps/2018-10-02_balanced_training_dataset.csv"),
]

all_balanced = []

for input_path, output_path in datasets:
    try:
        print(f"\n{'='*80}")
        balanced = create_balanced_dataset(input_path, output_path, prioritize_ja3=True)
        all_balanced.append(balanced)
    except FileNotFoundError:
        print(f"Skipping {input_path} - file not found")
    except Exception as e:
        print(f"Error processing {input_path}: {e}")

# Create combined balanced dataset
if len(all_balanced) > 0:
    print(f"\n{'='*80}")
    print("CREATING COMBINED BALANCED DATASET")
    print("="*80)
    
    combined_df = pd.concat(all_balanced, ignore_index=True)
    print(f"\nCombined dataset shape: {combined_df.shape}")
    print(f"Label distribution:\n{combined_df['label'].value_counts()}")
    
    # Balance the combined dataset
    combined_balanced = create_balanced_dataset.__wrapped__(combined_df, 
        "pcaps/combined_balanced_training_dataset.csv", 
        prioritize_ja3=True)
    
print(f"\n{'='*80}")
print("BALANCED DATASET CREATION COMPLETE")
print("="*80)
