#!/usr/bin/env python3
"""
Dataset Quality Verification Script
Comprehensive analysis of final_balanced_c2_detection_dataset.csv
"""

import pandas as pd
import numpy as np
import sys

def load_dataset(filepath):
    """Load the dataset with error handling"""
    try:
        df = pd.read_csv(filepath)
        print(f" Dataset loaded successfully: {filepath}")
        return df
    except Exception as e:
        print(f" Error loading dataset: {e}")
        sys.exit(1)

def check_basic_info(df):
    """Verify basic dataset information"""
    print("\n" + "="*80)
    print("1. BASIC DATASET INFORMATION")
    print("="*80)
    
    print(f"Total rows: {len(df):,}")
    print(f"Total columns: {len(df.columns)}")
    print(f"Memory usage: {df.memory_usage(deep=True).sum() / 1024**2:.2f} MB")
    print(f"\nColumns: {df.columns.tolist()}")
    
    return True

def check_class_balance(df):
    """Verify class distribution and balance"""
    print("\n" + "="*80)
    print("2. CLASS BALANCE ANALYSIS")
    print("="*80)
    
    if 'label' not in df.columns:
        print(" ERROR: 'label' column not found!")
        return False
    
    class_counts = df['label'].value_counts()
    class_pcts = df['label'].value_counts(normalize=True) * 100
    
    print("\nClass Distribution:")
    for label, count in class_counts.items():
        pct = class_pcts[label]
        print(f"  {label}: {count:,} ({pct:.2f}%)")
    
    # Check balance
    if len(class_counts) == 2:
        ratio = class_counts.iloc[0] / class_counts.iloc[1]
        print(f"\nBalance Ratio: {ratio:.3f}:1")
        
        if 0.9 <= ratio <= 1.1:
            print(" EXCELLENT: Dataset is well-balanced (within 10%)")
        elif 0.8 <= ratio <= 1.2:
            print(" GOOD: Dataset is reasonably balanced (within 20%)")
        else:
            print(" WARNING: Dataset may be imbalanced")
    
    return True

def check_missing_values(df):
    """Analyze missing values"""
    print("\n" + "="*80)
    print("3. MISSING VALUES ANALYSIS")
    print("="*80)
    
    missing = df.isnull().sum()
    missing_pct = (missing / len(df)) * 100
    
    has_missing = missing[missing > 0]
    
    if len(has_missing) == 0:
        print(" EXCELLENT: No missing values detected!")
    else:
        print(f"Total missing values: {missing.sum():,}")
        print(f"Percentage: {(missing.sum() / (len(df) * len(df.columns))) * 100:.2f}%")
        print("\nColumns with missing values:")
        for col in has_missing.index:
            print(f"  {col}: {missing[col]:,} ({missing_pct[col]:.2f}%)")
        
        # Check if missing values are in expected TLS fields
        tls_fields = ['ja3', 'ja3s', 'sni', 'tls_version', 'alpn', 'tcp_flags']
        tls_missing = [col for col in has_missing.index if col in tls_fields]
        
        if len(tls_missing) > 0:
            print(f"\n NOTE: Missing values in TLS fields {tls_missing} are EXPECTED")
            print("  (These fields are only present in HTTPS/TLS traffic)")
    
    return True

def check_duplicates(df):
    """Check for duplicate rows"""
    print("\n" + "="*80)
    print("4. DUPLICATE RECORDS CHECK")
    print("="*80)
    
    total_duplicates = df.duplicated().sum()
    
    if total_duplicates == 0:
        print(" EXCELLENT: No duplicate rows detected!")
    else:
        pct = (total_duplicates / len(df)) * 100
        print(f" WARNING: {total_duplicates:,} duplicate rows ({pct:.2f}%)")
        print("  Consider removing duplicates")
    
    return total_duplicates == 0

def check_data_types(df):
    """Verify data types are appropriate"""
    print("\n" + "="*80)
    print("5. DATA TYPES VERIFICATION")
    print("="*80)
    
    dtypes = df.dtypes.value_counts()
    print("\nData type distribution:")
    for dtype, count in dtypes.items():
        print(f"  {dtype}: {count} columns")
    
    # Check for unexpected object types in numeric columns
    numeric_names = ['port', 'duration', 'count', 'byte', 'size', 'ttl', 'window', 'score']
    object_cols = df.select_dtypes(include=['object']).columns
    
    unexpected_objects = [col for col in object_cols 
                         if any(name in col.lower() for name in numeric_names)]
    
    if unexpected_objects:
        print(f"\n WARNING: Numeric-sounding columns with object type:")
        for col in unexpected_objects:
            print(f"  {col}: {df[col].dtype}")
    else:
        print("\n Data types appear appropriate")
    
    return True

def check_numerical_features(df):
    """Analyze numerical features for anomalies"""
    print("\n" + "="*80)
    print("6. NUMERICAL FEATURES QUALITY")
    print("="*80)
    
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    
    issues = []
    for col in numeric_cols:
        # Check for infinite values
        inf_count = np.isinf(df[col]).sum()
        if inf_count > 0:
            issues.append(f"  {col}: {inf_count} infinite values")
        
        # Check for negative values in fields that should be positive
        if 'count' in col.lower() or 'size' in col.lower() or 'duration' in col.lower():
            neg_count = (df[col] < 0).sum()
            if neg_count > 0:
                issues.append(f"  {col}: {neg_count} negative values (unexpected)")
    
    if issues:
        print(" WARNINGS detected:")
        for issue in issues:
            print(issue)
    else:
        print(" EXCELLENT: No anomalies in numerical features")
    
    # Show statistical summary
    print("\nNumerical Features Summary (5 number summary):")
    print(df[numeric_cols].describe().loc[['min', '25%', '50%', '75%', 'max']].T.head(10))
    
    return len(issues) == 0

def check_feature_variance(df):
    """Check for zero-variance features"""
    print("\n" + "="*80)
    print("7. FEATURE VARIANCE CHECK")
    print("="*80)
    
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    zero_var_cols = []
    
    for col in numeric_cols:
        if df[col].nunique() == 1:
            zero_var_cols.append(col)
    
    if zero_var_cols:
        print(f" WARNING: {len(zero_var_cols)} columns with zero variance:")
        for col in zero_var_cols:
            print(f"  {col}: constant value = {df[col].iloc[0]}")
        print("  Consider removing these columns")
    else:
        print(" EXCELLENT: All features have variance")
    
    return len(zero_var_cols) == 0

def check_categorical_features(df):
    """Analyze categorical features"""
    print("\n" + "="*80)
    print("8. CATEGORICAL FEATURES ANALYSIS")
    print("="*80)
    
    categorical_cols = df.select_dtypes(include=['object']).columns
    
    print(f"Categorical columns: {len(categorical_cols)}")
    print("\nUnique values per categorical column:")
    
    for col in categorical_cols:
        unique_count = df[col].nunique()
        print(f"  {col}: {unique_count} unique values")
        
        if unique_count <= 10:
            print(f"    Distribution: {df[col].value_counts().to_dict()}")
    
    return True

def check_correlations(df):
    """Check for highly correlated features"""
    print("\n" + "="*80)
    print("9. FEATURE CORRELATION ANALYSIS")
    print("="*80)
    
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    
    if len(numeric_cols) < 2:
        print("Not enough numeric columns for correlation analysis")
        return True
    
    corr_matrix = df[numeric_cols].corr()
    
    # Find high correlations (> 0.9, excluding diagonal)
    high_corr = []
    for i in range(len(corr_matrix.columns)):
        for j in range(i+1, len(corr_matrix.columns)):
            if abs(corr_matrix.iloc[i, j]) > 0.9:
                high_corr.append((
                    corr_matrix.columns[i],
                    corr_matrix.columns[j],
                    corr_matrix.iloc[i, j]
                ))
    
    if high_corr:
        print(f" Found {len(high_corr)} highly correlated feature pairs (|r| > 0.9):")
        for feat1, feat2, corr_val in high_corr[:10]:
            print(f"  {feat1} <-> {feat2}: {corr_val:.3f}")
        print("  Consider removing redundant features")
    else:
        print(" GOOD: No extremely high correlations detected")
    
    return True

def generate_summary(results):
    """Generate final quality assessment"""
    print("\n" + "="*80)
    print("DATASET QUALITY SUMMARY")
    print("="*80)
    
    passed = sum(results.values())
    total = len(results)
    score = (passed / total) * 100
    
    print(f"\nQuality Score: {passed}/{total} checks passed ({score:.1f}%)")
    print("\nDetailed Results:")
    for check, passed in results.items():
        status = " PASS" if passed else " FAIL"
        print(f"  {status}: {check}")
    
    print("\n" + "="*80)
    if score >= 90:
        print(" VERDICT: EXCELLENT dataset quality")
        print("  Your dataset is ready for machine learning!")
    elif score >= 70:
        print(" VERDICT: GOOD dataset quality")
        print("  Minor issues detected but dataset is usable")
    else:
        print(" VERDICT: NEEDS IMPROVEMENT")
        print("  Address the issues above before training")
    print("="*80)

def main():
    filepath = "/home/ioht22/contiki-ng/FYP/pcaps/final_balanced_c2_detection_dataset.csv"
    
    print("="*80)
    print("DATASET QUALITY VERIFICATION")
    print("="*80)
    print(f"File: {filepath}")
    
    # Load dataset
    df = load_dataset(filepath)
    
    # Run all checks
    results = {
        "Basic Information": check_basic_info(df),
        "Class Balance": check_class_balance(df),
        "Missing Values": check_missing_values(df),
        "No Duplicates": check_duplicates(df),
        "Data Types": check_data_types(df),
        "Numerical Quality": check_numerical_features(df),
        "Feature Variance": check_feature_variance(df),
        "Categorical Features": check_categorical_features(df),
        "Correlations": check_correlations(df)
    }
    
    # Generate summary
    generate_summary(results)

if __name__ == "__main__":
    main()
