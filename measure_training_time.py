
import pandas as pd
import time
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

# Load dataset
DATASET_PATH = '/home/ioht22/contiki-ng/FYP/pcaps/finalcsv/multi_device_iot23_dataset.csv'
print(f"Loading dataset from {DATASET_PATH}...")
df = pd.read_csv(DATASET_PATH)

# Features
features = [
    'flow_duration', 'packet_count_fwd', 'packet_count_bwd',
    'byte_count_fwd', 'byte_count_bwd',
    'iat_mean', 'iat_min', 'iat_max', 'iat_std',
    'packet_size_mean', 'packet_size_min', 'packet_size_max', 'packet_size_std',
    'flow_periodicity', 'directionality_ratio',
    'dns_query_count', 'dns_response_count', 'dns_query_frequency',
    'unique_endpoints'
]

# Prepare X and y
X = df[features].fillna(0)
y = df['label'].apply(lambda x: 1 if x != 'Benign' else 0)

print(f"Dataset shape: {X.shape}")

# Split for training (70%)
X_train, _, y_train, _ = train_test_split(X, y, test_size=0.3, random_state=42, stratify=y)

print(f"Training set size: {X_train.shape[0]} samples")

# Define model with exact parameters
model = RandomForestClassifier(
    n_estimators=200,
    max_depth=15,
    min_samples_split=10,
    min_samples_leaf=5,
    class_weight='balanced',
    random_state=42,
    n_jobs=-1
)

# Measure training time
print("Starting training...")
start_time = time.time()
model.fit(X_train, y_train)
end_time = time.time()

training_time = end_time - start_time
print(f"Training completed in {training_time:.4f} seconds")
