from datetime import datetime
import json
import os
import joblib
import numpy as np
import pandas as pd

# sklearn is optional for running the server; if unavailable we fallback to a stub
try:
    import sklearn
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import accuracy_score, classification_report
    SKLEARN_AVAILABLE = True
    SKLEARN_VERSION = sklearn.__version__
except ImportError:
    SKLEARN_AVAILABLE = False
    SKLEARN_VERSION = None
    print("scikit-learn not available; model training/prediction disabled")

FEATURE_COLUMNS = [
    'packet_size',
    'protocol_type',
    'duration',
    'source_bytes',
    'destination_bytes',
    'count',
    'same_srv_rate',
    'serror_rate',
]


class ThreatDetector:
    def __init__(self):
        self.model = None
        base_dir = os.path.dirname(os.path.abspath(__file__))
        self.model_path = os.path.join(base_dir, 'threat_detection_model.joblib')
        self.metadata_path = os.path.join(base_dir, 'model_metadata.json')
        self.metadata = {}
        self.load_model()

    def load_model(self):
        """Load trained model and optional metadata if available."""
        if os.path.exists(self.model_path):
            try:
                self.model = joblib.load(self.model_path)
                if os.path.exists(self.metadata_path):
                    with open(self.metadata_path, 'r', encoding='utf-8') as f:
                        self.metadata = json.load(f)
                print("Trained model loaded successfully")
            except Exception as e:
                print(f"Error loading model: {e}")
                self.model = None
                self.metadata = {}
        else:
            print("No trained model found. Please train the model first.")

    def train_model(self, data_path):
        """Train the threat detection model."""
        if not SKLEARN_AVAILABLE:
            print("Cannot train model: scikit-learn not installed")
            return False
        try:
            print(f"Loading dataset from {data_path}...")
            data = pd.read_csv(data_path)

            required_columns = FEATURE_COLUMNS + ['threat']
            if not all(col in data.columns for col in required_columns):
                missing = [col for col in required_columns if col not in data.columns]
                print(f"Dataset missing required columns: {missing}")
                return False

            X = data[FEATURE_COLUMNS]
            y = data['threat']

            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42, stratify=y
            )

            print("Training Random Forest model...")
            self.model = RandomForestClassifier(n_estimators=100, random_state=42)
            self.model.fit(X_train, y_train)

            print("Evaluating model...")
            y_pred = self.model.predict(X_test)
            accuracy = float(accuracy_score(y_test, y_pred))
            print(f"Model accuracy: {accuracy:.4f}")

            print("\nClassification Report:")
            print(classification_report(y_test, y_pred, target_names=['Normal', 'Threat']))

            joblib.dump(self.model, self.model_path)
            self.metadata = {
                'model_type': type(self.model).__name__,
                'sklearn_version': SKLEARN_VERSION,
                'accuracy': round(accuracy, 6),
                'num_samples': int(len(data)),
                'feature_columns': FEATURE_COLUMNS,
                'trained_at': datetime.now().isoformat(timespec='seconds'),
                'dataset_path': os.path.basename(data_path),
            }
            with open(self.metadata_path, 'w', encoding='utf-8') as f:
                json.dump(self.metadata, f, indent=2)

            print(f"Model saved to {self.model_path}")
            return True

        except Exception as e:
            print(f"Error training model: {e}")
            return False

    def _to_dataframe(self, features):
        """Convert an 8-element feature sequence into a named DataFrame."""
        if len(features) != len(FEATURE_COLUMNS):
            raise ValueError(
                f"Expected {len(FEATURE_COLUMNS)} features ({FEATURE_COLUMNS}), got {len(features)}"
            )
        numeric = [float(x) for x in features]
        if not np.all(np.isfinite(numeric)):
            raise ValueError("All feature values must be finite numbers")
        return pd.DataFrame([numeric], columns=FEATURE_COLUMNS)

    def predict_with_confidence(self, features, verbose=False):
        """Return (is_threat, threat_probability) for the given 8 feature values."""
        if not SKLEARN_AVAILABLE or self.model is None:
            return False, 0.0

        try:
            features_df = self._to_dataframe(features)
            prediction = int(self.model.predict(features_df)[0])
            probabilities = self.model.predict_proba(features_df)[0]
            classes = list(self.model.classes_)
            threat_idx = classes.index(1) if 1 in classes else -1
            threat_prob = float(probabilities[threat_idx]) if threat_idx >= 0 else 0.0

            if verbose:
                print(f"Prediction confidence: {threat_prob:.4f}")
            return bool(prediction == 1), threat_prob

        except Exception as e:
            print(f"Error making prediction: {e}")
            return False, 0.0

    def predict(self, features, verbose=False):
        """Predict if network traffic is a threat."""
        is_threat, _ = self.predict_with_confidence(features, verbose=verbose)
        return is_threat

    def get_status(self):
        """Return readiness and metadata for the loaded model."""
        return {
            'sklearn_available': SKLEARN_AVAILABLE,
            'sklearn_version': SKLEARN_VERSION,
            'model_loaded': self.model is not None,
            'model_type': type(self.model).__name__ if self.model is not None else None,
            'feature_columns': FEATURE_COLUMNS,
            'metadata': self.metadata,
        }


# For testing the model directly
if __name__ == '__main__':
    detector = ThreatDetector()

    if detector.model is None:
        dataset_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'datasets', 'network_traffic.csv')
        if os.path.exists(dataset_path):
            detector.train_model(dataset_path)
        else:
            print("No dataset found. Please generate data first.")
