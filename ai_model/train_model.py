import os
import sys

# Add the project root (ai-firewall-project/) to Python path
MODEL_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(MODEL_DIR, '..'))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from ai_model.model import ThreatDetector


def main():
    print("Training AI threat detection model...")

    detector = ThreatDetector()

    dataset_path = os.path.join(MODEL_DIR, 'datasets', 'network_traffic.csv')
    if not os.path.exists(dataset_path):
        print(f"Dataset not found at {dataset_path}")
        print("Please generate the dataset first:")
        print("python ai-firewall-project/ai_model/datasets/generate_data.py")
        sys.exit(1)

    success = detector.train_model(dataset_path)
    if not success:
        print("Model training failed.")
        sys.exit(1)

    print("\nTesting with sample data...")
    samples = {
        'Normal': [500, 0, 0.3, 1200, 1500, 4, 0.9, 0.02],
        'DDoS': [1400, 0, 0.2, 9500, 200, 120, 0.08, 0.92],
        'Port Scan': [64, 0, 0.04, 40, 40, 60, 0.15, 0.85],
        'Malware': [1200, 1, 3.5, 4200, 3900, 15, 0.45, 0.68],
    }
    for label, features in samples.items():
        is_threat, conf = detector.predict_with_confidence(features)
        print(f"  {label:10s} -> {'THREAT' if is_threat else 'NORMAL'} (threat prob: {conf:.4f})")

    print("\nModel training completed successfully!")


if __name__ == '__main__':
    main()
