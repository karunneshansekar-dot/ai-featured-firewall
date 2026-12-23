import os
import random
import pandas as pd

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DATASET_PATH = os.path.join(SCRIPT_DIR, 'network_traffic.csv')
COLUMNS = [
    'packet_size', 'protocol_type', 'duration', 'source_bytes',
    'destination_bytes', 'count', 'same_srv_rate', 'serror_rate', 'threat'
]


def _normal_sample():
    packet_size = random.randint(40, 1500)
    protocol_type = random.randint(0, 3)  # 0: TCP, 1: UDP, 2: ICMP, 3: Other
    duration = random.uniform(0, 1.0)
    source_bytes = random.randint(0, 5000)
    destination_bytes = random.randint(0, 5000)
    count = random.randint(1, 10)
    same_srv_rate = random.uniform(0.7, 1.0)
    serror_rate = random.uniform(0.0, 0.1)
    return [
        packet_size, protocol_type, duration, source_bytes,
        destination_bytes, count, same_srv_rate, serror_rate, 0
    ]


def generate_dataset(num_samples=10000, output_path=DEFAULT_DATASET_PATH):
    """Generate synthetic network traffic data for training."""
    print(f"Generating {num_samples} network traffic samples...")

    data = []
    for _ in range(num_samples):
        if random.random() < 0.8:
            data.append(_normal_sample())
        else:
            packet_size = random.randint(1000, 2000) if random.random() < 0.5 else random.randint(40, 100)
            protocol_type = random.randint(0, 3)
            duration = random.uniform(0.5, 5.0) if random.random() < 0.3 else random.uniform(0, 0.5)
            source_bytes = random.randint(5000, 10000) if random.random() < 0.5 else random.randint(0, 100)
            destination_bytes = random.randint(5000, 10000) if random.random() < 0.5 else random.randint(0, 100)
            count = random.randint(10, 100) if random.random() < 0.6 else random.randint(1, 10)
            same_srv_rate = random.uniform(0.0, 0.3) if random.random() < 0.7 else random.uniform(0.3, 0.7)
            serror_rate = random.uniform(0.3, 1.0)
            data.append([
                packet_size, protocol_type, duration, source_bytes,
                destination_bytes, count, same_srv_rate, serror_rate, 1
            ])

    df = pd.DataFrame(data, columns=COLUMNS)
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    df.to_csv(output_path, index=False)

    normal_count = int((df['threat'] == 0).sum())
    threat_count = int((df['threat'] == 1).sum())
    print(f"Generated {num_samples} samples and saved to {output_path}")
    print(f"Normal traffic: {normal_count} samples")
    print(f"Threat traffic: {threat_count} samples")
    print(f"Threat percentage: {(threat_count / num_samples) * 100:.2f}%")
    return df


def generate_attack_samples(num_samples=1000, attack_type='ddos'):
    """Generate specific attack type samples."""
    print(f"Generating {num_samples} {attack_type.upper()} attack samples...")

    data = []
    for _ in range(num_samples):
        if attack_type == 'ddos':
            packet_size = random.randint(100, 2000)
            protocol_type = 0  # TCP
            duration = random.uniform(0.05, 0.5)
            source_bytes = random.randint(5000, 15000)
            destination_bytes = random.randint(100, 500)
            count = random.randint(50, 200)
            same_srv_rate = random.uniform(0.0, 0.2)
            serror_rate = random.uniform(0.7, 1.0)

        elif attack_type == 'port_scan':
            packet_size = random.randint(40, 100)
            protocol_type = 0  # TCP
            duration = random.uniform(0.01, 0.1)
            source_bytes = random.randint(0, 100)
            destination_bytes = random.randint(0, 100)
            count = random.randint(20, 100)
            same_srv_rate = random.uniform(0.05, 0.4)
            serror_rate = random.uniform(0.6, 0.95)

        elif attack_type == 'malware':
            packet_size = random.randint(500, 2000)
            protocol_type = random.choice([0, 1])  # TCP or UDP
            duration = random.uniform(1.0, 10.0)
            source_bytes = random.randint(1000, 8000)
            destination_bytes = random.randint(1000, 8000)
            count = random.randint(5, 30)
            same_srv_rate = random.uniform(0.2, 0.7)
            serror_rate = random.uniform(0.4, 0.85)

        else:
            packet_size = random.randint(1000, 2000) if random.random() < 0.5 else random.randint(40, 100)
            protocol_type = random.randint(0, 3)
            duration = random.uniform(0.5, 5.0) if random.random() < 0.3 else random.uniform(0, 0.5)
            source_bytes = random.randint(5000, 10000) if random.random() < 0.5 else random.randint(0, 100)
            destination_bytes = random.randint(5000, 10000) if random.random() < 0.5 else random.randint(0, 100)
            count = random.randint(10, 100) if random.random() < 0.6 else random.randint(1, 10)
            same_srv_rate = random.uniform(0.0, 0.3) if random.random() < 0.7 else random.uniform(0.3, 0.7)
            serror_rate = random.uniform(0.3, 1.0)

        data.append([
            packet_size, protocol_type, duration, source_bytes,
            destination_bytes, count, same_srv_rate, serror_rate, 1
        ])

    return data


def generate_comprehensive_dataset(num_samples=15000, output_path=DEFAULT_DATASET_PATH):
    """Generate a comprehensive dataset with normal traffic plus DDoS, port scan, and malware."""
    print(f"Generating comprehensive dataset with {num_samples} samples...")

    normal_samples = int(num_samples * 0.7)
    attack_samples_per_type = int(num_samples * 0.1)

    data = [_normal_sample() for _ in range(normal_samples)]

    for attack_type in ('ddos', 'port_scan', 'malware'):
        data.extend(generate_attack_samples(attack_samples_per_type, attack_type))

    random.shuffle(data)

    df = pd.DataFrame(data, columns=COLUMNS)
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    df.to_csv(output_path, index=False)

    normal_count = int((df['threat'] == 0).sum())
    threat_count = int((df['threat'] == 1).sum())
    print(f"Generated comprehensive dataset with {len(df)} samples")
    print(f"Saved to {output_path}")
    print(f"\nDataset Statistics:")
    print(f"Total samples: {len(df)}")
    print(f"Normal traffic: {normal_count} samples ({normal_count / len(df) * 100:.2f}%)")
    print(f"Threat traffic: {threat_count} samples ({threat_count / len(df) * 100:.2f}%)")
    return df


if __name__ == '__main__':
    random.seed(42)
    generate_comprehensive_dataset(15000)

    print("\nDataset generation completed!")
    print("\nNext steps:")
    print("1. Train the AI model: python ai-firewall-project/ai_model/train_model.py")
    print("2. Start the firewall: python ai-firewall-project/app.py")
