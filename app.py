from collections import deque
from datetime import datetime
import os
import random
import threading
import time
import uuid

from flask import Flask, jsonify, render_template, request

from ai_model.model import FEATURE_COLUMNS, ThreatDetector

app = Flask(__name__)

# Initialize AI threat detector
detector = ThreatDetector()

# Thread synchronization
state_lock = threading.Lock()
traffic_thread = None
health_thread = None

# Valid inputs
VALID_ATTACK_TYPES = {'ddos', 'port_scan', 'malware'}
VALID_INTENSITIES = {
    'low': {'duration': 15, 'packets_per_sec': 10, 'impact': 0.4},
    'medium': {'duration': 25, 'packets_per_sec': 25, 'impact': 0.6},
    'high': {'duration': 35, 'packets_per_sec': 50, 'impact': 0.8},
    'critical': {'duration': 45, 'packets_per_sec': 100, 'impact': 0.95},
}
PROTOCOL_MAP = {'TCP': 0, 'UDP': 1, 'ICMP': 2, 'HTTP': 3, 'HTTPS': 3}

# Global simulation state
monitoring_active = False
traffic_data = []
threat_log = []
active_attacks = {}
packet_timestamps = deque(maxlen=5000)
threat_timestamps = deque(maxlen=5000)
packet_id_counter = 0
event_id_counter = 0
recent_events = []

stats = {
    'total_packets': 0,
    'threats_detected': 0,
    'attacks_blocked': 0,
    'last_updated': datetime.now().strftime('%H:%M:%S'),
}

system_health = {
    'server_load': 0.3,
    'response_time': 120.0,
    'health_score': 100.0,
    'status': 'normal',
}

ai_status = {
    'model_loaded': detector.model is not None,
    'detection_confidence': 0.0,
    'mitigation_progress': 0.0,
    'threats_detected': 0,
    'attacks_blocked': 0,
}


def _build_normal_features(packet_size, protocol):
    return [
        packet_size,
        PROTOCOL_MAP.get(protocol, 3),
        round(random.uniform(0.01, 1.0), 4),
        random.randint(0, 5000),
        random.randint(0, 5000),
        random.randint(1, 10),
        round(random.uniform(0.7, 1.0), 4),
        round(random.uniform(0.0, 0.1), 4),
    ]


def _build_attack_features(attack_type, packet_size, protocol):
    proto_code = PROTOCOL_MAP.get(protocol, 0)
    if attack_type == 'ddos':
        return [
            packet_size,
            proto_code,
            round(random.uniform(0.05, 0.5), 4),
            random.randint(5000, 15000),
            random.randint(100, 500),
            random.randint(50, 200),
            round(random.uniform(0.0, 0.2), 4),
            round(random.uniform(0.7, 1.0), 4),
        ]
    if attack_type == 'port_scan':
        return [
            packet_size,
            proto_code,
            round(random.uniform(0.01, 0.1), 4),
            random.randint(0, 100),
            random.randint(0, 100),
            random.randint(20, 100),
            round(random.uniform(0.05, 0.4), 4),
            round(random.uniform(0.6, 0.95), 4),
        ]
    # malware
    return [
        packet_size,
        proto_code,
        round(random.uniform(1.0, 10.0), 4),
        random.randint(1000, 8000),
        random.randint(1000, 8000),
        random.randint(5, 30),
        round(random.uniform(0.2, 0.7), 4),
        round(random.uniform(0.4, 0.85), 4),
    ]


def _compute_rates_locked(window_seconds=5.0):
    now = time.monotonic()
    cutoff = now - window_seconds
    while packet_timestamps and packet_timestamps[0] < cutoff:
        packet_timestamps.popleft()
    while threat_timestamps and threat_timestamps[0] < cutoff:
        threat_timestamps.popleft()
    return (
        round(len(packet_timestamps) / window_seconds, 2),
        round(len(threat_timestamps) / window_seconds, 2),
    )


def add_event(message, event_type):
    """Add an event to the recent events log (thread-safe)."""
    global event_id_counter, recent_events
    with state_lock:
        event_id_counter += 1
        recent_events.append({
            'id': event_id_counter,
            'timestamp': datetime.now().isoformat(),
            'type': event_type,
            'message': message,
        })
        if len(recent_events) > 50:
            recent_events = recent_events[-50:]


def _apply_system_health_locked():
    """Recompute system_health from all ongoing attacks (caller must hold state_lock)."""
    total_impact = sum(
        attack['impact']
        for attack in active_attacks.values()
        if attack['status'] == 'ongoing'
    )
    total_impact = max(0.0, min(1.0, total_impact))

    if total_impact > 0:
        system_health['server_load'] = round(min(0.95, 0.3 + (0.65 * total_impact)), 4)
        system_health['response_time'] = round(120.0 + (500.0 * total_impact), 2)
        system_health['health_score'] = round(max(0.0, 100.0 - (total_impact * 70.0)), 2)

        if total_impact > 0.7:
            system_health['status'] = 'critical'
        elif total_impact > 0.4:
            system_health['status'] = 'degraded'
        else:
            system_health['status'] = 'normal'


def update_system_health_based_on_attacks():
    """Thread-safe wrapper to recompute system health from active attacks."""
    with state_lock:
        _apply_system_health_locked()


def _has_ongoing_attacks_locked():
    return any(attack['status'] == 'ongoing' for attack in active_attacks.values())


def _prune_old_attacks_locked(max_entries=25):
    if len(active_attacks) <= max_entries:
        return
    finished_ids = [
        aid for aid, attack in active_attacks.items()
        if attack['status'] != 'ongoing'
    ]
    for aid in finished_ids:
        if len(active_attacks) <= max_entries:
            break
        active_attacks.pop(aid, None)


# --- Routes ---

@app.route('/')
def index():
    return render_template('index.html')


@app.route('/attack_monitor')
def attack_monitor():
    """Real-time attack monitoring page."""
    return render_template('attack_monitor.html')


@app.route('/health')
def health():
    """Service health and readiness check."""
    with state_lock:
        ongoing_count = sum(1 for a in active_attacks.values() if a['status'] == 'ongoing')
        return jsonify({
            'status': 'ok',
            'monitoring_active': monitoring_active,
            'model_loaded': detector.model is not None,
            'ongoing_attacks': ongoing_count,
        })


@app.route('/model_status')
def model_status():
    """Return AI model readiness, version, and training metadata."""
    return jsonify(detector.get_status())


@app.route('/predict', methods=['POST'])
def predict():
    """Run direct AI threat classification on an 8-feature vector."""
    payload = request.get_json(silent=True) or {}
    features = payload.get('features')

    if not isinstance(features, list) or len(features) != len(FEATURE_COLUMNS):
        return jsonify({
            'error': f'Expected JSON body with "features" list of length {len(FEATURE_COLUMNS)}',
            'feature_columns': FEATURE_COLUMNS,
        }), 400

    if detector.model is None:
        return jsonify({'error': 'Model not loaded'}), 503

    try:
        numeric_features = [float(x) for x in features]
    except (TypeError, ValueError):
        return jsonify({'error': 'All feature values must be numeric'}), 400

    is_threat, confidence = detector.predict_with_confidence(numeric_features)
    return jsonify({
        'threat': is_threat,
        'label': 'THREAT' if is_threat else 'NORMAL',
        'threat_probability': round(confidence, 4),
        'features': dict(zip(FEATURE_COLUMNS, numeric_features)),
    })


@app.route('/start_monitoring', methods=['POST'])
def start_monitoring():
    global monitoring_active, traffic_thread, health_thread

    started_new = False
    with state_lock:
        if not monitoring_active:
            monitoring_active = True
            started_new = True

        if traffic_thread is None or not traffic_thread.is_alive():
            traffic_thread = threading.Thread(target=simulate_traffic, daemon=True)
            traffic_thread.start()

        if health_thread is None or not health_thread.is_alive():
            health_thread = threading.Thread(target=monitor_system_health, daemon=True)
            health_thread.start()

    if started_new:
        add_event('Monitoring started', 'info')

    return jsonify({
        'status': 'monitoring_started',
        'monitoring_active': True,
        'model_loaded': detector.model is not None,
    })


@app.route('/stop_monitoring', methods=['POST'])
def stop_monitoring():
    global monitoring_active
    was_active = False
    with state_lock:
        was_active = monitoring_active
        monitoring_active = False

    if was_active:
        add_event('Monitoring stopped', 'info')

    return jsonify({
        'status': 'monitoring_stopped',
        'monitoring_active': False,
    })


@app.route('/get_traffic_data')
def get_traffic_data():
    with state_lock:
        packets_per_sec, threats_per_sec = _compute_rates_locked()
        ai_status['model_loaded'] = detector.model is not None
        return jsonify({
            'monitoring_active': monitoring_active,
            'model_loaded': detector.model is not None,
            'packets_per_sec': packets_per_sec,
            'threats_per_sec': threats_per_sec,
            'traffic': list(traffic_data[-20:]),
            'threats': list(threat_log[-10:]),
            'stats': dict(stats),
            'ai_status': dict(ai_status),
            'active_attacks': [dict(a) for a in active_attacks.values()],
        })


@app.route('/get_realtime_data')
def get_realtime_data():
    """Get real-time system health, AI status, active attacks, and recent events."""
    with state_lock:
        packets_per_sec, threats_per_sec = _compute_rates_locked()
        ai_status['model_loaded'] = detector.model is not None
        return jsonify({
            'monitoring_active': monitoring_active,
            'packets_per_sec': packets_per_sec,
            'threats_per_sec': threats_per_sec,
            'system_health': dict(system_health),
            'ai_status': dict(ai_status),
            'stats': dict(stats),
            'active_attacks': [dict(a) for a in active_attacks.values()],
            'recent_events': list(recent_events[-10:]),
        })


@app.route('/launch_attack', methods=['POST'])
def launch_attack():
    global threat_log
    payload = request.get_json(silent=True) or {}
    attack_type = str(payload.get('attack_type', '')).strip().lower()
    target = str(payload.get('target', '192.168.1.1')).strip()[:64] or '192.168.1.1'
    intensity = str(payload.get('intensity', 'medium')).strip().lower()

    if attack_type not in VALID_ATTACK_TYPES:
        return jsonify({
            'error': f'Invalid attack_type "{attack_type}". Must be one of: {sorted(VALID_ATTACK_TYPES)}'
        }), 400

    if intensity not in VALID_INTENSITIES:
        return jsonify({
            'error': f'Invalid intensity "{intensity}". Must be one of: {sorted(VALID_INTENSITIES)}'
        }), 400

    attack_id = f"{attack_type}_{uuid.uuid4().hex[:8]}"
    now_str = datetime.now().strftime('%H:%M:%S')

    with state_lock:
        active_attacks[attack_id] = {
            'id': attack_id,
            'type': attack_type,
            'target': target,
            'intensity': intensity,
            'start_time': now_str,
            'status': 'ongoing',
            'packets_sent': 0,
            'impact': 0.0,
            'progress': 0.0,
            'mitigation_progress': 0.0,
        }
        _prune_old_attacks_locked()

        threat_log.append({
            'timestamp': now_str,
            'type': attack_type.upper(),
            'source': 'Attack Simulator',
            'target': target,
            'severity': 'Critical' if intensity == 'critical' else ('High' if intensity == 'high' else 'Medium'),
            'attack_id': attack_id,
            'message': f'{intensity} intensity attack launched',
        })
        if len(threat_log) > 100:
            threat_log = threat_log[-100:]

        stats['threats_detected'] += 1
        ai_status['threats_detected'] += 1
        stats['last_updated'] = now_str

    add_event(f'{attack_type.upper()} attack launched against {target} ({intensity} intensity)', 'threat')

    thread = threading.Thread(
        target=run_attack_simulation,
        args=(attack_type, target, intensity, attack_id),
        daemon=True,
    )
    thread.start()

    return jsonify({
        'status': f'{attack_type}_attack_launched',
        'attack_id': attack_id,
        'attack_type': attack_type,
        'target': target,
        'intensity': intensity,
    })


@app.route('/trigger_ai_mitigation', methods=['POST'])
def trigger_ai_mitigation():
    """Trigger AI mitigation manually across all ongoing attacks."""
    mitigated_ids = []
    with state_lock:
        ai_status['mitigation_progress'] = min(1.0, round(ai_status['mitigation_progress'] + 0.35, 4))

        for attack_id, attack in list(active_attacks.items()):
            if attack['status'] == 'ongoing':
                attack['mitigation_progress'] = min(100.0, round(attack.get('mitigation_progress', 0.0) + 35.0, 1))
                attack['impact'] = round(max(0.0, attack['impact'] * 0.45), 4)
                if attack['mitigation_progress'] >= 100.0:
                    attack['status'] = 'mitigated'
                    attack['end_time'] = datetime.now().strftime('%H:%M:%S')
                    attack['impact'] = 0.0
                    attack['result'] = 'AI successfully mitigated attack (manual boost)'
                    stats['attacks_blocked'] += 1
                    ai_status['attacks_blocked'] += 1
                    mitigated_ids.append(attack_id)

        _apply_system_health_locked()
        if not _has_ongoing_attacks_locked():
            recover_system_health()
        current_progress = ai_status['mitigation_progress']

    add_event('AI mitigation triggered manually', 'mitigation')
    for aid in mitigated_ids:
        add_event(f'Attack {aid} fully mitigated by AI', 'mitigation')

    return jsonify({
        'status': 'ai_mitigation_triggered',
        'mitigation_progress': current_progress,
        'mitigated_attacks': mitigated_ids,
    })


@app.route('/stop_attack/<attack_id>', methods=['POST'])
def stop_attack(attack_id):
    with state_lock:
        attack = active_attacks.get(attack_id)
        if attack is None:
            return jsonify({'status': 'attack_not_found'}), 404

        if attack['status'] == 'ongoing':
            attack['status'] = 'stopped'
            attack['end_time'] = datetime.now().strftime('%H:%M:%S')
            attack['impact'] = 0.0
            _apply_system_health_locked()
            should_recover = not _has_ongoing_attacks_locked()
        else:
            should_recover = False

    add_event(f'Attack {attack_id} stopped manually', 'info')
    if should_recover:
        recover_system_health()

    return jsonify({'status': 'attack_stopped', 'attack_id': attack_id})


# --- Background workers ---

def simulate_traffic():
    """Simulate normal network traffic and classify every packet via the AI model."""
    global traffic_data, packet_id_counter

    while True:
        with state_lock:
            if not monitoring_active:
                break

        time.sleep(0.5)

        packet_size = random.randint(50, 1500)
        protocol = random.choice(['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS'])
        source = f"192.168.1.{random.randint(1, 50)}"
        destination = f"10.0.0.{random.randint(1, 10)}"
        features = _build_normal_features(packet_size, protocol)

        is_threat, threat_prob = detector.predict_with_confidence(features)
        now_ts = time.monotonic()
        now_str = datetime.now().strftime('%H:%M:%S')

        with state_lock:
            if not monitoring_active:
                break
            packet_id_counter += 1
            traffic_data.append({
                'id': packet_id_counter,
                'timestamp': now_str,
                'source': source,
                'destination': destination,
                'protocol': protocol,
                'size': packet_size,
                'threat': is_threat,
                'threat_type': 'Anomaly' if is_threat else None,
                'ai_confidence': round(threat_prob, 4),
            })
            if len(traffic_data) > 100:
                traffic_data = traffic_data[-100:]

            packet_timestamps.append(now_ts)
            stats['total_packets'] += 1
            stats['last_updated'] = now_str

            if is_threat:
                threat_timestamps.append(now_ts)
                stats['threats_detected'] += 1
                ai_status['threats_detected'] += 1
                ai_status['detection_confidence'] = round(threat_prob, 4)


def run_attack_simulation(attack_type, target, intensity, attack_id):
    """Run attack simulation with AI packet classification and progressive mitigation."""
    global traffic_data, packet_id_counter

    try:
        params = VALID_INTENSITIES[intensity]
        start_time = time.time()
        end_time = start_time + params['duration']
        packets_sent = 0
        was_stopped = False
        was_mitigated_early = False

        while time.time() < end_time:
            with state_lock:
                attack = active_attacks.get(attack_id)
                if attack is None or attack['status'] != 'ongoing':
                    was_stopped = attack is not None and attack['status'] == 'stopped'
                    was_mitigated_early = attack is not None and attack['status'] == 'mitigated'
                    break

            elapsed = time.time() - start_time
            progress = min(1.0, elapsed / params['duration'])
            raw_impact = params['impact'] * progress

            # Sample a packet through the real AI model every tick
            sample_size = (
                random.randint(100, 1500) if attack_type == 'ddos'
                else (64 if attack_type == 'port_scan' else random.randint(500, 2000))
            )
            sample_proto = 'UDP' if attack_type == 'malware' else 'TCP'
            sample_features = _build_attack_features(attack_type, sample_size, sample_proto)
            ai_detected, ai_conf = detector.predict_with_confidence(sample_features)

            mitigation_ratio = 0.0
            if elapsed > 3.0 and (ai_detected or detector.model is None):
                mitigation_duration = max(1.0, params['duration'] - 5.0)
                mitigation_ratio = min(1.0, max(0.0, (elapsed - 3.0) / mitigation_duration))

            effective_impact = raw_impact * (1.0 - mitigation_ratio)
            packets_this_second = max(1, min(params['packets_per_sec'], int(params['packets_per_sec'] * max(0.2, progress))))
            now_ts = time.monotonic()
            now_ms = datetime.now().strftime('%H:%M:%S.%f')[:-3]
            now_sec = datetime.now().strftime('%H:%M:%S')

            new_packets = []
            for _ in range(packets_this_second):
                if attack_type == 'ddos':
                    source_ip = f"{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"
                    dst = target
                    proto = 'TCP'
                    size = random.randint(100, 1500)
                    label = 'DDoS'
                elif attack_type == 'port_scan':
                    source_ip = f"45.33.21.{random.randint(1, 254)}"
                    dst = f"{target}:{random.randint(20, 1000)}"
                    proto = 'TCP'
                    size = 64
                    label = 'Port Scan'
                else:
                    source_ip = f"192.168.1.{random.randint(100, 200)}"
                    dst = target
                    proto = 'UDP'
                    size = random.randint(500, 2000)
                    label = 'Malware'

                new_packets.append({
                    'timestamp': now_ms,
                    'source': source_ip,
                    'destination': dst,
                    'protocol': proto,
                    'size': size,
                    'threat': ai_detected if detector.model is not None else True,
                    'threat_type': label,
                    'attack_id': attack_id,
                    'ai_confidence': round(ai_conf, 4),
                })

            with state_lock:
                attack = active_attacks.get(attack_id)
                if attack is None or attack['status'] != 'ongoing':
                    was_stopped = attack is not None and attack['status'] == 'stopped'
                    was_mitigated_early = attack is not None and attack['status'] == 'mitigated'
                    break

                # Preserve any manual mitigation boost already applied
                combined_mitigation = max(attack.get('mitigation_progress', 0.0) / 100.0, mitigation_ratio)
                effective_impact = raw_impact * (1.0 - combined_mitigation)

                attack['impact'] = round(effective_impact, 4)
                attack['progress'] = round(progress * 100.0, 1)
                attack['mitigation_progress'] = round(combined_mitigation * 100.0, 1)

                for pkt in new_packets:
                    packet_id_counter += 1
                    pkt['id'] = packet_id_counter
                    traffic_data.append(pkt)
                    packet_timestamps.append(now_ts)
                    if pkt['threat']:
                        threat_timestamps.append(now_ts)
                    packets_sent += 1
                    stats['total_packets'] += 1

                if len(traffic_data) > 100:
                    traffic_data = traffic_data[-100:]

                attack['packets_sent'] = packets_sent
                stats['last_updated'] = now_sec

                if elapsed > 1.0:
                    ai_status['detection_confidence'] = round(max(ai_status['detection_confidence'] * 0.5, ai_conf), 4)
                ai_status['mitigation_progress'] = round(combined_mitigation, 4)

                _apply_system_health_locked()

            time.sleep(1)

        if was_stopped or was_mitigated_early:
            return

        with state_lock:
            attack = active_attacks.get(attack_id)
            if attack is not None and attack['status'] == 'ongoing':
                attack['status'] = 'mitigated'
                attack['end_time'] = datetime.now().strftime('%H:%M:%S')
                attack['impact'] = 0.0
                attack['progress'] = 100.0
                attack['mitigation_progress'] = 100.0
                attack['result'] = 'AI successfully mitigated attack'
                stats['attacks_blocked'] += 1
                ai_status['attacks_blocked'] += 1
                should_recover = not _has_ongoing_attacks_locked()
            else:
                should_recover = False

        add_event(f'{attack_type.upper()} attack successfully mitigated by AI', 'mitigation')
        if should_recover:
            recover_system_health()

    except Exception as e:
        print(f"Attack simulation error: {e}")
        with state_lock:
            if attack_id in active_attacks:
                active_attacks[attack_id]['status'] = 'failed'
                active_attacks[attack_id]['error'] = str(e)


def recover_system_health():
    """Gradually recover system health when no attacks are ongoing."""
    def recovery_loop():
        for _ in range(20):
            time.sleep(1)
            with state_lock:
                if _has_ongoing_attacks_locked():
                    return
                system_health['server_load'] = round(max(0.3, system_health['server_load'] * 0.9), 4)
                system_health['response_time'] = round(max(120.0, system_health['response_time'] * 0.9), 2)
                system_health['health_score'] = round(min(100.0, system_health['health_score'] + 3.0), 2)

                if system_health['server_load'] <= 0.4:
                    system_health['status'] = 'normal'
                elif system_health['server_load'] <= 0.7:
                    system_health['status'] = 'degraded'

                if (
                    system_health['server_load'] <= 0.31
                    and system_health['response_time'] <= 125.0
                    and system_health['health_score'] >= 99.5
                ):
                    system_health['server_load'] = 0.3
                    system_health['response_time'] = 120.0
                    system_health['health_score'] = 100.0
                    system_health['status'] = 'normal'
                    return

    threading.Thread(target=recovery_loop, daemon=True).start()


def monitor_system_health():
    """Maintain baseline system health while monitoring is active."""
    while True:
        with state_lock:
            if not monitoring_active:
                break
            if not _has_ongoing_attacks_locked():
                system_health['server_load'] = round(max(0.3, min(0.95, system_health['server_load'] * 0.96)), 4)
                system_health['response_time'] = round(max(120.0, min(2000.0, system_health['response_time'] * 0.96)), 2)
                system_health['health_score'] = round(max(0.0, min(100.0, system_health['health_score'] + 1.0)), 2)
                if system_health['server_load'] <= 0.4:
                    system_health['status'] = 'normal'
        time.sleep(2)


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)
