// Initialize Chart.js for impact visualization
const ctx = document.getElementById('impactChart').getContext('2d');
const impactChart = new Chart(ctx, {
    type: 'line',
    data: {
        labels: [],
        datasets: [
            {
                label: 'Server Load (%)',
                data: [],
                borderColor: '#ef4444',
                backgroundColor: 'rgba(239, 68, 68, 0.1)',
                borderWidth: 2,
                fill: true,
                tension: 0.3
            },
            {
                label: 'Response Time (ms/10)',
                data: [],
                borderColor: '#3b82f6',
                backgroundColor: 'rgba(59, 130, 246, 0.1)',
                borderWidth: 2,
                fill: true,
                tension: 0.3
            },
            {
                label: 'AI Confidence (%)',
                data: [],
                borderColor: '#10b981',
                backgroundColor: 'rgba(16, 185, 129, 0.1)',
                borderWidth: 2,
                fill: true,
                tension: 0.3
            }
        ]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
            y: {
                beginAtZero: true,
                max: 100,
                grid: { color: 'rgba(255, 255, 255, 0.1)' },
                ticks: { color: '#e2e8f0' }
            },
            x: {
                grid: { color: 'rgba(255, 255, 255, 0.1)' },
                ticks: { color: '#e2e8f0' }
            }
        },
        plugins: {
            legend: {
                labels: { color: '#e2e8f0' }
            }
        }
    }
});

const timeLabels = [];
const serverLoadData = [];
const responseTimeData = [];
const aiConfidenceData = [];
const seenEventIds = new Set();

function updateChart() {
    while (timeLabels.length > 20) {
        timeLabels.shift();
        serverLoadData.shift();
        responseTimeData.shift();
        aiConfidenceData.shift();
    }

    impactChart.data.labels = timeLabels;
    impactChart.data.datasets[0].data = serverLoadData;
    impactChart.data.datasets[1].data = responseTimeData;
    impactChart.data.datasets[2].data = aiConfidenceData;
    impactChart.update();
}

function addLogEntry(message, type = 'info', eventId = null, timestampIso = null) {
    if (eventId !== null && seenEventIds.has(eventId)) {
        return;
    }

    const logContainer = document.getElementById('attackLog');
    const logEntry = document.createElement('div');
    logEntry.className = `log-entry ${type}`;
    if (eventId !== null) {
        seenEventIds.add(eventId);
        logEntry.dataset.eventId = String(eventId);
    }

    const timeEl = document.createElement('div');
    timeEl.className = 'log-time';
    timeEl.textContent = timestampIso
        ? new Date(timestampIso).toLocaleTimeString()
        : new Date().toLocaleTimeString();

    const msgEl = document.createElement('div');
    msgEl.className = 'log-message';
    msgEl.textContent = message;

    logEntry.appendChild(timeEl);
    logEntry.appendChild(msgEl);
    logContainer.appendChild(logEntry);

    while (logContainer.children.length > 50) {
        logContainer.removeChild(logContainer.firstChild);
    }

    logContainer.scrollTop = logContainer.scrollHeight;
}

function launchAttack(attackType) {
    const intensityEl = document.getElementById('intensitySelect');
    const intensity = intensityEl ? intensityEl.value : 'medium';

    fetch('/launch_attack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            attack_type: attackType,
            target: '192.168.1.1',
            intensity: intensity
        })
    })
        .then(async response => {
            const data = await response.json();
            if (!response.ok) {
                throw new Error(data.error || 'Failed to launch attack');
            }
            return data;
        })
        .then(() => {
            fetchRealTimeData();
        })
        .catch(error => {
            addLogEntry(`Failed to launch attack: ${error.message}`, 'threat');
            console.error('Error:', error);
        });
}

function stopAttack(attackId) {
    fetch(`/stop_attack/${encodeURIComponent(attackId)}`, { method: 'POST' })
        .then(response => response.json())
        .then(() => fetchRealTimeData())
        .catch(error => {
            addLogEntry('Failed to stop attack', 'threat');
            console.error('Error:', error);
        });
}

function triggerAIMitigation() {
    fetch('/trigger_ai_mitigation', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' }
    })
        .then(response => response.json())
        .then(() => {
            fetchRealTimeData();
        })
        .catch(error => {
            addLogEntry('Failed to trigger AI mitigation', 'mitigation');
            console.error('Error:', error);
        });
}

function updateActiveAttacks(attacks) {
    const container = document.getElementById('activeAttacksList');
    if (!container) return;
    container.innerHTML = '';

    const ongoing = (attacks || []).filter(a => a.status === 'ongoing');
    if (ongoing.length === 0) {
        const p = document.createElement('p');
        p.style.color = '#94a3b8';
        p.style.marginTop = '8px';
        p.textContent = 'No ongoing attacks.';
        container.appendChild(p);
        return;
    }

    ongoing.forEach(attack => {
        const row = document.createElement('div');
        row.className = 'attack-row';

        const label = document.createElement('span');
        label.textContent = `${attack.type.toUpperCase()} -> ${attack.target} (${attack.intensity}) | Packets: ${attack.packets_sent || 0} | Mitigation: ${Math.round(attack.mitigation_progress || 0)}%`;

        const btn = document.createElement('button');
        btn.className = 'btn-stop-sm';
        btn.textContent = 'Stop';
        btn.addEventListener('click', () => stopAttack(attack.id));

        row.appendChild(label);
        row.appendChild(btn);
        container.appendChild(row);
    });
}

function updateDashboard(data) {
    const health = data.system_health;
    const aiStatus = data.ai_status;

    if (health) {
        document.getElementById('serverLoad').textContent = `${Math.round(health.server_load * 100)}%`;
        document.getElementById('responseTime').textContent = `${Math.round(health.response_time)}ms`;
        document.getElementById('healthScore').textContent = `${Math.round(health.health_score)}%`;

        document.getElementById('serverLoadBar').style.width = `${Math.min(100, health.server_load * 100)}%`;
        document.getElementById('responseTimeBar').style.width = `${Math.min(100, health.response_time / 10)}%`;
        document.getElementById('healthScoreBar').style.width = `${Math.min(100, health.health_score)}%`;

        const statusElement = document.getElementById('systemStatus');
        statusElement.textContent = health.status.toUpperCase();
        statusElement.className = `status-${health.status}`;
    }

    if (aiStatus) {
        document.getElementById('detectionConfidence').textContent = `${Math.round(aiStatus.detection_confidence * 100)}%`;
        document.getElementById('mitigationProgress').textContent = `${Math.round(aiStatus.mitigation_progress * 100)}%`;
        document.getElementById('threatsDetected').textContent = aiStatus.threats_detected;
        document.getElementById('attacksBlocked').textContent = aiStatus.attacks_blocked;

        document.getElementById('detectionBar').style.width = `${Math.min(100, aiStatus.detection_confidence * 100)}%`;
        document.getElementById('mitigationBar').style.width = `${Math.min(100, aiStatus.mitigation_progress * 100)}%`;
    }

    if (health && aiStatus) {
        timeLabels.push(new Date().toLocaleTimeString());
        serverLoadData.push(Math.round(health.server_load * 100));
        responseTimeData.push(Math.min(100, Number((health.response_time / 10).toFixed(1))));
        aiConfidenceData.push(Math.round(aiStatus.detection_confidence * 100));
        updateChart();
    }

    updateActiveAttacks(data.active_attacks);

    if (data.recent_events && data.recent_events.length > 0) {
        data.recent_events.forEach(event => {
            addLogEntry(event.message, event.type, event.id, event.timestamp);
        });
    }
}

function fetchRealTimeData() {
    fetch('/get_realtime_data')
        .then(response => response.json())
        .then(data => updateDashboard(data))
        .catch(error => console.error('Error fetching real-time data:', error));
}

let monitorInterval;
function startMonitoring() {
    fetchRealTimeData();
    monitorInterval = setInterval(fetchRealTimeData, 1000);
    addLogEntry('Real-time monitoring connected', 'info');
}

function stopMonitoring() {
    if (monitorInterval) {
        clearInterval(monitorInterval);
        monitorInterval = null;
    }
}

document.addEventListener('DOMContentLoaded', function () {
    for (let i = 0; i < 10; i++) {
        timeLabels.push('');
        serverLoadData.push(30);
        responseTimeData.push(12);
        aiConfidenceData.push(0);
    }
    updateChart();
    startMonitoring();
});

window.addEventListener('beforeunload', stopMonitoring);
