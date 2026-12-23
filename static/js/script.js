document.addEventListener('DOMContentLoaded', function () {
    const ctx = document.getElementById('trafficChart').getContext('2d');
    const trafficChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: [],
            datasets: [
                {
                    label: 'Network Traffic (Packets/sec)',
                    data: [],
                    borderColor: '#38bdf8',
                    backgroundColor: 'rgba(56, 189, 248, 0.1)',
                    borderWidth: 2,
                    fill: true,
                    tension: 0.35
                },
                {
                    label: 'Threats (Packets/sec)',
                    data: [],
                    borderColor: '#ef4444',
                    backgroundColor: 'rgba(239, 68, 68, 0.12)',
                    borderWidth: 2,
                    fill: true,
                    tension: 0.35
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                y: {
                    beginAtZero: true,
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

    const packetRates = [];
    const threatRates = [];
    const timeLabels = [];

    const startBtn = document.getElementById('startBtn');
    const stopBtn = document.getElementById('stopBtn');
    const launchAttackBtn = document.getElementById('launchAttackBtn');
    const monitoringBadge = document.getElementById('monitoringBadge');
    const modelBadge = document.getElementById('modelBadge');
    const notificationBar = document.getElementById('notificationBar');

    let notificationTimer = null;

    function showNotification(message, isError = false) {
        notificationBar.textContent = message;
        notificationBar.className = `notification-bar ${isError ? 'notification-error' : 'notification-ok'}`;
        notificationBar.hidden = false;
        if (notificationTimer) {
            clearTimeout(notificationTimer);
        }
        notificationTimer = setTimeout(() => {
            notificationBar.hidden = true;
        }, 4000);
    }

    function updateChart() {
        while (packetRates.length > 20) {
            packetRates.shift();
            threatRates.shift();
            timeLabels.shift();
        }
        trafficChart.data.labels = timeLabels;
        trafficChart.data.datasets[0].data = packetRates;
        trafficChart.data.datasets[1].data = threatRates;
        trafficChart.update();
    }

    function syncBadges(data) {
        const active = Boolean(data.monitoring_active);
        startBtn.disabled = active;
        stopBtn.disabled = !active;
        monitoringBadge.textContent = active ? 'Monitoring: Active' : 'Monitoring: Stopped';
        monitoringBadge.className = `badge ${active ? 'badge-online' : 'badge-offline'}`;

        const loaded = Boolean(data.model_loaded);
        modelBadge.textContent = loaded ? 'AI Model: Loaded' : 'AI Model: Not Loaded';
        modelBadge.className = `badge ${loaded ? 'badge-online' : 'badge-error'}`;
    }

    startBtn.addEventListener('click', function () {
        fetch('/start_monitoring', { method: 'POST' })
            .then(response => response.json())
            .then(() => {
                showNotification('Real-time traffic monitoring started.');
                fetchData();
            })
            .catch(error => {
                console.error('Error starting monitoring:', error);
                showNotification('Failed to start monitoring.', true);
            });
    });

    stopBtn.addEventListener('click', function () {
        fetch('/stop_monitoring', { method: 'POST' })
            .then(response => response.json())
            .then(() => {
                showNotification('Monitoring stopped.');
                fetchData();
            })
            .catch(error => {
                console.error('Error stopping monitoring:', error);
                showNotification('Failed to stop monitoring.', true);
            });
    });

    launchAttackBtn.addEventListener('click', function () {
        const attackType = document.getElementById('attackType').value;
        const intensity = document.getElementById('attackIntensity').value;
        const targetIp = document.getElementById('targetIp').value.trim() || '192.168.1.1';

        fetch('/launch_attack', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                attack_type: attackType,
                target: targetIp,
                intensity: intensity
            })
        })
            .then(async response => {
                const data = await response.json();
                if (!response.ok) {
                    throw new Error(data.error || 'Attack launch failed');
                }
                return data;
            })
            .then(data => {
                showNotification(`${data.attack_type.toUpperCase()} (${data.intensity}) launched against ${data.target}`);
                fetchData();
            })
            .catch(error => {
                console.error('Error launching attack:', error);
                showNotification(error.message || 'Failed to launch attack.', true);
            });
    });

    function stopAttack(attackId) {
        fetch(`/stop_attack/${encodeURIComponent(attackId)}`, { method: 'POST' })
            .then(response => response.json())
            .then(() => {
                showNotification(`Stopped attack ${attackId}`);
                fetchData();
            })
            .catch(error => {
                console.error('Error stopping attack:', error);
                showNotification('Failed to stop attack.', true);
            });
    }

    function renderThreats(threats) {
        const threatsList = document.getElementById('threatsList');
        threatsList.innerHTML = '';

        if (!threats || threats.length === 0) {
            const p = document.createElement('p');
            p.textContent = 'No threats detected yet';
            threatsList.appendChild(p);
            return;
        }

        threats.slice().reverse().forEach(threat => {
            const item = document.createElement('div');
            item.className = 'threat-item';

            const info = document.createElement('div');
            info.className = 'threat-info';

            const typeEl = document.createElement('div');
            typeEl.className = 'threat-type';
            typeEl.textContent = threat.type;

            const srcEl = document.createElement('div');
            srcEl.className = 'threat-source';
            srcEl.textContent = `From: ${threat.source}`;

            const dstEl = document.createElement('div');
            dstEl.className = 'threat-target';
            dstEl.textContent = `To: ${threat.target}`;

            info.appendChild(typeEl);
            info.appendChild(srcEl);
            info.appendChild(dstEl);

            const sev = document.createElement('div');
            const sevLevel = (threat.severity || 'medium').toLowerCase();
            sev.className = `threat-severity severity-${sevLevel}`;
            sev.textContent = threat.severity || 'Medium';

            const timeEl = document.createElement('div');
            timeEl.className = 'threat-time';
            timeEl.textContent = threat.timestamp;

            item.appendChild(info);
            item.appendChild(sev);
            item.appendChild(timeEl);
            threatsList.appendChild(item);
        });
    }

    function renderActiveAttacks(attacks) {
        const container = document.getElementById('activeAttacksSummary');
        container.innerHTML = '';
        const ongoing = (attacks || []).filter(a => a.status === 'ongoing');
        if (ongoing.length === 0) {
            return;
        }

        const heading = document.createElement('h3');
        heading.className = 'sub-heading';
        heading.textContent = `Active Attacks (${ongoing.length})`;
        container.appendChild(heading);

        ongoing.forEach(attack => {
            const row = document.createElement('div');
            row.className = 'attack-row';

            const text = document.createElement('span');
            text.textContent = `${attack.type.toUpperCase()} -> ${attack.target} (${attack.intensity}) | Mitigation: ${Math.round(attack.mitigation_progress || 0)}%`;

            const btn = document.createElement('button');
            btn.className = 'btn-stop-sm';
            btn.textContent = 'Stop';
            btn.addEventListener('click', () => stopAttack(attack.id));

            row.appendChild(text);
            row.appendChild(btn);
            container.appendChild(row);
        });
    }

    function renderTrafficTable(traffic) {
        const tbody = document.getElementById('trafficTableBody');
        tbody.innerHTML = '';

        if (!traffic || traffic.length === 0) {
            const row = document.createElement('tr');
            const cell = document.createElement('td');
            cell.colSpan = 7;
            cell.textContent = 'No traffic data yet';
            row.appendChild(cell);
            tbody.appendChild(row);
            return;
        }

        traffic.slice().reverse().forEach(packet => {
            const row = document.createElement('tr');

            const cols = [
                packet.timestamp,
                packet.source,
                packet.destination,
                packet.protocol,
                `${packet.size} bytes`,
                packet.ai_confidence !== undefined ? `${Math.round(packet.ai_confidence * 100)}%` : '-'
            ];

            cols.forEach(value => {
                const td = document.createElement('td');
                td.textContent = value;
                row.appendChild(td);
            });

            const statusTd = document.createElement('td');
            statusTd.className = packet.threat ? 'traffic-threat' : 'traffic-normal';
            statusTd.textContent = packet.threat ? (packet.threat_type ? `THREAT (${packet.threat_type})` : 'THREAT') : 'Normal';
            row.appendChild(statusTd);

            tbody.appendChild(row);
        });
    }

    function fetchData() {
        fetch('/get_traffic_data')
            .then(response => response.json())
            .then(data => {
                syncBadges(data);

                document.getElementById('totalPackets').textContent = (data.stats.total_packets || 0).toLocaleString();
                document.getElementById('threatsDetected').textContent = data.stats.threats_detected || 0;
                document.getElementById('attacksBlocked').textContent = data.stats.attacks_blocked || 0;
                document.getElementById('aiConfidence').textContent = `${Math.round(((data.ai_status && data.ai_status.detection_confidence) || 0) * 100)}%`;
                document.getElementById('packetsPerSec').textContent = (data.packets_per_sec || 0).toFixed(1);
                document.getElementById('lastUpdated').textContent = data.stats.last_updated || '-';

                const currentTime = new Date().toLocaleTimeString();
                timeLabels.push(currentTime);
                packetRates.push(data.packets_per_sec || 0);
                threatRates.push(data.threats_per_sec || 0);
                updateChart();

                renderThreats(data.threats);
                renderActiveAttacks(data.active_attacks);
                renderTrafficTable(data.traffic);
            })
            .catch(error => {
                console.error('Error fetching data:', error);
                modelBadge.textContent = 'Server: Disconnected';
                modelBadge.className = 'badge badge-error';
            });
    }

    // Initial load and continuous polling so state stays synced across pages
    fetchData();
    setInterval(fetchData, 2000);
});
