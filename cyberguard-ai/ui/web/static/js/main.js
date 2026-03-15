// ═══════════════════════════════════════════════════════════════════════════
// CyberGuard-AI — WebSocket-Powered Real-Time Dashboard
// Agent Pipeline Visualizer with Live Event Streaming
// ═══════════════════════════════════════════════════════════════════════════

let ws = null;
let currentSessionId = null;
let reconnectInterval = null;
let isResearchMode = localStorage.getItem('research_mode') === 'true';

// ─── Health & Pre-Flight ─────────────────────────────────────────────────────

async function checkHealth() {
    try {
        const response = await fetch('/api/health');
        const data = await response.json();

        // Update Badges
        updateBadge('docker', data.components.docker);
        updateBadge('ollama', data.components.ollama);
        updateBadge('db', data.components.vector_db);

        // Fail-Closed Gate: Docker Required
        const docker = data.components.docker;
        const scanBtn = document.getElementById('btn-scan');
        const errorBanner = document.getElementById('preflight-error');

        if (docker.required && !docker.available) {
            scanBtn.disabled = true;
            scanBtn.classList.add('btn-blocked');
            scanBtn.innerHTML = '<span class="btn-icon">🚫</span> DOCKER REQUIRED';
            errorBanner.classList.remove('hidden');
        } else {
            scanBtn.disabled = false;
            scanBtn.classList.remove('btn-blocked');
            scanBtn.innerHTML = '<span class="btn-icon">▶</span> INITIATE SCAN';
            errorBanner.classList.add('hidden');
        }
    } catch (e) {
        console.error("Health Check Failed:", e);
    }
}

function updateBadge(id, info) {
    const el = document.getElementById(`health-${id}`);
    if (!el) return;

    if (info.available) {
        el.className = 'health-badge badge-ok';
        el.title = "Online";
    } else {
        el.className = 'health-badge badge-err';
        el.title = "Offline / Unavailable";
    }
}

// ─── Mode Switching ──────────────────────────────────────────────────────────

function toggleMode() {
    const toggle = document.getElementById('mode-toggle');
    isResearchMode = toggle.checked;
    localStorage.setItem('research_mode', isResearchMode);

    // Update UI
    document.getElementById('mode-label').textContent = isResearchMode ? "RESEARCH" : "OPERATOR";
    document.body.classList.toggle('mode-research', isResearchMode);

    const researchPanel = document.getElementById('research-panel');
    if (researchPanel) {
        researchPanel.classList.toggle('hidden', !isResearchMode);
    }
}

// Initialize toggle state
document.addEventListener('DOMContentLoaded', () => {
    const toggle = document.getElementById('mode-toggle');
    if (toggle) {
        toggle.checked = isResearchMode;
        toggleMode(); // Apply initial state
    }
    checkHealth();
    setInterval(checkHealth, 5000); // Poll health every 5s
});

// ─── WebSocket Connection ────────────────────────────────────────────────────

function connectWebSocket() {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/ws`;

    ws = new WebSocket(wsUrl);

    ws.onopen = () => {
        console.log('[WS] Connected');
        updateWSIndicator(true);
        if (reconnectInterval) {
            clearInterval(reconnectInterval);
            reconnectInterval = null;
        }
    };

    ws.onmessage = (event) => {
        const data = JSON.parse(event.data);
        handleWebSocketEvent(data);
    };

    ws.onerror = (error) => {
        console.error('[WS] Error:', error);
    };

    ws.onclose = () => {
        console.log('[WS] Disconnected');
        updateWSIndicator(false);
        // Auto-reconnect every 3 seconds
        if (!reconnectInterval) {
            reconnectInterval = setInterval(() => {
                console.log('[WS] Attempting reconnect...');
                connectWebSocket();
            }, 3000);
        }
    };
}

function updateWSIndicator(connected) {
    const indicator = document.getElementById('ws-indicator');
    const dot = indicator.querySelector('.ws-dot');
    const label = indicator.querySelector('.ws-label');

    if (connected) {
        dot.classList.add('connected');
        label.textContent = 'LIVE';
    } else {
        dot.classList.remove('connected');
        label.textContent = 'OFFLINE';
    }
}

// ─── WebSocket Event Handlers ────────────────────────────────────────────────
function handleWebSocketEvent(data) {
    const { event, session_id, message } = data;
    if (currentSessionId && session_id !== currentSessionId) return;

    if (event === 'log' && message) {
        const type = message.includes('✓') ? 'success' : (message.includes('✗') ? 'error' : 'sys');
        addLog(message, type);
    }
}

// ─── Console Logging ─────────────────────────────────────────────────────────

function addLog(msg, type = 'info') {
    const logsEl = document.getElementById('scan-logs');
    const p = document.createElement('p');
    p.className = `console-line ${type}`;
    p.textContent = msg;
    logsEl.appendChild(p);
    logsEl.scrollTop = logsEl.scrollHeight;
}

// ─── API Functions ───────────────────────────────────────────────────────────

async function loadStats() {
    try {
        const response = await fetch('/api/stats');
        const data = await response.json();
        document.getElementById('stat-total').textContent = data.total_scans;
        document.getElementById('stat-completed').textContent = data.completed_scans;
        document.getElementById('stat-findings').textContent = data.total_findings;
    } catch (error) {
        console.error('Failed to load stats:', error);
    }
}

let pollingInterval = null;

async function startScan() {
    const target = document.getElementById('target').value.trim();
    const model = document.getElementById('model').value;

    if (!target) {
        alert("Please enter a target domain or IP.");
        return;
    }

    // Reset UI
    document.getElementById('scan-logs').innerHTML = '';
    document.getElementById('scan-results').innerHTML = '<div class="placeholder-text"><div class="placeholder-icon">⏳</div><p>Processing analysis...</p></div>';
    document.getElementById('btn-scan').disabled = true;

    // Reset Timeline
    document.querySelectorAll('.timeline-step').forEach(step => {
        step.className = 'timeline-step';
        step.querySelector('.step-status').textContent = 'PENDING';
    });

    // Clear Research Panel
    document.getElementById('json-viewer').textContent = "Waiting for signed contract...";
    document.getElementById('res-version').textContent = "...";
    document.getElementById('res-status').textContent = "...";
    document.getElementById('res-hash').textContent = "...";
    document.getElementById('hash-verified').classList.add('hidden');

    setActiveAgent('CLI Pipeline Initiated...', null);

    try {
        const response = await secureFetch('/api/scan', {
            method: 'POST',
            body: JSON.stringify({ target, model })
        });

        if (!response.ok) {
            const err = await response.json();
            throw new Error(err.detail || "Failed to start scan");
        }

        const data = await response.json();
        currentSessionId = data.session_id;
        addLog(`Mission ${currentSessionId} deployed for ${target}`, 'sys');

        // Start polling
        if (pollingInterval) clearInterval(pollingInterval);
        pollingInterval = setInterval(() => pollStatus(currentSessionId), 2000);

    } catch (error) {
        console.error("Start scan error:", error);
        addLog(`✗ Error: ${error.message}`, 'error');
        document.getElementById('btn-scan').disabled = false;
    }
}

async function pollStatus(sessionId) {
    try {
        const response = await fetch(`/api/scan/${sessionId}`);
        if (!response.ok) return;

        const data = await response.json();

        // Update logs
        if (data.logs && data.logs.length > 0) {
            const logsEl = document.getElementById('scan-logs');
            const currentCount = logsEl.querySelectorAll('.console-line').length;
            data.logs.slice(currentCount).forEach(log => {
                const type = log.includes('✓') ? 'success' : (log.includes('✗') ? 'error' : 'sys');
                addLog(log, type);
            });
        }

        // Update Timeline & Contract
        updateTimeline(data);
        if (data.integrity) {
            updateContractBox(data.integrity, data.research_data);
        }

        // Handle states
        if (data.state === 'validated_pass') {
            onScanPass(data);
            clearInterval(pollingInterval);
        } else if (data.state === 'validated_fail') {
            onScanFail(data);
            clearInterval(pollingInterval);
        } else if (data.state === 'error') {
            onScanError({ error: "Pipeline Error / Contract Violation" });
            clearInterval(pollingInterval);
        }
    } catch (error) {
        console.error("Poll error:", error);
    }
}

// ─── Visual Updates ──────────────────────────────────────────────────────────

function updateTimeline(data) {
    const setStep = (step, status) => {
        const el = document.querySelector(`.timeline-step[data-step="${step}"]`);
        if (!el) return;
        el.className = `timeline-step step-${status.toLowerCase()}`;
        el.querySelector('.step-status').textContent = status;
    };

    // Simple state mapping
    if (data.state === 'running') {
        setStep('phase1', 'active');
    }

    // If we have contract data
    if (data.integrity && data.integrity.contract_exists) {
        setStep('phase1', 'done');

        if (data.integrity.valid) {
            setStep('contract', 'done');
            if (data.state === 'running') setStep('phase2', 'active');
        } else {
            setStep('contract', 'error');
            setStep('phase2', 'skipped');
            setStep('report', 'skipped');
        }
    }

    if (data.state === 'validated_pass') {
        setStep('phase1', 'done');
        setStep('contract', 'done');
        setStep('phase2', 'done');
        setStep('report', 'active'); // Ready
    } else if (data.state === 'validated_fail') {
        setStep('phase2', 'error');
        setStep('report', 'blocked');
    } else if (data.state === 'error') {
        // Find where it stopped
        // (Simplified logic for visualizer)
    }
}

function updateContractBox(integrity, research) {
    if (!integrity.contract_exists) return;

    document.getElementById('res-version').textContent = integrity.contract_version || "UNKNOWN";
    document.getElementById('res-status').textContent = integrity.status || "UNKNOWN";
    document.getElementById('res-hash').textContent = integrity.contract_sha256 || "MISSING";

    const verBadge = document.getElementById('hash-verified');
    if (integrity.valid) {
        verBadge.classList.remove('hidden');
        verBadge.textContent = "VERIFIED";
        verBadge.className = "badge-verified";
    } else {
        verBadge.classList.remove('hidden');
        verBadge.textContent = "INVALID / TAMPERED";
        verBadge.className = "badge-invalid";
    }

    if (research && research.scan_result_json) {
        document.getElementById('json-viewer').textContent = JSON.stringify(research.scan_result_json, null, 2);
    }
}

function onScanPass(data) {
    addLog('✓ Mission successful! Report validated.', 'success');
    setActiveAgent('Validated (PASS)', null);
    document.getElementById('btn-scan').disabled = false;

    // Enable report view
    const resultsEl = document.getElementById('scan-results');
    resultsEl.innerHTML = `<div class='pass-container'>
        <h3><span class='stat-success'>Validation Passed</span></h3>
        <p>Evidence pack <code>${data.pack_id}</code> verified with Zero-Hallucination gate.</p>
        <button class='btn-primary' onclick='loadValidatedReport(${data.id})'>VIEW FINAL REPORT</button>
    </div>`;
}

async function loadValidatedReport(sessionId) {
    try {
        const response = await fetch(`/api/scan/${sessionId}/report`);
        const data = await response.json();
        if (data.markdown) {
            document.getElementById('scan-results').innerHTML = marked.parse(data.markdown);
        } else {
            alert(data.detail || "Could not load report.");
        }
    } catch (error) {
        console.error("Report load error:", error);
    }
}

function onScanFail(data) {
    addLog('✗ Validation FAILED. Blocked.', 'error');
    setActiveAgent('Gated (FAIL)', null);
    document.getElementById('btn-scan').disabled = false;

    const summary = data.validator_summary || {};
    let html = `<div class="error-container">
        <h3><span class="stat-danger">FAIL-CLOSED: Validation Failure</span></h3>
        <p>The AI generated a report with unverified service names or hallucinated facts.</p>
        <div class="validator-box">
            <p><strong>Hallucinations:</strong> ${summary.hallucination_violations_count || 0}</p>
            <p><strong>Evidence Mismatches:</strong> ${summary.evidence_mismatches_count || 0}</p>
        </div>
        <p><strong>Evidence Pack:</strong> <code>${data.pack_path}</code></p>
    </div>`;
    document.getElementById('scan-results').innerHTML = html;
}

function onScanError(data) {
    addLog(`✗ System Error: ${data.error}`, 'error');
    setActiveAgent('System Error', null);
    document.getElementById('btn-scan').disabled = false;
    document.getElementById('scan-results').innerHTML = `<div class='error-container'>
        <h3><span class='stat-danger'>System/Contract Error</span></h3>
        <p>${data.error}</p>
    </div>`;
}

function setActiveAgent(agentName, index) {
    const bar = document.getElementById('active-agent-name');
    bar.innerHTML = `<strong>${agentName}</strong>`;
}

// ─── Initialization ──────────────────────────────────────────────────────────

document.addEventListener('DOMContentLoaded', () => {
    console.log('[CyberGuard-AI] Dashboard initialized');
    connectWebSocket();
    loadStats();

    // Periodic stats refresh
    setInterval(loadStats, 30000); // Every 30 seconds

    // Send WebSocket ping every 25 seconds to keep connection alive
    setInterval(() => {
        if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send('ping');
        }
    }, 25000);
});
