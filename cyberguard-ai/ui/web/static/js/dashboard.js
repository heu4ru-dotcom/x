/**
 * dashboard.js — Professional high-performance dashboard logic.
 * Primary state driver for CyberGuard-AI.
 */

// Global Dashboard State
const DashboardState = {
    overview: null,
    isLoading: false,
    lastRefresh: null,
    
    // Realtime Monitor State
    selectedSessionId: null,
    monitorInterval: null,
    monitorLastEventId: null,
    isMonitorLoading: false
};

// Findings Explorer State
const ExplorerState = {
    filters: {
        severity: "",
        status: "",
        source_tool: "",
        known_exploited: false,
        session_id: null
    },
    sort: {
        by: "created_at",
        dir: "desc"
    },
    pagination: {
        limit: 10,
        offset: 0,
        currentPage: 1,
        totalPages: 1
    },
    isLoading: false
};



document.addEventListener('DOMContentLoaded', () => {
    console.info('🛡️ CyberGuard-AI Dashboard Shell Active');
    initDashboardShell();
});

/**
 * Initialize the Dashboard Shell
 */
function initDashboardShell() {
    setupDashboardEventListeners();
    fetchDashboardOverview();
    initFindingsExplorer();

}

/**
 * Setup Event Listeners
 */
function setupDashboardEventListeners() {
    const refreshBtn = document.getElementById('refresh-overview-btn');
    const retryBtn = document.getElementById('retry-overview-btn');
    const retryMonitorBtn = document.getElementById('retry-monitor-btn');
    const retryExplorerBtn = document.getElementById('retry-explorer-btn');

    const scanForm = document.getElementById('dashboard-scan-form');

    refreshBtn?.addEventListener('click', () => {
        fetchDashboardOverview();
        fetchFindingsExplorer();

    });
    retryBtn?.addEventListener('click', () => fetchDashboardOverview());
    
    retryMonitorBtn?.addEventListener('click', () => {
        if (DashboardState.selectedSessionId) startSessionPolling(DashboardState.selectedSessionId);
    });

    retryExplorerBtn?.addEventListener('click', () => fetchFindingsExplorer());


    scanForm?.addEventListener('submit', (e) => {
        e.preventDefault();
        handleNewScanSubmit();
    });
}

/**
 * Fetch Unified Overview Data
 */
async function fetchDashboardOverview() {
    if (DashboardState.isLoading) return;

    setUIState('loading');
    DashboardState.isLoading = true;

    try {
        const response = await fetch('/api/dashboard/overview');
        if (!response.ok) throw new Error(`HTTP ${response.status}`);

        const payload = await response.json();
        
        if (payload.status === 'success' && payload.data) {
            DashboardState.overview = payload.data;
            DashboardState.lastRefresh = new Date();
            renderDashboard(payload.data);
            setUIState('ready');
        } else {
            throw new Error('Invalid payload structure');
        }
    } catch (error) {
        console.error('❌ Dashboard sync failed:', error);
        setUIState('error');
    } finally {
        DashboardState.isLoading = false;
    }
}

/**
 * Orchestrate Dashboard Rendering
 */
function renderDashboard(data) {
    renderSummary(data.stats || {});
    renderActiveScans(data.active_scans || []);
    renderRecentScans(data.recent_scans || []);
    renderAlerts(data.alerts_summary || []);
}

/**
 * Render KPI Summary Stats
 */
function renderSummary(stats) {
    const elActive = document.getElementById('stat-active-scans');
    const elFindings = document.getElementById('stat-total-findings');
    const elAlerts = document.getElementById('stat-total-alerts');
    const elKnown = document.getElementById('stat-known-exploited');

    if (elActive) elActive.textContent = stats.total_active || 0;
    if (elFindings) elFindings.textContent = stats.total_findings || 0;
    if (elAlerts) elAlerts.textContent = stats.total_alerts || 0;
    if (elKnown) elKnown.textContent = stats.total_known_exploited || 0;
}

/**
 * Render Active Scans List
 */
function renderActiveScans(scans) {
    const container = document.getElementById('active-scans-container');
    if (!container) return;

    if (scans.length === 0) {
        container.innerHTML = '<div class="empty-state"><p class="text-muted text-xs">لا توجد فحوصات نشطة حالياً.</p></div>';
        if (DashboardState.selectedSessionId) {
            stopSessionPolling();
            DashboardState.selectedSessionId = null;
            renderMonitorUI('empty');
        }
        return;
    }

    container.innerHTML = scans.map(scan => {
        const isActive = DashboardState.selectedSessionId == scan.session_id;
        return `
            <div class="active-scan-card glass-card compact cursor-pointer ${isActive ? 'monitored' : ''}" 
                 onclick="selectSessionForMonitoring(${scan.session_id})">
                <div class="flex justify-between items-center mb-2">
                    <span class="text-sm font-bold">🎯 ${scan.target}</span>
                    <span class="badge primary-outline text-xs">${scan.status}</span>
                </div>
                <div class="progress-bar-mini mb-1">
                    <div class="fill" style="width: ${scan.progress || 10}%"></div>
                </div>
                <div class="flex justify-between text-xxs text-muted">
                    <span>${scan.session_id}</span>
                    <span>${scan.progress || 0}%</span>
                </div>
            </div>
        `;
    }).join('');
}

/**
 * Render Recent Scans List
 */
function renderRecentScans(scans) {
    const container = document.getElementById('recent-scans-container');
    if (!container) return;

    if (scans.length === 0) {
        container.innerHTML = '<div class="empty-state"><p class="text-muted text-xs">لا توجد سجلات فحص سابقة.</p></div>';
        return;
    }

    container.innerHTML = scans.map(scan => `
        <div class="recent-scan-item flex justify-between items-center">
            <div class="scan-info">
                <div class="text-xs font-semibold">${scan.target}</div>
                <div class="text-xxs text-muted">${new Date(scan.updated_at).toLocaleDateString()}</div>
            </div>
            <div class="scan-meta flex items-center gap-2">
                <span class="text-xxs badge-status ${scan.status.toLowerCase()}">${scan.status}</span>
                <a href="/reports/${scan.pack_id}/" class="btn-icon">👁️</a>
            </div>
        </div>
    `).join('');
}

/**
 * Render Alerts Summary
 */
function renderAlerts(alerts) {
    const container = document.getElementById('alerts-container');
    if (!container) return;

    if (alerts.length === 0) {
        container.innerHTML = '<div class="empty-state"><p class="text-muted text-xs">نظام التنبيهات نظيف حالياً.</p></div>';
        return;
    }

    container.innerHTML = alerts.map(alert => `
        <div class="alert-item ${alert.severity.toLowerCase()}">
            <div class="alert-marker"></div>
            <div class="alert-content">
                <div class="text-xs font-bold">${alert.title}</div>
                <div class="text-xxs text-muted">Session: ${alert.session_id}</div>
            </div>
        </div>
    `).join('');
}

/**
 * ─────────────────────────────────────────────────────────────────────────────
 * SESSION MONITORING LOGIC
 * ─────────────────────────────────────────────────────────────────────────────
 */

function selectSessionForMonitoring(sessionId) {
    if (DashboardState.selectedSessionId === sessionId) return;
    stopSessionPolling();
    DashboardState.selectedSessionId = sessionId;
    DashboardState.monitorLastEventId = null;
    const eventsList = document.getElementById('monitor-events-list');
    if (eventsList) eventsList.innerHTML = '';
    renderActiveScans(DashboardState.overview?.active_scans || []);
    renderMonitorUI('loading');
    startSessionPolling(sessionId);
    

}

function startSessionPolling(sessionId) {
    pollSessionData(sessionId);
    DashboardState.monitorInterval = setInterval(() => pollSessionData(sessionId), 2000);
}

function stopSessionPolling() {
    if (DashboardState.monitorInterval) {
        clearInterval(DashboardState.monitorInterval);
        DashboardState.monitorInterval = null;
    }
}

async function pollSessionData(sessionId) {
    if (DashboardState.isMonitorLoading) return;
    DashboardState.isMonitorLoading = true;
    try {
        const [progRes, eventRes] = await Promise.all([
            fetch(`/api/session/${sessionId}/progress`),
            fetch(`/api/session/${sessionId}/events${DashboardState.monitorLastEventId ? `?after_id=${DashboardState.monitorLastEventId}` : ''}`)
        ]);
        if (!progRes.ok || !eventRes.ok) throw new Error('API Sync Failed');
        const progPayload = await progRes.json();
        const eventPayload = await eventRes.json();
        updateMonitorProgress(progPayload);
        appendMonitorEvents(eventPayload || []);
        const status = progPayload.status;
        if (status === 'FINISHED' || status === 'FAILED' || status === 'ERROR') {
            stopSessionPolling();
            document.getElementById('monitor-live-indicator')?.parentElement?.classList.add('hidden');
        } else {
            document.getElementById('monitor-controls')?.classList.remove('hidden');
        }
        renderMonitorUI('ready');
    } catch (error) {
        renderMonitorUI('error');
        stopSessionPolling();
    } finally {
        DashboardState.isMonitorLoading = false;
    }
}

function updateMonitorProgress(data) {
    if (!data) return;
    document.getElementById('monitor-session-id').textContent = `SID: ${data.session_id || '---'}`;
    const target = data.target || 'N/A';
    document.getElementById('monitor-target').textContent = `Target: ${target}`;
    document.getElementById('monitor-status').textContent = data.status || 'UNKNOWN';
    document.getElementById('monitor-phase').textContent = `Phase: ${data.current_phase || 'Initializing'}`;
    
    const progressVal = data.progress || 0;
    document.getElementById('monitor-progress-text').textContent = `${progressVal}%`;
    document.getElementById('monitor-last-sync').textContent = `Last sync: ${new Date().toLocaleTimeString()}`;
    const fill = document.getElementById('monitor-progress-fill');
    if (fill) fill.style.width = `${progressVal}%`;
}

function appendMonitorEvents(events) {
    const container = document.getElementById('monitor-events-list');
    if (!container || !events || !Array.isArray(events)) return;
    
    const atBottom = container.scrollHeight - container.scrollTop <= container.clientHeight + 50;
    
    events.forEach(event => {
        const eid = event.event_id || event.id;
        if (!eid || document.getElementById(`event-${eid}`)) return;
        
        const div = document.createElement('div');
        div.id = `event-${eid}`;
        div.className = `event-item-stream ${event.severity?.toLowerCase() || 'info'}`;
        
        const rawTs = event.ts || event.timestamp;
        const timestamp = rawTs ? new Date(rawTs).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '--:--:--';
        
        const message = event.message || 'No details available';
        div.innerHTML = `<span class="event-time">${timestamp}</span><span class="event-msg">${message}</span>`;
        container.appendChild(div);
        DashboardState.monitorLastEventId = eid;
    });
    
    if (atBottom) container.scrollTop = container.scrollHeight;
}

function renderMonitorUI(state) {
    const content = document.getElementById('monitor-content');
    const empty = document.getElementById('monitor-empty-state');
    const error = document.getElementById('monitor-error-state');
    content?.classList.toggle('hidden', state === 'empty' || state === 'error');
    empty?.classList.toggle('hidden', state !== 'empty');
    error?.classList.toggle('hidden', state !== 'error');
    if (content) content.style.opacity = (state === 'loading') ? '0.5' : '1';
}

/**
 * ─────────────────────────────────────────────────────────────────────────────
 * FINDINGS EXPLORER LOGIC
 * ─────────────────────────────────────────────────────────────────────────────
 */

function initFindingsExplorer() {
    setupExplorerEventListeners();
    fetchFindingsExplorer();
}

function setupExplorerEventListeners() {
    const fSev = document.getElementById('filter-severity');
    const fStat = document.getElementById('filter-status');
    const fSrc = document.getElementById('filter-source');
    const fExploited = document.getElementById('filter-exploited');
    const btnReset = document.getElementById('reset-filters-btn');
    const btnPrev = document.getElementById('prev-page-btn');
    const btnNext = document.getElementById('next-page-btn');

    [fSev, fStat, fSrc, fExploited].forEach(el => {
        el?.addEventListener('change', () => {
            ExplorerState.filters.severity = fSev.value;
            ExplorerState.filters.status = fStat.value;
            ExplorerState.filters.source_tool = fSrc.value;
            ExplorerState.filters.known_exploited = fExploited.checked;
            ExplorerState.pagination.offset = 0;
            ExplorerState.pagination.currentPage = 1;
            fetchFindingsExplorer();
        });
    });

    btnReset?.addEventListener('click', () => {
        if (fSev) fSev.value = "";
        if (fStat) fStat.value = "";
        if (fSrc) fSrc.value = "";
        if (fExploited) fExploited.checked = false;
        ExplorerState.filters = { severity: "", status: "", source_tool: "", known_exploited: false, session_id: null };
        ExplorerState.pagination.offset = 0;
        ExplorerState.pagination.currentPage = 1;
        fetchFindingsExplorer();
    });

    document.querySelectorAll('.explorer-table th.sortable').forEach(th => {
        th.addEventListener('click', () => {
            const field = th.dataset.sort;
            if (ExplorerState.sort.by === field) {
                ExplorerState.sort.dir = ExplorerState.sort.dir === 'asc' ? 'desc' : 'asc';
            } else {
                ExplorerState.sort.by = field;
                ExplorerState.sort.dir = 'desc';
            }
            fetchFindingsExplorer();
        });
    });

    btnPrev?.addEventListener('click', () => {
        if (ExplorerState.pagination.currentPage > 1) {
            ExplorerState.pagination.currentPage--;
            ExplorerState.pagination.offset = (ExplorerState.pagination.currentPage - 1) * ExplorerState.pagination.limit;
            fetchFindingsExplorer();
        }
    });

    btnNext?.addEventListener('click', () => {
        if (ExplorerState.pagination.currentPage < ExplorerState.pagination.totalPages) {
            ExplorerState.pagination.currentPage++;
            ExplorerState.pagination.offset = (ExplorerState.pagination.currentPage - 1) * ExplorerState.pagination.limit;
            fetchFindingsExplorer();
        }
    });
}

async function fetchFindingsExplorer() {
    if (ExplorerState.isLoading) return;
    setExplorerUIState('loading');
    ExplorerState.isLoading = true;
    try {
        const params = new URLSearchParams({ limit: ExplorerState.pagination.limit, offset: ExplorerState.pagination.offset, sort_by: ExplorerState.sort.by, sort_dir: ExplorerState.sort.dir });
        if (ExplorerState.filters.severity) params.append('severity', ExplorerState.filters.severity);
        if (ExplorerState.filters.status) params.append('status', ExplorerState.filters.status);
        if (ExplorerState.filters.source_tool) params.append('source_tool', ExplorerState.filters.source_tool);
        if (ExplorerState.filters.known_exploited) params.append('known_exploited', ExplorerState.filters.known_exploited);
        if (ExplorerState.filters.session_id) params.append('session_id', ExplorerState.filters.session_id);
        const response = await fetch(`/api/dashboard/findings-explorer?${params.toString()}`);
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const payload = await response.json();
        if (payload.status === 'success' && payload.data) {
            renderFindingsExplorer(payload.data);
            setExplorerUIState('ready');
        }
    } catch (err) {
        setExplorerUIState('error');
    } finally {
        ExplorerState.isLoading = false;
    }
}

function renderFindingsExplorer(data) {
    const tbody = document.getElementById('explorer-findings-tbody');
    const summary = document.getElementById('explorer-summary-strip');
    if (!tbody) return;
    const totalFiltered = data.summary?.total_filtered || 0;
    const totalItems = data.summary?.total_items || 0;
    summary.textContent = `عرض ${totalFiltered} من إجمالي ${totalItems} ثغرة`;
    tbody.innerHTML = '';
    if (!data.items || data.items.length === 0) {
        setExplorerUIState('empty');
        return;
    }
    data.items.forEach(item => {
        const row = document.createElement('tr');
        const severity = (item.severity || 'info').toLowerCase();
        const target = item.target || 'N/A';
        const title = item.title || 'Untitled Finding';
        const source = item.source_tool || item.tool || 'N/A';
        const dateStr = item.created_at ? new Date(item.created_at).toLocaleDateString() : 'N/A';
        const exploitedIcon = item.known_exploited_match ? '<span title="Known Exploited" style="cursor:help;">🔥</span>' : '';
        
        row.innerHTML = `
            <td><span class="badge-severity ${severity}">${severity.toUpperCase()}</span></td>
            <td class="text-xxs font-mono text-muted">${target}</td>
            <td class="font-bold">
                ${title} ${exploitedIcon}
                <div class="text-xxs text-muted font-normal">${item.summary || ''}</div>
            </td>
            <td><span class="text-xxs badge-status grey">${source}</span></td>
            <td class="text-xxs text-muted text-center">${dateStr}</td>
        `;
        tbody.appendChild(row);
    });
    if (data.pagination) {
        ExplorerState.pagination.totalPages = data.pagination.total_pages;
        document.getElementById('explorer-pagination-info').textContent = `الصفحة ${ExplorerState.pagination.currentPage} من ${data.pagination.total_pages}`;
        document.getElementById('prev-page-btn').disabled = ExplorerState.pagination.currentPage === 1;
        document.getElementById('next-page-btn').disabled = ExplorerState.pagination.currentPage === data.pagination.total_pages || data.pagination.total_pages === 0;
    }
}

function setExplorerUIState(state) {
    const spinner = document.getElementById('explorer-loading-spinner');
    const empty = document.getElementById('explorer-empty-state');
    const error = document.getElementById('explorer-error-state');
    const tbody = document.getElementById('explorer-findings-tbody');
    spinner?.classList.toggle('hidden', state !== 'loading');
    empty?.classList.toggle('hidden', state !== 'empty');
    error?.classList.toggle('hidden', state !== 'error');
    if (tbody) tbody.style.opacity = (state === 'loading') ? '0.3' : '1';
}



/**
 * ─────────────────────────────────────────────────────────────────────────────
 */

function setUIState(state) {
    const loading = document.getElementById('overview-loading-overlay');
    const error = document.getElementById('overview-error-container');
    const shell = document.getElementById('dashboard-shell');
    loading?.classList.toggle('hidden', state !== 'loading');
    error?.classList.toggle('hidden', state !== 'error');
    if (shell) shell.style.opacity = (state === 'loading') ? '0.6' : '1';
}

async function handleNewScanSubmit() {
    console.debug('🚀 [SCAN] handleNewScanSubmit triggered');
    const targetInput = document.getElementById('target-input');
    const modelSelect = document.getElementById('model-select');
    const startBtn = document.getElementById('start-scan-btn');
    
    if (!targetInput?.value) {
        console.warn('⚠️ [SCAN] Submit blocked: Target input is empty');
        return;
    }
    
    const target = targetInput.value;
    const model = modelSelect?.value || 'llama3.3:70b';
    
    console.info(`📡 [SCAN] Initiating scan for: ${target} using ${model}`);
    
    startBtn.disabled = true;
    startBtn.textContent = '⏳ جاري البدء...';
    
    try {
        if (typeof secureFetch !== 'function') {
            throw new Error('secureFetch is not defined. Asset alignment issue?');
        }

        const res = await secureFetch('/api/scan', {
            method: 'POST',
            body: JSON.stringify({ target, model, mode: 'deep' })
        });
        
        if (res.ok) {
            const data = await res.json();
            console.info(`✅ [SCAN] Successfully queued. Session ID: ${data.session_id}`);
            targetInput.value = '';
            if (data.session_id) {
                setTimeout(() => {
                    fetchDashboardOverview();
                    selectSessionForMonitoring(data.session_id);
                }, 1000);
            }
        } else {
            const errData = await res.json().catch(() => ({ detail: 'Unknown error' }));
            console.error(`❌ [SCAN] API returned error ${res.status}:`, errData);
            showToast(`فشل بدء الفحص: ${errData.detail || 'خطأ غير معروف'}`, 'error');
        }
    } catch (e) {
        console.error('❌ [SCAN] Operation failed:', e);
        showToast(`خطأ في النظام: ${e.message}`, 'error');
    } finally {
        startBtn.disabled = false;
        startBtn.textContent = 'بدء التحليل';
    }
}
