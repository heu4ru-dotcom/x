const UI_STATE = {
    IDLE: 'idle',
    STARTING: 'starting',
    RUNNING: 'running',
    FINISHING: 'finishing',
    FINISHED: 'finished',
    FAILED: 'failed',
    RESTORED: 'restored'
};

let currentSessionId = null;
let ws = null;

class LogManager {
    constructor(elementId) {
        this.elementId = elementId;
        this.mode = 'append'; // 'append' or 'replace'
        this.logs = [];
    }

    get element() {
        return document.getElementById(this.elementId);
    }

    setMode(mode) {
        if (this.mode !== mode) {
            console.debug(`[LogManager] Switching to ${mode} mode`);
            if (mode === 'replace') {
                console.info('%c[DIAG] UI_SWITCH_TO_PACK_LOGS', 'color: #8b5cf6; font-weight: bold;');
            }
        }
        this.mode = mode;
    }

    update(newLogs, resetRequired = false) {
        const el = this.element;
        if (!el) return;

        if (resetRequired) {
            el.value = '';
            this.logs = [];
        }

        if (this.mode === 'append') {
            // Incremental append (no expensive dedup needed now)
            if (newLogs.length > 0) {
                const text = newLogs.join('\n') + '\n';
                el.value += text;
                el.scrollTop = el.scrollHeight;
            }
        } else {
            // Replace mode (tail-replace)
            const newText = newLogs.join('\n');
            if (el.value !== newText) {
                el.value = newText;
                el.scrollTop = el.scrollHeight;
            }
        }
    }

    clear() {
        if (this.element) {
            this.element.value = '';
            this.logs = [];
        }
    }
}

class UnifiedDashboard {
    constructor() {
        this.currentTab = 'security';
        this.uiState = UI_STATE.IDLE;
        this.logManager = null;
        this.lastLogOffset = 0;
        this.init();
    }

    init() {
        console.debug('[UnifiedDashboard] Initializing...');
        this.setupEventListeners();
        this.loadModels();
        this.initCustomDropdowns();
        this.loadSecurityData();
        this.restoreActiveScanIfAny();
        this.initSingleScanMode();
    }

    setupEventListeners() {
        // Tab switching
        document.querySelectorAll('.nav-tab').forEach(tab => {
            tab.addEventListener('click', (e) => {
                e.preventDefault();
                const tabName = tab.dataset.tab;
                this.switchTab(tabName);
            });
        });

        // ── Scan Button Handler ──
        const startScanBtn = document.getElementById('start-scan-btn');
        const targetInput = document.getElementById('target-input');
        const modelSelect = document.getElementById('model-select');
        const notesInput = document.getElementById('scan-notes-input');

        if (startScanBtn) {
            startScanBtn.addEventListener('click', async () => {
                if (!targetInput) return;
                const rawTarget = targetInput.value;
                if (!rawTarget) return showToast("يرجى إدخال الهدف", "error");

                // Normalize target for display
                const target = normalizeTargetUI(rawTarget);
                targetInput.value = target;

                const model = modelSelect?.value || "llama3.3:70b";
                const scanNotes = notesInput?.value || null;

                // Set State
                this.uiState = UI_STATE.STARTING;
                startScanBtn.disabled = true;
                startScanBtn.textContent = "⏳ جاري البدء...";

                try {
                    const profileSelect = document.getElementById('profile-select');
                    const profile = profileSelect?.value || "core";
                    const consentChecked = document.getElementById('adversarial-consent')?.checked || false;

                    const res = await secureFetch('/api/scan', {
                        method: 'POST',
                        body: JSON.stringify({
                            target: target,
                            model: model,
                            profile: profile,
                            adversarial_consent: consentChecked,
                            scan_notes: scanNotes,
                            install_approval_mode: "auto-approve"
                        })
                    });

                    if (!res.ok) {
                        const err = await res.json();
                        console.error("Scan API Error:", err);
                        
                        // Handle structured 409 concurrency block
                        if (res.status === 409 && err.detail?.error_code === "SCAN_CONCURRENCY_BLOCKED") {
                            const activeTarget = err.detail.active_target || "هدف غير معروف";
                            showToast(`⚠️ فحص مفرد فقط: يوجد فحص نشط حالياً على ${activeTarget}`, "warning");
                        } else {
                            showToast("خطأ: " + (err.detail?.message || err.detail || "فشل الفحص"), "error");
                        }
                        
                        this.uiState = UI_STATE.FAILED;
                        this.resetScanButton();
                        return;
                    }

                    const data = await res.json();
                    currentSessionId = data.session_id;
                    this.persistActiveScan({
                        sessionId: data.session_id,
                        target: target,
                        state: UI_STATE.RUNNING,
                        packId: null
                    });

                    showToast("تم بدء الفحص بنجاح!", "success");
                    this.renderActiveScanCard(target, data.session_id);
                    this.logManager = new LogManager('scan-logs');
                    this.lastLogOffset = 0;
                    this.uiState = UI_STATE.RUNNING;

                    // Start polling
                    this.pollScanStatus(data.session_id);

                } catch (e) {
                    showToast("فشلت المحاولة: " + e.message, "error");
                    this.uiState = UI_STATE.FAILED;
                    this.resetScanButton();
                }
            });
        }

        // Campaign overlay close
        const overlay = document.getElementById('campaign-overlay');
        if (overlay) {
            overlay.addEventListener('click', (e) => {
                if (e.target === overlay) {
                    overlay.classList.add('hidden');
                }
            });
        }

        // Campaign form submission
        const form = document.getElementById('campaign-form');
        if (form) {
            form.addEventListener('submit', (e) => this.createCampaign(e));
        }

        // Profile select handler (UI cleanup)
        const profileSelect = document.getElementById('profile-select');
        const consentGroup = document.getElementById('adversarial-consent-group');
        if (profileSelect && consentGroup) {
            profileSelect.addEventListener('change', () => {
                consentGroup.style.display = profileSelect.value === 'adversarial' ? 'block' : 'none';
            });
        }
    }

    persistActiveScan(metadata) {
        const payload = {
            ...metadata,
            ts: Date.now()
        };
        localStorage.setItem('cg_active_scan', JSON.stringify(payload));
    }

    restoreActiveScanIfAny() {
        try {
            const raw = localStorage.getItem('cg_active_scan');
            if (!raw) return;

            const saved = JSON.parse(raw);
            if (!saved || !saved.sessionId) return;

            // Simple TTL (24h)
            if (Date.now() - saved.ts > 86400000) {
                localStorage.removeItem('cg_active_scan');
                return;
            }

            console.info('%c[DIAG] UI_SCAN_RESTORED', 'color: #10b981; font-weight: bold;', saved);

            currentSessionId = saved.sessionId;
            this.uiState = UI_STATE.RESTORED;

            this.renderActiveScanCard(saved.target || 'جلسة مستعادة', saved.sessionId, true);
            this.logManager = new LogManager('scan-logs');
            this.lastLogOffset = 0; // Reset offset on restore to get previous logs if needed

            // If it was finished, we might not need to poll if the actions are ready
            this.pollScanStatus(saved.sessionId);
        } catch (e) {
            console.warn('[UnifiedDashboard] Failed to restore active scan:', e);
            console.error('[DIAG] UI_SCAN_RECOVERY_FAILED', e);
        }
    }

    renderActiveScanCard(target, sessionId, isRestored = false) {
        const scanContainer = document.getElementById('scan-container');
        const empty = document.getElementById('pipeline-empty');
        if (empty) empty.classList.add('hidden');

        if (!scanContainer) return;

        scanContainer.innerHTML = `
            <div class="glass-card" id="active-scan-item" style="padding: 1.5rem; position: relative;">
                ${isRestored ? '<div class="badge-restored" style="position:absolute; top: -10px; right: 20px; background: #6366f1; color: white; padding: 2px 8px; border-radius: 4px; font-size: 0.7rem; font-weight: bold; box-shadow: 0 2px 5px rgba(0,0,0,0.3);">تـم الاسـتـعـادة</div>' : ''}
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem;">
                    <div>
                        <span style="font-weight: 600;">🎯 ${target}</span>
                        <span class="badge primary" id="scan-status-badge" style="margin-right: 0.5rem;">⏳ جاري الانتظار...</span>
                    </div>
                    <span class="text-xs text-muted" id="scan-pack-id">---</span>
                </div>
                <div style="margin-bottom: 1rem;">
                    <div style="background: rgba(99,102,241,0.1); height: 8px; border-radius: 4px; overflow: hidden; position: relative;">
                        <div id="scan-progress-fill" style="background: linear-gradient(90deg, #6366f1, #8b5cf6); height: 100%; width: 0%; transition: width 0.5s ease; border-radius: 4px;"></div>
                    </div>
                    <div style="display: flex; justify-content: space-between; margin-top: 0.25rem;">
                        <span class="text-xs text-muted" id="scan-phase-label">جاري جلب الحالة...</span>
                        <span class="text-xs text-muted" id="scan-progress-text">0%</span>
                    </div>
                </div>
                <div id="scan-failure-container" style="display: none; background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.3); border-radius: 8px; padding: 0.75rem; margin-bottom: 1rem;">
                    <span style="color: #fecaca; font-weight: 600; font-size: 0.85rem; display: block; margin-bottom: 0.25rem;">⚠️ Failure Reason:</span>
                    <span id="scan-failure-reason" style="color: #fca5a5; font-size: 0.85rem; font-family: monospace; word-break: break-all;"></span>
                </div>
                <div style="margin-bottom: 0.5rem;">
                    <span class="text-xs text-muted" id="scan-last-action">بدء المزامنة...</span>
                </div>
                <textarea id="scan-logs" readonly rows="6" style="width:100%; background: rgba(0,0,0,0.3); color: #9ca3af; border: 1px solid rgba(99,102,241,0.2); border-radius: 8px; padding: 0.75rem; font-family: monospace; font-size: 0.8rem; resize: vertical;">[SYS] Connecting to session ${sessionId}...\n</textarea>
                <div id="scan-report-actions-container" style="margin-top: 1rem; display: none;"></div>
            </div>
        `;
    }

    renderFinishedScanActions(data) {
        const container = document.getElementById('scan-report-actions-container');
        if (!container) return;

        // Strict Gate: Buttons appear ONLY if finished, pack known, and files exist
        const canShow = (data.state === 'finished' || data.state === 'error') &&
            data.pack_name &&
            data.report_exists;

        if (!canShow) {
            container.style.display = 'none';
            return;
        }

        if (container.dataset.rendered === data.pack_name) return;

        console.info('%c[DIAG] UI_REPORT_ACTIONS_READY', 'color: #3b82f6; font-weight: bold;', data.pack_name);

        container.style.display = 'block';
        container.innerHTML = `
            <div style="display:flex; gap:10px; flex-wrap:wrap;">
                <a href="${data.report_url}"
                   target="_blank"
                   class="primary"
                   style="display:inline-flex; align-items:center; justify-content:center; padding:0.75rem 1rem; border-radius:10px; text-decoration:none;">
                   👁️ عرض التقرير
                </a>

                ${data.pdf_exists ? `
                <a href="${data.pdf_url}"
                   class="secondary"
                   style="display:inline-flex; align-items:center; justify-content:center; padding:0.75rem 1rem; border-radius:10px; text-decoration:none;">
                   ⬇️ تحميل PDF
                </a>` : ''}
            </div>
        `;
        container.dataset.rendered = data.pack_name;
    }

    // ── Tab Switching ──
    switchTab(tabName) {
        console.debug(`[UnifiedDashboard] Switching to tab: ${tabName}`);

        // Update active tab button
        document.querySelectorAll('.nav-tab').forEach(btn => {
            btn.classList.toggle('active', btn.dataset.tab === tabName);
        });

        // Update active tab content
        document.querySelectorAll('.tab-content').forEach(content => {
            content.classList.toggle('active', content.id === `tab-${tabName}`);
        });

        this.currentTab = tabName;

        // Load tab-specific data
        switch (tabName) {
            case 'security':
                this.loadSecurityData();
                break;
            case 'redteam':
                this.loadRedTeamData();
                break;
            case 'analytics':
                this.loadAnalyticsData();
                break;
        }
    }

    /**
     * Load Security Dashboard Data
     */
    async loadSecurityData() {
        console.debug('[UnifiedDashboard] Loading security data...');

        try {
            const response = await fetch('/api/stats');
            const data = await response.json();

            // Update KPI stats
            const el = (id) => document.getElementById(id);
            if (el('stat-active-scans')) el('stat-active-scans').textContent = data.active_scans || 0;
            if (el('stat-total-findings')) el('stat-total-findings').textContent = data.total_findings || 0;
            if (el('stat-total-alerts')) el('stat-total-alerts').textContent = data.total_alerts || 0;
            if (el('stat-known-exploited')) el('stat-known-exploited').textContent = data.exploited || 0;

            // Proactive button disabling for Single Scan Mode
            this.updateScanButtonStability(data.active_scans > 0);

            // Load recent reports
            await this.loadRecentReports();
        } catch (error) {
            console.error('[UnifiedDashboard] Error loading security data:', error);
        }
    }

    /**
     * Load Recent Reports
     */
    async loadRecentReports() {
        const container = document.getElementById('reports-container');
        if (!container) return;

        try {
            const response = await fetch('/api/dashboard/recent-reports');
            const reports = await response.json();

            if (!reports || reports.length === 0) {
                container.innerHTML = `
                    <div class="empty-state text-center py-10">
                        <p class="text-muted">لا توجد تقارير حديثة</p>
                    </div>
                `;
                return;
            }

            container.innerHTML = reports.map(report => `
                <div class="report-card glass-card">
                    <div class="rc-header">
                        <div class="rc-target">📋 ${report.target || 'Unknown'}</div>
                    </div>
                    <div class="rc-meta">
                        <span class="text-muted text-xs">${new Date(report.created).toLocaleDateString('ar-SA')}</span>
                        <a href="#" class="btn-copy-small" onclick="viewReport('${report.id}'); return false;">👁️ عرض</a>
                    </div>
                </div>
            `).join('');
        } catch (error) {
            console.error('[UnifiedDashboard] Error loading reports:', error);
        }
    }

    /**
     * Load Red Team Data
     */
    async loadRedTeamData() {
        console.debug('[UnifiedDashboard] Loading red team data...');

        try {
            const response = await fetch('/api/redteam/campaigns', {
                credentials: 'include'
            });
            const data = await response.json();
            const campaigns = data.campaigns || [];

            // Update KPI stats
            const el = (id) => document.getElementById(id);
            if (el('rt-stat-total')) el('rt-stat-total').textContent = campaigns.length;
            if (el('rt-stat-completed')) el('rt-stat-completed').textContent =
                campaigns.filter(c => c && c.status === 'completed').length || 0;
            if (el('rt-stat-active')) el('rt-stat-active').textContent =
                campaigns.filter(c => c && c.status === 'active').length || 0;

            // Update campaigns grid
            this.renderCampaigns(campaigns);
        } catch (error) {
            console.error('[UnifiedDashboard] Error loading red team data:', error);
        }
    }

    /**
     * Render Campaigns
     */
    renderCampaigns(campaigns) {
        const grid = document.getElementById('campaigns-grid');
        if (!grid) return;

        if (!campaigns || campaigns.length === 0) {
            grid.innerHTML = `
                <div class="glass-card text-center" style="grid-column: 1/-1; padding: 3rem;">
                    <p class="text-muted" style="font-size: 1.2rem;">🎯 لم يتم إنشاء أي حملات بعد.</p>
                    <p class="text-muted">اضغط على "+ حملة جديدة" للبدء.</p>
                </div>
            `;
            return;
        }

        grid.innerHTML = campaigns.map((campaign, idx) => {
            const name = typeof campaign === 'string' ? campaign : (campaign.name || `Campaign #${idx + 1}`);
            const status = typeof campaign === 'object' ? (campaign.status || 'unknown') : 'unknown';
            const statusBadgeClass = this.getStatusBadgeClass(status);
            const statusText = this.getStatusText(status);
            const progressPercent = typeof campaign === 'object' ? (campaign.progress || 0) : 0;

            return `
                <div class="report-card glass-card">
                    <div class="rc-header">
                        <div class="rc-target">🎯 ${name}</div>
                    </div>
                    <div style="margin-bottom: 1rem;">
                        <div style="background: rgba(99,102,241,0.1); height: 6px; border-radius: 3px; overflow: hidden;">
                            <div style="background: linear-gradient(90deg, #6366f1, #8b5cf6); height: 100%; width: ${progressPercent}%; transition: width 0.3s ease;"></div>
                        </div>
                        <span style="font-size: 0.75rem; color: rgba(156,163,175,0.7); margin-top: 0.25rem; display: block;">${progressPercent}%</span>
                    </div>
                    <div class="rc-meta">
                        <span class="badge ${statusBadgeClass}">${statusText}</span>
                        <a href="/redteam/report/${encodeURIComponent(name)}" class="btn-copy-small" style="text-decoration:none;">📄 التقرير</a>
                    </div>
                </div>
            `;
        }).join('');
    }

    /**
     * Load Analytics Data
     */
    async loadAnalyticsData() {
        console.debug('[UnifiedDashboard] Loading analytics data...');

        try {
            const metricsResponse = await fetch('/api/redteam/metrics');
            if (metricsResponse.ok) {
                const metrics = await metricsResponse.json();
                const el = (id) => document.getElementById(id);
                if (el('analytics-scans')) el('analytics-scans').textContent = metrics.total_scans || 0;
                if (el('analytics-success')) el('analytics-success').textContent = (metrics.success_rate || 0) + '%';
                if (el('analytics-avgtime')) el('analytics-avgtime').textContent = this.formatTime(metrics.avg_time || 0);
                if (el('analytics-besttime')) el('analytics-besttime').textContent = metrics.best_time || 'N/A';
            } else {
                // Fallback to mock data
                this.loadFallbackAnalytics();
            }

            // Load top vulnerabilities
            await this.loadTopVulnerabilities();

            // Initialize charts
            setTimeout(() => this.initCharts(), 100);
        } catch (error) {
            console.error('[UnifiedDashboard] Error loading analytics:', error);
            this.loadFallbackAnalytics();
            setTimeout(() => this.initCharts(), 100);
        }
    }

    loadFallbackAnalytics() {
        const el = (id) => document.getElementById(id);
        if (el('analytics-scans')) el('analytics-scans').textContent = '0';
        if (el('analytics-success')) el('analytics-success').textContent = '0%';
        if (el('analytics-avgtime')) el('analytics-avgtime').textContent = 'N/A';
        if (el('analytics-besttime')) el('analytics-besttime').textContent = 'N/A';
    }

    /**
     * Load Top Vulnerabilities
     */
    async loadTopVulnerabilities() {
        const container = document.getElementById('top-vulns');
        if (!container) return;

        try {
            const response = await fetch('/api/redteam/results?limit=5');
            if (!response.ok) {
                container.innerHTML = `
                    <div class="empty-state text-center py-5">
                        <p class="text-muted">لا توجد نتائج متاحة</p>
                    </div>
                `;
                return;
            }
            const data = await response.json();
            const findings = data.findings || [];

            if (!findings || findings.length === 0) {
                container.innerHTML = `
                    <div class="empty-state text-center py-5">
                        <p class="text-muted">لا توجد نتائج متاحة</p>
                    </div>
                `;
                return;
            }

            // Group by type and count
            const vulnCounts = {};
            findings.forEach(f => {
                const type = f.type || 'Unknown';
                vulnCounts[type] = (vulnCounts[type] || 0) + 1;
            });

            const sorted = Object.entries(vulnCounts)
                .sort(([, a], [, b]) => b - a)
                .slice(0, 5);

            container.innerHTML = sorted.map(([type, count]) => {
                const severity = this.estimateSeverity(type);
                const badgeClass = this.getSeverityBadgeClass(severity);
                return `
                    <div class="vuln-item">
                        <span class="vuln-name">${type}</span>
                        <span class="vuln-count badge ${badgeClass}">${count}</span>
                    </div>
                `;
            }).join('');
        } catch (error) {
            console.error('[UnifiedDashboard] Error loading vulnerabilities:', error);
            container.innerHTML = `
                <div class="empty-state text-center py-5">
                    <p class="text-muted">لا توجد نتائج متاحة</p>
                </div>
            `;
        }
    }

    /**
     * Initialize Charts
     */
    initCharts() {
        if (typeof Chart === 'undefined') return;

        // Severity Chart
        const severityCtx = document.getElementById('severity-chart');
        if (severityCtx && !severityCtx.chart) {
            severityCtx.chart = new Chart(severityCtx, {
                type: 'doughnut',
                data: {
                    labels: ['حرجة', 'عالية', 'متوسطة', 'منخفضة'],
                    datasets: [{
                        data: [12, 28, 45, 18],
                        backgroundColor: [
                            'rgba(239, 68, 68, 0.7)',
                            'rgba(249, 115, 22, 0.7)',
                            'rgba(234, 179, 8, 0.7)',
                            'rgba(34, 197, 94, 0.7)'
                        ],
                        borderColor: [
                            'rgba(239, 68, 68, 1)',
                            'rgba(249, 115, 22, 1)',
                            'rgba(234, 179, 8, 1)',
                            'rgba(34, 197, 94, 1)'
                        ],
                        borderWidth: 2
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: true,
                    plugins: {
                        legend: {
                            position: 'bottom',
                            labels: {
                                color: 'rgba(209, 213, 219, 0.9)',
                                padding: 15,
                                font: { size: 12 }
                            }
                        }
                    }
                }
            });
        }

        // Trend Chart
        const trendCtx = document.getElementById('trend-chart');
        if (trendCtx && !trendCtx.chart) {
            trendCtx.chart = new Chart(trendCtx, {
                type: 'line',
                data: {
                    labels: ['الأسبوع 1', 'الأسبوع 2', 'الأسبوع 3', 'الأسبوع 4'],
                    datasets: [{
                        label: 'عدد الثغرات',
                        data: [45, 38, 52, 41],
                        borderColor: 'rgba(99, 102, 241, 1)',
                        backgroundColor: 'rgba(99, 102, 241, 0.1)',
                        borderWidth: 2,
                        tension: 0.4,
                        fill: true,
                        pointRadius: 5,
                        pointBackgroundColor: 'rgba(99, 102, 241, 1)',
                        pointBorderColor: '#fff',
                        pointBorderWidth: 2
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: true,
                    plugins: {
                        legend: {
                            labels: {
                                color: 'rgba(209, 213, 219, 0.9)',
                                font: { size: 12 }
                            }
                        }
                    },
                    scales: {
                        y: {
                            ticks: { color: 'rgba(156, 163, 175, 0.7)' },
                            grid: { color: 'rgba(99, 102, 241, 0.1)' }
                        },
                        x: {
                            ticks: { color: 'rgba(156, 163, 175, 0.7)' },
                            grid: { color: 'rgba(99, 102, 241, 0.1)' }
                        }
                    }
                }
            });
        }
    }

    /**
     * Create Campaign
     */
    async createCampaign(e) {
        e.preventDefault();
        console.debug('[UnifiedDashboard] Creating campaign...');

        const name = document.getElementById('camp-name').value.trim();
        const target = document.getElementById('camp-target').value.trim();
        const campType = document.getElementById('camp-type').value;
        const notes = document.getElementById('camp-notes').value.trim();

        if (!name || !target) {
            showToast('يرجى ملء اسم الحملة والهدف', 'error');
            return;
        }

        try {
            const response = await secureFetch('/api/redteam/campaigns', {
                method: 'POST',
                body: JSON.stringify({ name, target, type: campType, notes }),
            });

            if (!response.ok) {
                const error = await response.json().catch(() => ({}));
                throw new Error(error.detail || 'Unknown error');
            }

            // Clear form and reload
            document.getElementById('campaign-form').reset();
            document.getElementById('campaign-overlay').classList.add('hidden');
            showToast('✅ تم إنشاء الحملة بنجاح!', 'success');
            this.loadRedTeamData();
        } catch (error) {
            console.error('[UnifiedDashboard] Error creating campaign:', error);
            showToast('❌ فشل: ' + error.message, 'error');
        }
    }

    /**
     * Poll scan status
     */
    pollScanStatus(sessionId) {
        if (!this.logManager) this.logManager = new LogManager('scan-logs');

        const statusBadge = document.getElementById('scan-status-badge');
        const progressFill = document.getElementById('scan-progress-fill');
        const progressText = document.getElementById('scan-progress-text');
        const phaseLabel = document.getElementById('scan-phase-label');
        const lastActionLabel = document.getElementById('scan-last-action');
        const packIdLabel = document.getElementById('scan-pack-id');
        const failureContainer = document.getElementById('scan-failure-container');
        const failureReasonEl = document.getElementById('scan-failure-reason');

        let packPollingInterval = null;
        let knownPackId = null;
        let errorCount = 0;
        const MAX_ERRORS = 5;

        const poll = setInterval(async () => {
            try {
                const res = await secureFetch(`/api/scan/${sessionId}`);
                if (!res.ok) {
                    errorCount++;
                    if (errorCount >= MAX_ERRORS) {
                        clearInterval(poll);
                        if (packPollingInterval) clearInterval(packPollingInterval);
                        this.uiState = UI_STATE.FAILED;
                        if (statusBadge) statusBadge.textContent = "❌ خطأ في الاتصال";
                        this.resetScanButton();
                        showToast("فشل الاتصال بالخادم بشكل متكرر. تم إيقاف التتبع.", "error");
                    }
                    return;
                }

                errorCount = 0;
                const data = await res.json();

                // UI Reset: Hide failure container if scan is starting or running
                if (data.state === 'running' || data.state === 'starting') {
                    if (failureContainer) failureContainer.style.display = 'none';
                }

                // Update UI State based on backend state
                if (data.state === 'running') {
                    this.uiState = UI_STATE.RUNNING;
                } else if (data.state === 'finished') {
                    this.uiState = UI_STATE.FINISHED;
                } else if (data.state === 'error') {
                    this.uiState = UI_STATE.FAILED;
                }

                // Persist current state
                this.persistActiveScan({
                    sessionId: sessionId,
                    packId: data.pack_name,
                    state: this.uiState,
                    target: data.target || (document.getElementById('target-input')?.value)
                });

                // Update Status Badge
                if (statusBadge) {
                    statusBadge.className = `badge ${this.getStatusBadgeClass(data.state === 'finished' ? 'completed' : (data.state === 'error' ? 'failed' : 'active'))}`;
                    statusBadge.textContent = this.getStatusText(data.state === 'finished' ? 'completed' : (data.state === 'error' ? 'failed' : 'active'));
                }

                // Discover pack_name
                if (data.pack_name && !knownPackId) {
                    knownPackId = data.pack_name;
                    if (packIdLabel) packIdLabel.textContent = knownPackId;
                    console.info('%c[DIAG] UI_PACK_DISCOVERED', 'color: #10b981; font-weight: bold;', knownPackId);
                }

                // Render actions (Strict Gate)
                this.renderFinishedScanActions(data);

                // Start Pack Polling if ready
                if (knownPackId && !packPollingInterval && (data.state === 'running')) {
                    packPollingInterval = setInterval(async () => {
                        await this.updatePackRealTimeState(knownPackId);
                    }, 2000);
                }

                // --- Dedicated Log Polling (Incremental) ---
                if (this.uiState === UI_STATE.RUNNING || this.uiState === UI_STATE.RESTORED) {
                    try {
                        const logRes = await secureFetch(`/api/scan/${sessionId}/logs?offset=${this.lastLogOffset}`);
                        if (logRes.ok) {
                            const logData = await logRes.json();
                            if (logData.reset_required) {
                                this.lastLogOffset = 0;
                                console.warn("[UnifiedDashboard] Log offset reset required");
                            }

                            if (Array.isArray(logData.logs) && logData.logs.length > 0) {
                                this.logManager.setMode('append');
                                this.logManager.update(logData.logs, logData.reset_required);
                                this.lastLogOffset = logData.next_offset;
                            }
                        }
                    } catch (le) {
                        console.error("Log polling error:", le);
                    }
                }

                // Finalize if finished
                if (data.state === 'finished' || data.state === 'error') {
                    clearInterval(poll);
                    this.resetScanButton();

                    if (data.state === 'finished') {
                        if (progressFill) progressFill.style.width = '100%';
                        if (progressText) progressText.textContent = '100%';
                        if (phaseLabel) phaseLabel.textContent = '✅ اكتمل الفحص';
                        showToast("✅ اكتمل الفحص بنجاح!", "success");
                    } else {
                        if (phaseLabel) phaseLabel.textContent = '❌ فشل الفحص';

                        // Surface Failure Reason or Safe Summary
                        let failureMsg = data.failure_reason || data.error || data.termination_reason || "";
                        // If analysis_text exists and contains a safe/inconclusive summary, show it
                        if (data.analysis_text && data.analysis_text.trim().length > 0) {
                            failureMsg = data.analysis_text;
                        }
                        if (!failureMsg || failureMsg.trim().length === 0) {
                            failureMsg = "لم يتم العثور على ثغرات. النتيجة: آمنة أو غير حاسمة.";
                        }
                        if (failureContainer && failureReasonEl) {
                            failureReasonEl.textContent = failureMsg;
                            failureContainer.style.display = 'block';
                        }

                        showToast("❌ فشل الفحص", "error");
                    }

                    // Final update of pack state if possible
                    if (knownPackId) {
                        await this.updatePackRealTimeState(knownPackId);
                    }

                    setTimeout(() => {
                        if (packPollingInterval) clearInterval(packPollingInterval);
                    }, 5000);

                    this.loadSecurityData();
                }
            } catch (e) {
                console.error("Session polling error:", e);
            }
        }, 4000);
    }

    async updatePackRealTimeState(packId) {
        try {
            const res = await secureFetch(`/api/pack/status?pack_id=${packId}`);
            if (!res.ok) return;
            const state = await res.json();

            const progressFill = document.getElementById('scan-progress-fill');
            const progressText = document.getElementById('scan-progress-text');
            const phaseLabel = document.getElementById('scan-phase-label');
            const lastActionLabel = document.getElementById('scan-last-action');

            if (state.rt_phase) {
                const percent = this.getProgressForPhase(state.rt_phase, state.status);
                if (progressFill) progressFill.style.width = `${percent}%`;
                if (progressText) progressText.textContent = `${percent}%`;
            }

            if (phaseLabel && state.rt_phase) {
                phaseLabel.textContent = `${state.rt_phase}: ${state.rt_label || ''}`;
            }
            if (lastActionLabel && state.last_action) {
                lastActionLabel.textContent = state.last_action;
            }

            // Update logs in Tail-Replace mode
            await this.updatePackLastEvents(packId);
        } catch (e) { }
    }

    async updatePackLastEvents(packId) {
        try {
            const res = await secureFetch(`/api/pack/last-events?pack_id=${packId}&n=100`);
            if (!res.ok) return;

            const data = await res.json();
            if (Array.isArray(data.events) && data.events.length > 0) {
                if (this.logManager) {
                    this.logManager.update(data.events);
                }
            }
        } catch (e) {
            console.debug('[UnifiedDashboard] last-events fetch skipped:', e);
        }
    }

    resetScanButton() {
        const startScanBtn = document.getElementById('start-scan-btn');
        if (startScanBtn) {
            startScanBtn.disabled = false;
            startScanBtn.textContent = "🚀 إرسال للمحلل الذكي";
        }
    }

    getProgressForPhase(phase, status) {
        if (status === 'FINISHED') return 100;
        const map = { 'RT0': 15, 'RT1': 35, 'RT2': 55, 'RT3': 75, 'RT4': 90, 'RT5': 100 };
        return map[phase] || 5;
    }

    // ── Utility Methods ──

    getStatusBadgeClass(status) {
        switch (status) {
            case 'completed': return 'success';
            case 'active': return 'primary';
            case 'failed': return 'critical';
            case 'pending': return 'member';
            default: return 'member';
        }
    }

    getStatusText(status) {
        switch (status) {
            case 'completed': return '✅ مكتمل';
            case 'active': return '⏳ نشط';
            case 'failed': return '❌ فشل';
            case 'pending': return '📋 معلق';
            default: return status;
        }
    }

    getSeverityBadgeClass(severity) {
        switch (severity) {
            case 'critical': return 'critical';
            case 'high': return 'high';
            case 'medium': return 'medium';
            default: return 'member';
        }
    }

    estimateSeverity(type) {
        const critical = ['sqli', 'rce', 'lfi', 'injection'];
        const high = ['xss', 'csrf', 'auth'];
        const lower = type.toLowerCase();
        if (critical.some(c => lower.includes(c))) return 'critical';
        if (high.some(h => lower.includes(h))) return 'high';
        return 'medium';
    }

    formatTime(ms) {
        if (ms < 1000) return ms + 'ms';
        const seconds = Math.floor(ms / 1000);
        if (seconds < 60) return seconds + 's';
        const minutes = Math.floor(seconds / 60);
        if (minutes < 60) return minutes + 'm ' + (seconds % 60) + 's';
        const hours = Math.floor(minutes / 60);
        return hours + 'h ' + (minutes % 60) + 'm';
    }

    /**
     * Single Scan Mode (Serialization) Logic
     */
    async initSingleScanMode() {
        const toggle = document.getElementById('single-scan-mode-toggle');
        const container = document.getElementById('single-scan-policy-container');
        const icon = document.getElementById('policy-status-icon');
        
        if (!toggle) return;

        try {
            // 1. Fetch current status
            const res = await secureFetch('/api/admin/settings');
            if (res.ok) {
                const settings = await res.json();
                toggle.checked = settings.single_scan_mode;
                this.updatePolicyUI(settings.single_scan_mode);
            }
        } catch (e) {
            console.warn("Failed to fetch admin settings:", e);
        }

        // 2. Event Listener
        toggle.addEventListener('change', async () => {
            const enabled = toggle.checked;
            try {
                const res = await secureFetch('/api/admin/settings/single-scan', {
                    method: 'POST',
                    body: JSON.stringify({ enabled })
                });
                if (res.ok) {
                    const data = await res.json();
                    showToast(data.message, "success");
                    this.updatePolicyUI(enabled);
                } else {
                    toggle.checked = !enabled; // Revert
                    showToast("فشل تحديث الإعدادات", "error");
                }
            } catch (e) {
                toggle.checked = !enabled;
                showToast("خطأ في الاتصال", "error");
            }
        });
    }

    updatePolicyUI(enabled) {
        const container = document.getElementById('single-scan-policy-container');
        const icon = document.getElementById('policy-status-icon');
        if (container) container.classList.toggle('active', enabled);
        if (icon) icon.textContent = enabled ? '🔒' : '🔓';
    }

    updateScanButtonStability(hasActiveScans) {
        const toggle = document.getElementById('single-scan-mode-toggle');
        const startBtn = document.getElementById('start-scan-btn');
        
        if (!startBtn) return;
        
        // Only proactively disable if Single Scan Mode is ON and there are active scans
        if (toggle && toggle.checked && hasActiveScans && this.uiState === UI_STATE.IDLE) {
            startBtn.disabled = true;
            startBtn.classList.add('btn-disabled-serialized');
            startBtn.title = "يوجد فحص نشط حالياً (وضع الفحص التسلسلي مفعّل)";
            startBtn.innerHTML = "⏳ بانتظار الجلسة الحالية...";
        } else if (this.uiState === UI_STATE.IDLE) {
            startBtn.disabled = false;
            startBtn.classList.remove('btn-disabled-serialized');
            startBtn.title = "";
            startBtn.innerHTML = "بدء التحليل";
        }
    }
}

// ── Helper Functions (Global) ──

/**
 * Normalize target URL for display
 */
function normalizeTargetUI(raw) {
    let t = raw.trim().toLowerCase();
    if (t.includes("://")) t = t.split("://")[1];
    t = t.split(/[/?#]/)[0];
    return t.replace(/[./]+$/, "");
}

/**
 * Global function to view report
 */
function viewReport(reportId) {
    window.location.href = `/reports/${reportId}`;
}

/**
 * Global function to load campaigns (called from onclick in HTML)
 */
function loadCampaigns() {
    if (window.unifiedDashboard) {
        window.unifiedDashboard.loadRedTeamData();
    }
}

// Initialize on DOM ready
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
        window.unifiedDashboard = new UnifiedDashboard();
    });
} else {
    window.unifiedDashboard = new UnifiedDashboard();
}
