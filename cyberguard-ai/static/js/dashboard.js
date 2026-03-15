/**
 * CyberGuard-AI Dashboard JavaScript
 * Handles real-time metrics, charts, report listing, and filtering
 */

class DashboardManager {
    constructor() {
        this.chartInstances = {};
        this.currentReports = [];
        this.autoRefreshInterval = null;
        this.init();
    }

    init() {
        this.setupEventListeners();
        this.loadMetrics();
        this.loadReports();
        this.startAutoRefresh();
    }

    setupEventListeners() {
        // Search and Filter
        document.getElementById('search-reports')?.addEventListener('input', () => this.filterReports());
        document.getElementById('filter-severity')?.addEventListener('change', () => this.filterReports());

        // Report Modal
        document.getElementById('report-modal')?.addEventListener('click', (e) => {
            if (e.target.id === 'report-modal' || e.target.classList.contains('close-btn')) {
                this.closeModal();
            }
        });
        document.getElementById('modal-close-btn')?.addEventListener('click', () => this.closeModal());
        document.getElementById('modal-export-btn')?.addEventListener('click', () => this.exportCurrentReport());
    }

    async loadMetrics() {
        try {
            const response = await fetch('/api/dashboard/summary');
            const data = await response.json();

            if (data.status === 'success') {
                const summary = data.data;
                
                // Update KPI cards
                this.updateKPICards(summary.severity_summary);
                
                // Initialize charts
                this.initCharts(summary);
            }
        } catch (error) {
            console.error('Failed to load metrics:', error);
        }
    }

    updateKPICards(severity) {
        const cards = {
            'stat-critical': severity.critical || 0,
            'stat-high': severity.high || 0,
            'stat-medium': severity.medium || 0,
            'stat-accuracy': ((severity.accuracy || 92) + '%')
        };

        for (const [id, value] of Object.entries(cards)) {
            const element = document.getElementById(id);
            if (element) {
                element.textContent = value;
                element.classList.add('animate-pulse');
                setTimeout(() => element.classList.remove('animate-pulse'), 500);
            }
        }
    }

    initCharts(summary) {
        const severity = summary.severity_summary;

        // Severity Distribution Chart
        this.createSeverityChart(severity);

        // False Positive Chart
        this.createFPChart(summary.fp_stats);
    }

    createSeverityChart(severity) {
        const ctx = document.getElementById('severityChart')?.getContext('2d');
        if (!ctx) return;

        if (this.chartInstances.severity) {
            this.chartInstances.severity.destroy();
        }

        this.chartInstances.severity = new Chart(ctx, {
            type: 'bar',
            data: {
                labels: ['حرجة', 'عالية', 'متوسطة', 'منخفضة', 'معلومات'],
                datasets: [{
                    label: 'عدد النتائج',
                    data: [
                        severity.critical || 0,
                        severity.high || 0,
                        severity.medium || 0,
                        severity.low || 0,
                        severity.info || 0
                    ],
                    backgroundColor: [
                        '#ff0000',
                        '#ff6600',
                        '#ffcc00',
                        '#00cc00',
                        '#0099ff'
                    ],
                    borderColor: '#333',
                    borderWidth: 1
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: true,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        ticks: { color: '#999' }
                    },
                    x: {
                        ticks: { color: '#999' }
                    }
                }
            }
        });
    }

    createFPChart(fpStats) {
        const ctx = document.getElementById('fpChart')?.getContext('2d');
        if (!ctx) return;

        if (this.chartInstances.fp) {
            this.chartInstances.fp.destroy();
        }

        const fpRatio = fpStats?.fp_ratio || 0;
        const accuracy = fpStats?.accuracy || 100;

        this.chartInstances.fp = new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: ['نتائج صحيحة', 'إيجابيات كاذبة'],
                datasets: [{
                    data: [accuracy, fpRatio],
                    backgroundColor: ['#00cc00', '#ff6600'],
                    borderColor: '#333',
                    borderWidth: 2
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: true,
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: { color: '#999' }
                    }
                }
            }
        });
    }

    async loadReports() {
        try {
            const response = await fetch('/api/reports/list?limit=20&offset=0');
            const data = await response.json();

            if (data.status === 'success') {
                this.currentReports = data.data.reports;
                this.renderReports(this.currentReports);
            }
        } catch (error) {
            console.error('Failed to load reports:', error);
        }
    }

    renderReports(reports) {
        const container = document.getElementById('reports-list');
        if (!container) return;

        if (reports.length === 0) {
            container.innerHTML = `
                <div class="empty-state text-center py-10">
                    <p class="text-muted">لا توجد تقارير متاحة</p>
                </div>
            `;
            return;
        }

        container.innerHTML = reports.map(report => `
            <div class="report-card glass-card cursor-pointer" onclick="dashboardManager.viewReport('${report.id}')">
                <div class="flex justify-between items-start mb-2">
                    <h4>${report.target}</h4>
                    <span class="badge">${report.summary?.total_findings || 0} نتائج</span>
                </div>
                <p class="text-xs text-muted mb-2">${new Date(report.created).toLocaleString('ar-SA')}</p>
                <div class="severity-badges">
                    ${this.getSeverityBadges(report.summary)}
                </div>
            </div>
        `).join('');
    }

    getSeverityBadges(summary) {
        const badges = [];
        if (summary?.by_severity?.critical) badges.push(`<span class="badge critical">🔴 ${summary.by_severity.critical}</span>`);
        if (summary?.by_severity?.high) badges.push(`<span class="badge high">🟠 ${summary.by_severity.high}</span>`);
        if (summary?.by_severity?.medium) badges.push(`<span class="badge medium">🟡 ${summary.by_severity.medium}</span>`);
        return badges.join('');
    }

    filterReports() {
        const searchText = document.getElementById('search-reports')?.value.toLowerCase() || '';
        const severity = document.getElementById('filter-severity')?.value || '';

        const filtered = this.currentReports.filter(report => {
            const matchesSearch = report.target.toLowerCase().includes(searchText);
            const matchesSeverity = !severity || report.summary?.by_severity?.[severity];
            return matchesSearch && matchesSeverity;
        });

        this.renderReports(filtered);
    }

    async viewReport(reportId) {
        try {
            const response = await fetch(`/api/reports/${reportId}`);
            const data = await response.json();

            if (data.status === 'success') {
                this.currentReportData = data.data;
                this.showReportModal(data.data);
            }
        } catch (error) {
            console.error('Failed to load report:', error);
        }
    }

    showReportModal(report) {
        const modal = document.getElementById('report-modal');
        const body = document.getElementById('modal-body');

        if (!body) return;

        const findings = report.findings_enhanced || report.findings || [];
        const summary = report.summary || {};

        body.innerHTML = `
            <div class="report-details">
                <div class="mb-4">
                    <h3>${report.target}</h3>
                    <p class="text-xs text-muted">${new Date(report.created).toLocaleString('ar-SA')}</p>
                </div>

                <div class="summary-stats mb-6">
                    <div class="stat-item">
                        <span class="label">إجمالي النتائج</span>
                        <span class="value">${summary.total_findings || 0}</span>
                    </div>
                    <div class="stat-item">
                        <span class="label">نتائج حرجة</span>
                        <span class="value critical">${summary.by_severity?.critical || 0}</span>
                    </div>
                    <div class="stat-item">
                        <span class="label">إيجابيات كاذبة</span>
                        <span class="value">${summary.likely_fps_count || 0}</span>
                    </div>
                </div>

                <div class="findings-list">
                    <h4>قائمة النتائج</h4>
                    ${this.renderFindings(findings)}
                </div>
            </div>
        `;

        modal?.classList.remove('hidden');
    }

    renderFindings(findings) {
        if (!findings || findings.length === 0) {
            return '<p class="text-muted">لا توجد نتائج</p>';
        }

        return findings.slice(0, 10).map((finding, idx) => `
            <div class="finding-item mb-2 p-2 border-l-4 border-${this.getSeverityColor(finding.severity)}">
                <div class="flex justify-between">
                    <strong>${finding.title || 'Finding ' + (idx + 1)}</strong>
                    <span class="badge ${finding.severity}">${finding.severity}</span>
                </div>
                <p class="text-xs text-muted">${finding.description || 'No description'}</p>
                ${finding.post_filter ? `
                    <div class="text-xs mt-1">
                        <span class="badge ${finding.post_filter.likely_false_positive ? 'warning' : 'success'}">
                            ${finding.post_filter.likely_false_positive ? '⚠️ Likely FP' : '✅ Likely TP'}
                        </span>
                    </div>
                ` : ''}
            </div>
        `).join('');
    }

    getSeverityColor(severity) {
        const colors = {
            'critical': 'red-500',
            'high': 'orange-500',
            'medium': 'yellow-500',
            'low': 'green-500',
            'info': 'blue-500'
        };
        return colors[severity] || 'gray-500';
    }

    closeModal() {
        document.getElementById('report-modal')?.classList.add('hidden');
    }

    exportCurrentReport() {
        if (!this.currentReportData) return;

        const json = JSON.stringify(this.currentReportData, null, 2);
        const blob = new Blob([json], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `report-${this.currentReportData.id || Date.now()}.json`;
        a.click();
        URL.revokeObjectURL(url);
    }

    startAutoRefresh() {
        // Refresh metrics every 30 seconds
        this.autoRefreshInterval = setInterval(() => {
            this.loadMetrics();
            this.loadReports();
        }, 30000);
    }

    destroy() {
        if (this.autoRefreshInterval) {
            clearInterval(this.autoRefreshInterval);
        }
    }
}

// Initialize on DOM ready
document.addEventListener('DOMContentLoaded', () => {
    window.dashboardManager = new DashboardManager();
});

// Cleanup on page unload
window.addEventListener('beforeunload', () => {
    if (window.dashboardManager) {
        window.dashboardManager.destroy();
    }
});
