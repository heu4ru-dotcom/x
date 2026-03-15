/**
 * analytics.js — Logic for the CyberGuard-AI analytics home page.
 * CSP-Clean: No inline JS. Uses secureFetch() from layout.js.
 * Includes Chart.js integration for severity distribution and trends.
 */
document.addEventListener('DOMContentLoaded', function () {
    loadAnalyticsSummary();
    loadSystemHealth();
});

// ─── Analytics Summary ───

var severityChart = null;
var trendChart = null;

async function loadAnalyticsSummary() {
    try {
        var res = await secureFetch('/api/analytics/summary');
        if (!res.ok) throw new Error('HTTP ' + res.status);
        var data = await res.json();
        var t = data.totals || {};
        var sev = t.severity_counts || {};

        // KPI Cards
        setText('kpi-scans', t.reports || 0);
        setText('kpi-accuracy', (t.accuracy_percent || 0).toFixed(1) + '%');
        setText('kpi-critical', sev.CRITICAL || 0);
        setText('kpi-high', sev.HIGH || 0);
        setText('kpi-medium', sev.MEDIUM || 0);

        // Severity Distribution Chart
        buildSeverityChart(sev);

        // Vulnerability Trends Chart
        buildTrendChart(data.per_report || []);

        // Top Vulnerabilities
        buildTopVulns(sev);

        // Reports Table
        buildReportsTable(data.per_report || []);

    } catch (e) {
        console.error('Analytics load error:', e);
        setText('kpi-accuracy', '⚠️');
    }
}

// ─── Charts ───

function buildSeverityChart(sev) {
    var ctx = document.getElementById('severity-chart');
    if (!ctx) return;

    var labels = ['حرجة', 'عالية', 'متوسطة', 'منخفضة', 'معلومات'];
    var values = [sev.CRITICAL || 0, sev.HIGH || 0, sev.MEDIUM || 0, sev.LOW || 0, sev.INFO || 0];
    var colors = [
        'rgba(239, 68, 68, 0.8)',
        'rgba(249, 115, 22, 0.8)',
        'rgba(234, 179, 8, 0.8)',
        'rgba(34, 197, 94, 0.8)',
        'rgba(99, 102, 241, 0.8)'
    ];

    // Build legend
    var legendEl = document.getElementById('severity-legend');
    if (legendEl) {
        legendEl.innerHTML = labels.map(function (label, i) {
            return '<span style="display:inline-flex;align-items:center;gap:4px;font-size:0.8rem;">' +
                '<span style="width:12px;height:12px;border-radius:2px;background:' + colors[i] + ';display:inline-block;"></span>' +
                label + '</span>';
        }).join('');
    }

    if (severityChart) severityChart.destroy();
    severityChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: labels,
            datasets: [{
                data: values,
                backgroundColor: colors,
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            plugins: {
                legend: { display: false }
            }
        }
    });
}

function buildTrendChart(reports) {
    var ctx = document.getElementById('trend-chart');
    if (!ctx) return;

    // Group reports by date (last 10 reports)
    var recent = reports.slice(-10);
    var labels = recent.map(function (r) {
        if (!r.timestamp) return '—';
        var d = new Date(r.timestamp);
        return d.toLocaleDateString('ar-SA', { month: 'short', day: 'numeric' });
    });
    var values = recent.map(function (r) { return r.findings_count || 0; });

    if (trendChart) trendChart.destroy();
    trendChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [{
                label: 'عدد الثغرات',
                data: values,
                borderColor: 'rgba(99, 102, 241, 1)',
                backgroundColor: 'rgba(99, 102, 241, 0.1)',
                tension: 0.4,
                fill: true,
                pointRadius: 4,
                pointBackgroundColor: 'rgba(99, 102, 241, 1)'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            plugins: { legend: { display: true, position: 'top' } },
            scales: {
                y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.05)' } },
                x: { grid: { color: 'rgba(255,255,255,0.05)' } }
            }
        }
    });
}

function buildTopVulns(sev) {
    var container = document.getElementById('top-vulns');
    if (!container) return;

    var items = [
        { name: 'Critical Findings', count: sev.CRITICAL || 0, cls: 'critical' },
        { name: 'High Findings', count: sev.HIGH || 0, cls: 'high' },
        { name: 'Medium Findings', count: sev.MEDIUM || 0, cls: 'medium' },
        { name: 'Low Findings', count: sev.LOW || 0, cls: 'low' }
    ];

    container.innerHTML = items.map(function (item) {
        return '<div style="display:flex;justify-content:space-between;align-items:center;padding:0.6rem 0;border-bottom:1px solid rgba(255,255,255,0.06);">' +
            '<span>' + item.name + '</span>' +
            '<span class="badge ' + item.cls + '">' + item.count + '</span>' +
            '</div>';
    }).join('');
}

// ─── Reports Table ───

function buildReportsTable(reports) {
    var tbody = document.getElementById('reports-tbody');
    if (!tbody) return;

    if (reports.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted" style="padding:2rem;">لا توجد تقارير بعد.</td></tr>';
        return;
    }

    tbody.innerHTML = reports.map(function (r) {
        var date = r.timestamp ? new Date(r.timestamp).toLocaleDateString('ar-SA') : '—';
        var riskClass = (r.risk_level || '').toLowerCase();
        var accuracy = (r.accuracy_percent || 0).toFixed(1) + '%';
        var packEnc = encodeURIComponent(r.pack_name);

        return '<tr>' +
            '<td style="padding:0.75rem;font-family:monospace;font-size:0.85rem;">' + escapeHtml(r.pack_name) + '</td>' +
            '<td style="padding:0.75rem;">' + escapeHtml(r.target || '—') + '</td>' +
            '<td style="padding:0.75rem;">' + date + '</td>' +
            '<td style="padding:0.75rem;"><span class="badge ' + riskClass + '">' + escapeHtml(r.risk_level || '—') + '</span></td>' +
            '<td style="padding:0.75rem;">' + accuracy + '</td>' +
            '<td style="padding:0.75rem;text-align:center;">' +
            '<a href="/reports/' + packEnc + '/" class="btn-copy-small" style="text-decoration:none;margin-left:0.5rem;">📄 التقرير</a>' +
            '<a href="/reports/' + packEnc + '/pdf/" class="btn-copy-small" style="text-decoration:none;">📥 PDF</a>' +
            '</td>' +
            '</tr>';
    }).join('');
}

// ─── System Health ───

async function loadSystemHealth() {
    try {
        var res = await secureFetch('/api/health');
        if (!res.ok) throw new Error('HTTP ' + res.status);
        var h = await res.json();

        setText('health-status', h.status === 'healthy' ? '✅ سليم' : '⚠️ ' + (h.status || 'غير معروف'));
        setText('health-uptime', h.uptime || '—');
        setText('health-version', h.version || '—');
        setText('health-db', h.database || h.db_status || '—');
    } catch (e) {
        console.error('Health load error:', e);
        setText('health-status', '⚠️ غير متاح');
    }
}

// ─── Utilities ───

function setText(id, val) {
    var el = document.getElementById(id);
    if (el) el.textContent = val;
}

function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
