/**
 * Red Team Control Panel - Priority 1-10 Enhancements
 * Manages UI updates for Red Team metrics, results filtering, and advanced reporting
 * 
 * Sessions 120-130: Enhanced Red Team Dashboard
 */

class RedTeamController {
    constructor() {
        this.sessionId = null;
        this.packId = null;
        this.updateInterval = 2000; // Poll every 2 seconds
        this.metricsPoller = null;
        this.resultsCache = {};
        this.isMonitoring = false;
    }

    /**
     * Initialize Red Team monitoring for a specific session
     */
    init(sessionId, packId) {
        this.sessionId = sessionId;
        this.packId = packId;
        
        if (packId) {
            this.startMetricsPolling();
        }
    }

    /**
     * Priority 1: Continuously poll and update phase metrics
     */
    startMetricsPolling() {
        if (this.metricsPoller) clearInterval(this.metricsPoller);
        
        this.metricsPoller = setInterval(async () => {
            try {
                const response = await fetch(`/api/redteam/phase-metrics/${this.sessionId}`);
                if (!response.ok) return;
                
                const data = await response.json();
                this.updatePhaseMetrics(data);
                
                // Show metrics container if data exists
                const container = document.getElementById('redteam-metrics-container');
                if (container && data.phases) {
                    container.classList.remove('hidden');
                }
            } catch (error) {
                console.debug('Phase metrics polling error:', error);
            }
        }, this.updateInterval);
    }

    /**
     * Priority 1: Update displayed phase metrics
     */
    updatePhaseMetrics(data) {
        if (!data.phases) return;

        // Update individual metrics
        const metrics = {
            'RT0': data.phases.RT0,
            'RT1': data.phases.RT1,
            'RT2': data.phases.RT2,
            'RT3': data.phases.RT3,
            'RT4': data.phases.RT4,
            'RT5': data.phases.RT5
        };

        // RT0: Discovery
        this._updateElement('rt0-urls', metrics.RT0?.candidates || 0);
        
        // RT1: Reconnaissance
        this._updateElement('rt1-endpoints', metrics.RT1?.endpoints || 0);
        
        // RT2: Enumeration
        this._updateElement('rt2-forms', metrics.RT2?.forms_found || 0);
        
        // RT3: Exploitation (SQLMap)
        this._updateElement('rt3-candidates', metrics.RT3?.candidates_selected || 0);
        this._updateElement('rt3-tests', metrics.RT3?.sqlmap_tests || 0);
        
        // RT4: Post-Exploitation
        this._updateElement('rt4-tests', metrics.RT4?.auth_tests || 0);
        
        // RT5: Verification
        this._updateElement('rt5-vulns', metrics.RT5?.vulns_confirmed || 0);

        // Update phase visual indicators
        this.updatePhaseVisuals(metrics);
    }

    /**
     * Priority 1: Update visual phase indicators (colors, status badges)
     */
    updatePhaseVisuals(metrics) {
        const phaseElements = document.querySelectorAll('.phase-step');
        
        phaseElements.forEach(elem => {
            const phaseKey = elem.getAttribute('data-phase');
            const phaseData = metrics[phaseKey];
            
            if (!phaseData) return;

            const statusEl = elem.querySelector('.phase-status');
            const iconEl = elem.querySelector('.phase-icon');
            
            // Update status text
            if (statusEl) {
                statusEl.textContent = phaseData.status || 'Pending';
                
                // Update visual indicator
                elem.classList.remove('pending', 'running', 'completed', 'error');
                elem.classList.add(phaseData.status?.toLowerCase() || 'pending');
            }

            // Add metric badge if available
            const metricValue = this._getMetricForPhase(phaseKey, phaseData);
            if (metricValue > 0 && iconEl) {
                // Add a small metric indicator
                let badge = elem.querySelector('.phase-badge');
                if (!badge) {
                    badge = document.createElement('div');
                    badge.className = 'phase-badge';
                    iconEl.appendChild(badge);
                }
                badge.textContent = metricValue;
                badge.style.display = 'inline-block';
                badge.style.position = 'absolute';
                badge.style.top = '-5px';
                badge.style.right = '-5px';
                badge.style.background = '#ff6b6b';
                badge.style.color = 'white';
                badge.style.borderRadius = '50%';
                badge.style.width = '20px';
                badge.style.height = '20px';
                badge.style.display = 'flex';
                badge.style.alignItems = 'center';
                badge.style.justifyContent = 'center';
                badge.style.fontSize = '10px';
                badge.style.fontWeight = 'bold';
            }
        });
    }

    /**
     * Priority 1: Get metric value for phase
     */
    _getMetricForPhase(phaseKey, phaseData) {
        const metricMap = {
            'RT0': phaseData.candidates || 0,
            'RT1': phaseData.endpoints || 0,
            'RT2': phaseData.forms_found || 0,
            'RT3': phaseData.candidates_selected || 0,
            'RT4': phaseData.auth_tests || 0,
            'RT5': phaseData.vulns_confirmed || 0
        };
        return metricMap[phaseKey] || 0;
    }

    /**
     * Priority 2: Fetch and display advanced Red Team results
     */
    async fetchResults(filterType = 'all', technique = null, severity = null) {
        try {
            const params = new URLSearchParams({
                session_id: this.sessionId,
                filter_type: filterType
            });
            if (technique) params.append('technique', technique);
            if (severity) params.append('severity', severity);

            const response = await fetch(`/api/redteam/results?${params}`);
            if (!response.ok) {
                console.error('Failed to fetch results');
                return null;
            }

            const data = await response.json();
            this.resultsCache = data;
            return data;
        } catch (error) {
            console.error('Error fetching results:', error);
            return null;
        }
    }

    /**
     * Priority 2: Display results in a table/card format
     */
    displayResults(results) {
        if (!results || !results.findings) return;

        const container = document.getElementById('redteam-results-container');
        if (!container) return;

        let html = `
            <div class="results-summary mb-3">
                <div class="results-stats">
                    <span class="stat vulnerable">🔴 Vulnerable: ${results.summary?.vulnerable || 0}</span>
                    <span class="stat potential">🟠 Potential: ${results.summary?.potential || 0}</span>
                    <span class="stat safe">✅ Safe: ${results.summary?.safe || 0}</span>
                </div>
            </div>
            <div class="results-table">
        `;

        results.findings.forEach(finding => {
            const severityColor = {
                'Critical': '#ff6b6b',
                'High': '#ffa500',
                'Medium': '#ffd700',
                'Low': '#90EE90'
            };

            html += `
                <div class="result-card ${finding.status.toLowerCase()}">
                    <div class="result-header">
                        <strong>${finding.type}</strong>
                        <span class="severity-badge" style="background: ${severityColor[finding.severity] || '#999'}">
                            ${finding.severity}
                        </span>
                    </div>
                    <div class="result-meta">
                        <div class="meta-item">
                            <span class="meta-label">URL:</span>
                            <code>${finding.url}</code>
                        </div>
                        <div class="meta-item">
                            <span class="meta-label">Parameter:</span>
                            <code>${finding.parameter || 'N/A'}</code>
                        </div>
                        <div class="meta-item">
                            <span class="meta-label">Technique:</span>
                            <span>${finding.technique}</span>
                        </div>
                    </div>
                    <div class="result-evidence">
                        <p class="text-sm text-muted">${finding.evidence}</p>
                    </div>
                    <div class="result-tags">
                        ${finding.tags?.map(tag => `<span class="tag">${tag}</span>`).join('') || ''}
                    </div>
                </div>
            `;
        });

        html += '</div>';
        container.innerHTML = html;
    }

    /**
     * Priority 3: Fetch and display SQLMap comprehensive report
     */
    async fetchSQLMapReport() {
        try {
            const response = await fetch(`/api/redteam/sqlmap-report/${this.packId}`);
            if (!response.ok) return null;

            const report = await response.json();
            this.displaySQLMapReport(report);
            return report;
        } catch (error) {
            console.error('Failed to fetch SQLMap report:', error);
            return null;
        }
    }

    /**
     * Priority 3: Display SQLMap report in UI
     */
    displaySQLMapReport(report) {
        if (!report) return;

        // Update metrics
        this._updateElement('sqlmap-candidates', report.total_candidates);
        this._updateElement('sqlmap-tests', report.tests_executed);
        this._updateElement('sqlmap-vulns', report.vulnerable_found);
        this._updateElement('sqlmap-techniques', report.statistics?.techniques_count || 'Multiple');
        
        if (report.timeline) {
            const duration = report.timeline.total_minutes?.toFixed(2) || '0';
            this._updateElement('sqlmap-duration', `${duration}m`);
        }

        // Show SQLMap container
        const container = document.getElementById('sqlmap-results-container');
        if (container) {
            container.classList.remove('hidden');
        }
    }

    /**
     * Priority 4: Advanced filtering with search
     */
    async advancedFilter(filterType, searchText) {
        try {
            const params = new URLSearchParams({
                session_id: this.sessionId,
                filter_type: filterType
            });
            if (searchText) params.append('search_text', searchText);

            const response = await fetch(`/api/redteam/results/filter?${params}`);
            if (!response.ok) return null;

            const data = await response.json();
            this.displayResults(data);
            return data;
        } catch (error) {
            console.error('Advanced filter error:', error);
            return null;
        }
    }

    /**
     * Priority 5: Auto-classify findings with tags
     */
    async autoClassifyFindings(findingIds) {
        try {
            const response = await fetch('/api/redteam/tags', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    session_id: this.sessionId,
                    findings_ids: findingIds
                })
            });

            if (!response.ok) return null;
            return await response.json();
        } catch (error) {
            console.error('Auto-classify error:', error);
            return null;
        }
    }

    /**
     * Priority 6: Fetch performance metrics
     */
    async fetchPerformanceMetrics() {
        try {
            const response = await fetch(`/api/redteam/metrics?session_id=${this.sessionId}`);
            if (!response.ok) return null;

            const metrics = await response.json();
            this.displayPerformanceMetrics(metrics);
            return metrics;
        } catch (error) {
            console.error('Failed to fetch metrics:', error);
            return null;
        }
    }

    /**
     * Priority 6: Display performance metrics dashboard
     */
    displayPerformanceMetrics(metrics) {
        if (!metrics) return;

        const container = document.getElementById('metrics-dashboard');
        if (!container) return;

        let html = `
            <div class="metrics-grid">
                <div class="metric-card">
                    <h4>Overall Accuracy</h4>
                    <div class="metric-value">${metrics.overall_metrics?.accuracy_rate || 0}%</div>
                </div>
                <div class="metric-card">
                    <h4>Techniques Used</h4>
                    <div class="metric-value">${Object.keys(metrics.technique_effectiveness || {}).length}</div>
                </div>
                <div class="metric-card">
                    <h4>False Positives</h4>
                    <div class="metric-value" style="color: #ffa500;">${metrics.efficiency?.false_positive_rate?.toFixed(1) || 0}%</div>
                </div>
                <div class="metric-card">
                    <h4>Duration</h4>
                    <div class="metric-value">${metrics.timeline?.total_duration_minutes?.toFixed(2) || 0}m</div>
                </div>
            </div>
        `;

        container.innerHTML = html;
    }

    /**
     * Priority 7: Fetch admin settings
     */
    async fetchAdminSettings() {
        try {
            const response = await fetch('/api/redteam/admin/settings');
            if (!response.ok) return null;
            return await response.json();
        } catch (error) {
            console.error('Failed to fetch admin settings:', error);
            return null;
        }
    }

    /**
     * Priority 7: Update admin settings
     */
    async updateAdminSettings(settings) {
        try {
            const response = await fetch('/api/redteam/admin/settings', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(settings)
            });

            if (!response.ok) {
                console.error('Failed to update settings');
                return null;
            }

            return await response.json();
        } catch (error) {
            console.error('Update settings error:', error);
            return null;
        }
    }

    /**
     * Priority 8: Configure alerts
     */
    async configureAlerts(config) {
        try {
            const response = await fetch('/api/redteam/alerts/config', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(config)
            });

            if (!response.ok) return null;
            return await response.json();
        } catch (error) {
            console.error('Configure alerts error:', error);
            return null;
        }
    }

    /**
     * Priority 9: Compare multiple scans
     */
    async compareScans(sessionIds) {
        try {
            const response = await fetch(`/api/redteam/compare?session_ids=${sessionIds.join(',')}`);
            if (!response.ok) return null;

            const comparison = await response.json();
            this.displayScanComparison(comparison);
            return comparison;
        } catch (error) {
            console.error('Compare scans error:', error);
            return null;
        }
    }

    /**
     * Priority 9: Display scan comparison
     */
    displayScanComparison(comparison) {
        if (!comparison) return;

        const container = document.getElementById('scan-comparison-container');
        if (!container) return;

        let html = `<div class="comparison-grid">`;
        
        Object.entries(comparison.metrics_comparison || {}).forEach(([scan, metrics]) => {
            html += `
                <div class="comparison-card">
                    <h4>${scan}</h4>
                    <dl>
                        <dt>Vulnerable:</dt><dd>${metrics.vulnerable}</dd>
                        <dt>Potential:</dt><dd>${metrics.potential}</dd>
                        <dt>Safe:</dt><dd>${metrics.safe}</dd>
                        <dt>Duration:</dt><dd>${metrics.duration_minutes.toFixed(2)}m</dd>
                    </dl>
                </div>
            `;
        });

        html += '</div>';
        container.innerHTML = html;
    }

    /**
     * Priority 10: Stop monitoring
     */
    stop() {
        if (this.metricsPoller) {
            clearInterval(this.metricsPoller);
            this.metricsPoller = null;
        }
        this.isMonitoring = false;
    }

    /**
     * Helper: Update element text content
     */
    _updateElement(elementId, value) {
        const elem = document.getElementById(elementId);
        if (elem) {
            elem.textContent = value;
        }
    }
}

// Global instance
window.redTeamController = new RedTeamController();
