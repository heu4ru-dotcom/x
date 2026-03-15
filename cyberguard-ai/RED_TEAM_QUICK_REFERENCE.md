# Red Team Dashboard Quick Reference Guide
## Priority 1-4 Enhancements - Session 120

---

## 🎯 Quick Start

### Auto-Activation
The Red Team UI enhancements activate **automatically** when a scan starts. The dashboard will begin showing phase metrics as soon as a pack ID is received.

### No Manual Setup Required
Simply:
1. Start a scan from the dashboard
2. Watch the phase metrics appear in real-time
3. Use the built-in filtering to analyze results

---

## 📊 Phase Metrics Display (Priority 1)

### What You See
The dashboard now displays a **Red Team Phase Metrics** panel that updates every 2 seconds:

```
🔴 Red Team Phase Metrics
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
RT0 URLs:         16
RT1 Endpoints:    23
RT2 Forms:        0
RT3 Candidates:   9  (SQLMap: 4 tests)
RT4 Auth Tests:   0
RT5 Vulns:        0
```

### Interpretation

| Metric | Phase | Meaning |
|--------|-------|---------|
| **RT0 URLs** | Discovery | Web endpoints discovered |
| **RT1 Endpoints** | Recon | API/hidden endpoints found |
| **RT2 Forms** | Enumeration | Input forms detected |
| **RT3 Candidates** | Exploitation | Parameters to test with SQLMap |
| **RT3 Tests** | Exploitation | SQLMap test runs executed |
| **RT4 Auth Tests** | Post-Exploit | Authentication mechanisms tested |
| **RT5 Vulns** | Verification | Confirmed vulnerabilities |

---

## 💉 SQLMap Professional Results (Priority 3)

### What You See
After RT3 starts, another panel displays:

```
💉 SQLMap Professional Results
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Candidates Tested:     4
Tests Executed:        4
Vulnerable Found:      0
Techniques Used:       BEUSTQ
Duration:             5.67m
```

### Understanding Results

**Candidates Tested**: Total parameters/URLs SQLMap tested  
**Tests Executed**: Number of SQLMap payloads/techniques tried  
**Vulnerable Found**: Parameters confirmed with SQL injection vulnerability  
**Techniques**: Detection methods used:
- **B**oolean-based blind
- **E**rror-based
- **U**nion-based
- **S**tacked queries
- **T**ime-based blind
- **Q**uery comment injection

**Duration**: Total time spent testing (in minutes)

---

## 🔍 Advanced Results & Filtering (Priority 2-4)

### Fetching Results with Filters

#### JavaScript (Browser Console)
```javascript
// Get all vulnerable findings
await window.redTeamController.fetchResults('vulnerable');

// Filter by technique
await window.redTeamController.fetchResults('all', 'UNION');

// Filter by severity
await window.redTeamController.fetchResults('all', null, 'Critical');

// Text search
await window.redTeamController.advancedFilter('all', 'testhtml5');
```

#### API Calls
```bash
# All findings
curl http://localhost:8000/api/redteam/results?session_id=123

# Vulnerable only
curl "http://localhost:8000/api/redteam/results?session_id=123&filter_type=vulnerable"

# By technique
curl "http://localhost:8000/api/redteam/results?session_id=123&technique=UNION"

# By severity
curl "http://localhost:8000/api/redteam/results?session_id=123&severity=Critical"

# Text search
curl "http://localhost:8000/api/redteam/results/filter?session_id=123&filter_type=all&search_text=testhtml5"
```

---

## 📈 Result Categories

### Vulnerable 🔴
- Confirmed security issues
- Exploitation successful
- Database access achieved
- Critical priority

### Potential 🟠
- Likely issues based on patterns
- Needs manual verification
- May be false positive
- High priority

### Safe ✅
- Input properly sanitized
- No vulnerability found
- Tested multiple techniques
- Information for completeness

---

## 🎨 Visual Phase Indicators

### Phase Status Colors

| Status | Color | Meaning |
|--------|-------|---------|
| **Pending** | Gray | Waiting to start |
| **Running** | Orange | Currently executing |
| **Completed** | Green | Phase finished |
| **Error** | Red | Phase failed |

### Phase Badges
Each phase icon shows a metric badge (small red circle with number) when data is available:

```
┌─────────┐
│ RT0     │  ← Phase number
│   🔴 16 │  ← Candidate count badge
└─────────┘
Discovery
Running
```

---

## 🔧 Advanced Usage (Priority 5-9)

### Phase Metrics Endpoint

```bash
curl http://localhost:8000/api/redteam/phase-metrics/123 \
  -H "Cookie: session_token=YOUR_TOKEN"
```

**Response**: Complete phase data structure with metrics

### SQLMap Report

```bash
curl http://localhost:8000/api/redteam/sqlmap-report/evidence_pack_20240115_150952 \
  -H "Cookie: session_token=YOUR_TOKEN"
```

**Response**: Detailed SQLMap execution report with:
- Candidate matrix
- Payload details
- Database structure
- Testing timeline

### Results Endpoint

```bash
curl "http://localhost:8000/api/redteam/results?session_id=123&filter_type=vulnerable" \
  -H "Cookie: session_token=YOUR_TOKEN"
```

**Response**: Array of findings with:
- Type (SQL Injection, XSS, etc.)
- URL and parameter
- Severity level
- Evidence and payloads
- Associated tags

### Admin Settings (Admin Only)

```bash
curl -X POST http://localhost:8000/api/redteam/admin/settings \
  -H "Cookie: session_token=ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "max_candidates": 15,
    "tamper_scripts": ["space2comment", "between"],
    "risk_level": "aggressive",
    "sqlmap_timeout": 600
  }'
```

### Configure Alerts (Any User)

```bash
curl -X POST http://localhost:8000/api/redteam/alerts/config \
  -H "Cookie: session_token=YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "severity_threshold": "High",
    "desktop_notifications": true,
    "sound_enabled": true,
    "email_alerts": false
  }'
```

### Compare Scans

```bash
curl "http://localhost:8000/api/redteam/compare?session_ids=1,2,3" \
  -H "Cookie: session_token=YOUR_TOKEN"
```

---

## 📱 Browser Console Commands

### Initialize Manually (Usually Not Needed)
```javascript
window.redTeamController.init(sessionId, packId);
```

### Fetch Phase Metrics
```javascript
const metrics = await window.redTeamController.fetchPerformanceMetrics();
console.log(metrics);
```

### Display Results
```javascript
const results = await window.redTeamController.fetchResults('vulnerable');
window.redTeamController.displayResults(results);
```

### SQLMap Report
```javascript
const report = await window.redTeamController.fetchSQLMapReport();
window.redTeamController.displaySQLMapReport(report);
```

### Compare Multiple Scans
```javascript
const comparison = await window.redTeamController.compareScans([1, 2, 3]);
window.redTeamController.displayScanComparison(comparison);
```

### Stop Monitoring
```javascript
window.redTeamController.stop();
```

---

## 🎓 Common Workflows

### Workflow 1: Monitor a Scan in Real-Time
1. Start scan from dashboard
2. Watch phase metrics update every 2 seconds
3. See RT3 candidate count increase
4. Check SQLMap results when RT3 completes
5. Review findings in results section

### Workflow 2: Filter and Analyze Results
```javascript
// Get all critical vulnerabilities
const critical = await window.redTeamController.advancedFilter('vulnerable', '');

// Get SQL Injection findings
const sqli = await window.redTeamController.fetchResults('all', 'UNION');

// Search for specific domain
const domain_results = await window.redTeamController.advancedFilter('all', 'example.com');
```

### Workflow 3: Compare Two Scans
```javascript
// Scan ID 123 vs Scan ID 124
const comparison = await window.redTeamController.compareScans([123, 124]);
// Shows improvements and differences
```

### Workflow 4: Auto-Classify Findings
```javascript
const findings = [
  'sql_001',
  'sql_002',
  'xss_001'
];
const tagged = await window.redTeamController.autoClassifyFindings(findings);
// Auto-generates: ['sqli', 'database', 'critical'], etc.
```

---

## ⚙️ Configuration

### Change Polling Interval
```javascript
// Default: 2000ms (2 seconds)
window.redTeamController.updateInterval = 5000; // Change to 5 seconds
```

### Clear Results Cache
```javascript
window.redTeamController.resultsCache = {};
```

### View Current Session Info
```javascript
console.log({
  sessionId: window.redTeamController.sessionId,
  packId: window.redTeamController.packId,
  isMonitoring: window.redTeamController.isMonitoring
});
```

---

## 🐛 Troubleshooting

### Metrics Not Showing
**Problem**: Phase metrics panel not appearing  
**Solution**: 
1. Wait for pack ID to be assigned (watch scan logs)
2. Check browser console for errors: `F12` → Console
3. Verify: `window.redTeamController` exists
4. Try: `window.redTeamController.init(sessionId, packId)`

### Results Empty
**Problem**: No findings displayed  
**Solution**:
1. Ensure RT3 phase has completed
2. Check: `await window.redTeamController.fetchResults('all')`
3. Verify session ID matches current scan
4. Check SQLMap ran successfully in logs

### Metrics Update Slow
**Problem**: Metrics not updating in real-time  
**Solution**:
1. Check network tab in DevTools (F12)
2. API should respond in <500ms
3. Increase polling interval: `updateInterval = 3000`
4. Check server logs for errors

### UI Elements Not Visible
**Problem**: Phase metrics container not showing  
**Solution**:
1. Check CSS loaded: `document.stylesheet` in DevTools
2. Verify classes: `.hidden` not applied to containers
3. Check: `#redteam-metrics-container` exists in DOM
4. Try: `document.getElementById('redteam-metrics-container').classList.remove('hidden')`

---

## 📞 Support

For detailed implementation information, see:
- `SESSION_120_IMPLEMENTATION_REPORT.md` - Full technical details
- `FULL_SYSTEM_DOCUMENTATION.md` - System architecture
- `PROJECT_HANDBOOK_CYBERGUARD_AI.md` - Configuration guide

---

**Last Updated**: Session 120  
**Next Session**: 121 - Advanced Control Panel Enhancement
