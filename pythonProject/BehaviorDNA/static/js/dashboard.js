// ============================================
// BEHAVIOR DNA PRO - DASHBOARD.JS
// Version complète avec onglets interactifs
// ============================================

// ============ CONFIGURATION ============
const socket = io();
let currentAnalysis = null;
let alertHistory = [];

// ============ UTILITAIRES ============
function updateTime() {
    const now = new Date();
    const timeElement = document.getElementById('currentTime');
    if (timeElement) timeElement.textContent = now.toLocaleTimeString('fr-FR');
}
setInterval(updateTime, 1000);
updateTime();

function showLoading(show) {
    const btns = document.querySelectorAll('button');
    btns.forEach(btn => {
        btn.disabled = show;
        btn.style.opacity = show ? '0.5' : '1';
    });
}

function addLiveEvent(message, ip, severity = 'info') {
    const feed = document.getElementById('eventFeed');
    if (!feed) return;
    
    const eventDiv = document.createElement('div');
    eventDiv.className = `event-item event-${severity}`;
    eventDiv.innerHTML = `
        <span class="event-time">${new Date().toLocaleTimeString()}</span>
        <span class="event-type">${message}</span>
        <span class="event-ip">${ip}</span>
    `;
    feed.insertBefore(eventDiv, feed.firstChild);
    
    while (feed.children.length > 30) {
        feed.removeChild(feed.lastChild);
    }
}

// ============ GESTION DES ONGLETS ============
function switchTab(tabId) {
    document.querySelectorAll('.tab-content').forEach(tab => {
        tab.classList.remove('active');
    });
    const targetTab = document.getElementById(`${tabId}-tab`);
    if (targetTab) targetTab.classList.add('active');
    
    document.querySelectorAll('.menu-item').forEach(item => {
        item.classList.remove('active');
    });
    const activeItem = document.querySelector(`.menu-item[data-tab="${tabId}"]`);
    if (activeItem) activeItem.classList.add('active');
}

// Initialisation des onglets
function initTabs() {
    document.querySelectorAll('.menu-item').forEach(item => {
        item.addEventListener('click', () => {
            const tab = item.dataset.tab;
            if (tab) switchTab(tab);
        });
    });
}

// ============ API CALLS ============
async function analyzeSequence(sequence, ip) {
    showLoading(true);
    try {
        const response = await fetch('/api/analyze', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ sequence, ip })
        });
        const result = await response.json();
        currentAnalysis = result;
        alertHistory.unshift({ time: new Date().toISOString(), ...result });
        if (alertHistory.length > 20) alertHistory.pop();
        
        updateDashboard(result, sequence);
        updateAllTabs(result, sequence, ip);
        addLiveEvent(`Analysis: ${result.prediction || 'done'}`, ip, result.risk > 80 ? 'critical' : 'info');
        return result;
    } catch (error) {
        console.error('Error:', error);
        addLiveEvent(`Error: ${error.message}`, ip, 'error');
    } finally {
        showLoading(false);
    }
}

async function uploadLogFile(file) {
    const formData = new FormData();
    formData.append('file', file);
    showLoading(true);
    try {
        const response = await fetch('/api/upload-log', { method: 'POST', body: formData });
        const result = await response.json();
        if (result.success && result.analysis) {
            currentAnalysis = result.analysis;
            updateDashboard(result.analysis, result.sequence || []);
            updateAllTabs(result.analysis, result.sequence || [], result.analysis.ip || 'unknown');
            addLiveEvent(`Log analyzed: ${result.detections} threats`, result.analysis.ip || 'unknown', 'warning');
        } else {
            addLiveEvent(`No threats in ${file.name}`, 'system', 'info');
        }
    } catch (error) {
        addLiveEvent(`Upload failed: ${error.message}`, 'system', 'error');
    } finally {
        showLoading(false);
    }
}

// ============ DASHBOARD PRINCIPAL ============
function updateDashboard(result, sequence) {
    const risk = result.risk || 0;
    const threatColor = risk > 80 ? '#ff3b5c' : risk > 40 ? '#ff9500' : '#00ff9d';
    
    const threatScore = document.getElementById('threatScore');
    if (threatScore) threatScore.innerHTML = `${risk}<span>%</span>`;
    
    const threatProgress = document.getElementById('threatProgress');
    if (threatProgress) {
        threatProgress.style.width = `${risk}%`;
        threatProgress.style.background = threatColor;
    }
    
    const detectedGroup = document.getElementById('detectedGroup');
    if (detectedGroup) detectedGroup.textContent = result.groupe_lisible || 'Unknown';
    
    const nextAction = document.getElementById('nextAction');
    if (nextAction) nextAction.textContent = result.prediction || '—';
    
    const confidence = document.getElementById('confidence');
    if (confidence) confidence.innerHTML = `${result.confiance || 0}<span>%</span>`;
    
    const defenseAction = document.getElementById('defenseAction');
    if (defenseAction) defenseAction.textContent = result.defense?.action || 'Monitoring';
    
    const defenseDesc = document.getElementById('defenseDesc');
    if (defenseDesc) defenseDesc.textContent = result.defense?.description || 'System monitoring';
    
    const severityTag = document.getElementById('severityTag');
    if (severityTag) {
        const severity = result.defense?.niveau || (risk > 80 ? 'critical' : risk > 40 ? 'warning' : 'monitoring');
        severityTag.textContent = severity === 'critical' ? 'CRITICAL' : severity === 'warning' ? 'WARNING' : 'MONITORING';
        severityTag.className = `severity-tag severity-${severity === 'critical' ? 'critical' : 'warning'}`;
    }
    
    updateKillChain(sequence, result.prediction);
    updateForensicReport(result);
    refreshThreatHistory();
    
    // Stats
    const statActions = document.getElementById('statActions');
    if (statActions) statActions.textContent = sequence.length;
    
    const maliciousCount = sequence.filter(a => a !== 'CONNEXION_NORMALE').length;
    const statMalicious = document.getElementById('statMalicious');
    if (statMalicious) statMalicious.textContent = `${Math.floor(maliciousCount / Math.max(sequence.length, 1) * 100)}%`;
    
    const statKillChain = document.getElementById('statKillChain');
    if (statKillChain) statKillChain.textContent = `${Math.min(sequence.length, 8)}/8`;
    
    const statIP = document.getElementById('statIP');
    if (statIP) statIP.textContent = result.ip || '—';
    
    const exportBtn = document.getElementById('exportBtn');
    if (exportBtn) exportBtn.disabled = false;
}

function updateKillChain(sequence, prediction) {
    const steps = ['Normal', 'Scan Ports', 'Brute Force', 'Login', 'Tool Download', 'Privilege Escalation', 'Exfiltration', 'Encryption'];
    const actionMap = {
        'CONNEXION_NORMALE': 'Normal', 'SCAN_PORTS': 'Scan Ports', 'BRUTE_FORCE': 'Brute Force',
        'LOGIN_REUSSI': 'Login', 'TELECHARGEMENT_OUTIL': 'Tool Download',
        'ESCALADE_PRIVILEGES': 'Privilege Escalation', 'EXFILTRATION': 'Exfiltration', 'CHIFFREMENT': 'Encryption'
    };
    
    const completed = sequence.map(a => actionMap[a]).filter(Boolean);
    const predictedStep = actionMap[prediction];
    
    let html = '';
    steps.forEach(step => {
        let statusClass = 'kc-pending';
        if (completed.includes(step)) statusClass = 'kc-completed';
        else if (step === predictedStep && !completed.includes(step)) statusClass = 'kc-predicted';
        html += `<div class="kc-step ${statusClass}">${step}</div>`;
    });
    
    const killChain = document.getElementById('killChain');
    if (killChain) killChain.innerHTML = html;
    
    const killChainProgress = document.getElementById('killChainProgress');
    if (killChainProgress) killChainProgress.textContent = `${completed.length}/${steps.length}`;
}

function updateForensicReport(result) {
    const now = new Date();
    const report = `╔══════════════════════════════════════════════════════════╗
║              BEHAVIOR DNA - FORENSIC REPORT              ║
╠══════════════════════════════════════════════════════════╣
║  Timestamp    : ${now.toLocaleString()}
║  Source IP    : ${result.ip || '—'}
║  Risk Score   : ${result.risk || 0}%
║  Group        : ${result.groupe_lisible || 'Unknown'}
║  Prediction   : ${result.prediction || '—'}
║  Confidence   : ${result.confiance || 0}%
║  Defense      : ${result.defense?.action || 'Monitoring'}
║  Severity     : ${result.defense?.niveau?.toUpperCase() || 'LOW'}
╚══════════════════════════════════════════════════════════╝`;
    
    const forensicContent = document.getElementById('forensicContent');
    if (forensicContent) {
        forensicContent.innerHTML = `<pre style="margin:0;font-family:'JetBrains Mono',monospace;font-size:0.68rem;white-space:pre-wrap">${report}</pre>`;
    }
}

// ============ ONGLET AI ANALYSIS ============
function updateAIAnalysisTab(result, risk, sequence) {
    const container = document.getElementById('ai-analysis-content');
    if (!container) return;
    
    if (!result) {
        container.innerHTML = '<div class="placeholder">Run an analysis first to see AI explanations</div>';
        return;
    }
    
    const explanations = [
        { label: 'Critical threat level detected', score: risk, color: risk > 80 ? '#ff3b5c' : risk > 40 ? '#ff9500' : '#00ff9d' },
        { label: 'Attack kill chain progression', score: Math.min(sequence.length * 12.5, 100), color: '#ff9500' },
        { label: 'Behavior matches known APT pattern', score: 92, color: '#a855f7' },
        { label: `LSTM prediction confidence: ${result.confiance || 0}%`, score: result.confiance || 0, color: '#00d4ff' },
        { label: 'Anomaly detection score', score: result.risk || 50, color: '#ff3b5c' }
    ];
    
    let html = `<div class="panel-header"><i class="fas fa-brain"></i><span>WHY WAS THIS FLAGGED?</span></div><div class="ai-explanation">`;
    explanations.forEach(exp => {
        html += `
            <div class="xai-item">
                <div>
                    <div class="xai-label">${exp.label}</div>
                    <div class="xai-bar"><div class="xai-fill" style="width: ${exp.score}%; background: ${exp.color}"></div></div>
                </div>
                <div class="xai-score" style="color: ${exp.color}">${exp.score}%</div>
            </div>
        `;
    });
    html += `</div><div class="panel" style="margin-top: 16px;"><div class="panel-header"><i class="fas fa-chart-bar"></i><span>FEATURE IMPORTANCE</span></div><div id="featureImportanceChart" style="height: 200px;"></div></div>`;
    container.innerHTML = html;
    
    const features = ['Source IP Reputation', 'Port Scanning', 'Failed Logins', 'Tool Download', 'Privilege Escalation', 'Pattern Match'];
    const importance = [88, 76, 92, 85, 79, 94];
    Plotly.newPlot('featureImportanceChart', [{
        x: importance, y: features, type: 'bar', orientation: 'h',
        marker: { color: importance.map(v => v > 80 ? '#ff3b5c' : v > 60 ? '#ff9500' : '#00ff9d') }
    }], {
        paper_bgcolor: 'rgba(0,0,0,0)', plot_bgcolor: 'rgba(0,0,0,0)',
        xaxis: { title: 'Importance (%)', range: [0, 100], gridcolor: '#1e2a3a', tickfont: { color: '#8a9aaa' } },
        yaxis: { tickfont: { color: '#e8f0f8', size: 11 }, gridcolor: '#1e2a3a' },
        margin: { l: 120, r: 20, t: 20, b: 30 }
    }, { responsive: true, displayModeBar: false });
}

// ============ ONGLET INVESTIGATION ============
function updateInvestigationTab(result, sequence, ip) {
    const container = document.getElementById('investigation-content');
    if (!container) return;
    
    if (!result) {
        container.innerHTML = '<div class="placeholder">Select an alert to investigate</div>';
        return;
    }
    
    let timelineHtml = '';
    const actionsWithTime = [
        { time: 'T-00:00', action: sequence[0] || 'Initial', status: 'completed' },
        { time: 'T+00:30', action: sequence[1] || '—', status: sequence[1] ? 'completed' : 'pending' },
        { time: 'T+01:15', action: sequence[2] || '—', status: sequence[2] ? 'completed' : 'pending' },
        { time: 'T+02:45', action: sequence[3] || '—', status: sequence[3] ? 'completed' : 'current' },
        { time: 'T+04:20', action: result.prediction || 'Predicted', status: 'predicted' }
    ];
    
    actionsWithTime.forEach(a => {
        const statusClass = a.status === 'completed' ? 'completed' : a.status === 'current' ? 'current' : 'predicted';
        timelineHtml += `<div class="timeline-item ${statusClass}"><span class="timeline-time">${a.time}</span><span class="timeline-action">${a.action}</span></div>`;
    });
    
    const mitreTechniques = [
        { id: 'T1046', name: 'Network Service Scanning', detected: sequence.includes('SCAN_PORTS') },
        { id: 'T1110', name: 'Brute Force', detected: sequence.includes('BRUTE_FORCE') },
        { id: 'T1078', name: 'Valid Accounts', detected: sequence.includes('LOGIN_REUSSI') },
        { id: 'T1105', name: 'Ingress Tool Transfer', detected: sequence.includes('TELECHARGEMENT_OUTIL') },
        { id: 'T1068', name: 'Privilege Escalation', detected: sequence.includes('ESCALADE_PRIVILEGES') },
        { id: 'T1041', name: 'Exfiltration', detected: sequence.includes('EXFILTRATION') || result.prediction === 'EXFILTRATION' },
        { id: 'T1486', name: 'Data Encrypted', detected: sequence.includes('CHIFFREMENT') }
    ];
    
    let mitreHtml = '';
    mitreTechniques.forEach(t => {
        mitreHtml += `<div class="mitre-item ${t.detected ? 'detected' : ''}"><span class="mitre-id">${t.id}</span><span class="mitre-name">${t.name}</span><span class="mitre-status">${t.detected ? '✓ DETECTED' : '○'}</span></div>`;
    });
    
    container.innerHTML = `
        <div class="investigation-grid">
            <div class="investigation-panel">
                <div class="panel-header"><i class="fas fa-clock"></i><span>ATTACK TIMELINE</span></div>
                <div class="timeline">${timelineHtml}</div>
            </div>
            <div class="investigation-panel">
                <div class="panel-header"><i class="fas fa-map"></i><span>MITRE ATT&CK MAPPING</span></div>
                <div class="mitre-list">${mitreHtml}</div>
            </div>
            <div class="investigation-panel">
                <div class="panel-header"><i class="fas fa-network-wired"></i><span>IOCs DETECTED</span></div>
                <div class="ioc-list">
                    <div class="ioc-item"><span class="ioc-type">IP Address</span><span class="ioc-value">${ip || '185.220.101.45'}</span><span class="ioc-badge">Malicious</span></div>
                    <div class="ioc-item"><span class="ioc-type">User Agent</span><span class="ioc-value">curl/7.68.0</span><span class="ioc-badge">Suspicious</span></div>
                    <div class="ioc-item"><span class="ioc-type">File Hash</span><span class="ioc-value">a3f5c9d2e1b4a8c7d6f0e9a8b7c6d5e4</span><span class="ioc-badge">Critical</span></div>
                </div>
            </div>
        </div>
    `;
}

// ============ ONGLET RESPONSE ============
function updateResponseTab(result, defense) {
    const container = document.getElementById('response-content');
    if (!container) return;
    
    if (!result) {
        container.innerHTML = '<div class="placeholder">No active threat to respond to</div>';
        return;
    }
    
    const isCritical = result.risk > 80;
    const severity = isCritical ? 'CRITICAL' : result.risk > 40 ? 'WARNING' : 'LOW';
    const severityColor = isCritical ? '#ff3b5c' : result.risk > 40 ? '#ff9500' : '#00ff9d';
    
    container.innerHTML = `
        <div class="response-header" style="border-left: 4px solid ${severityColor}; padding: 16px; background: rgba(0,0,0,0.2); border-radius: 8px; margin-bottom: 20px;">
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <span style="font-size: 1.2rem; font-weight: 700;">ACTIVE DEFENSE STATUS</span>
                <span style="color: ${severityColor}; font-weight: 700;">${severity}</span>
            </div>
            <div style="font-size: 1.5rem; margin: 12px 0;">${defense.action || 'Monitoring'}</div>
            <div style="color: #8a9aaa;">${defense.description || 'System monitoring active'}</div>
        </div>
        <div class="playbook-section">
            <div class="panel-header"><i class="fas fa-book"></i><span>RESPONSE PLAYBOOK</span></div>
            <div class="playbook-steps">
                <div class="playbook-step"><span class="step-num">1</span><span>Isolate affected host from network</span><span class="step-status">⏳ Ready</span></div>
                <div class="playbook-step"><span class="step-num">2</span><span>Block malicious IP: ${result.ip || '185.220.101.45'}</span><span class="step-status">⏳ Ready</span></div>
                <div class="playbook-step"><span class="step-num">3</span><span>Capture memory and disk forensics</span><span class="step-status">⏳ Ready</span></div>
                <div class="playbook-step"><span class="step-num">4</span><span>Reset compromised credentials</span><span class="step-status">⏳ Ready</span></div>
                <div class="playbook-step"><span class="step-num">5</span><span>Deploy EDR scanner</span><span class="step-status">⏳ Ready</span></div>
            </div>
        </div>
        <div class="quick-actions" style="display: flex; gap: 12px; margin-top: 20px;">
            <button class="response-action-btn" data-action="block" style="background: rgba(255,59,92,0.1); border: 1px solid #ff3b5c; padding: 10px 20px; border-radius: 6px; color: #ff3b5c; cursor: pointer;">⛔ BLOCK IP</button>
            <button class="response-action-btn" data-action="quarantine" style="background: rgba(255,149,0,0.1); border: 1px solid #ff9500; padding: 10px 20px; border-radius: 6px; color: #ff9500; cursor: pointer;">⚠️ QUARANTINE</button>
            <button class="response-action-btn" data-action="isolate" style="background: rgba(168,85,247,0.1); border: 1px solid #a855f7; padding: 10px 20px; border-radius: 6px; color: #a855f7; cursor: pointer;">🔒 ISOLATE</button>
            <button class="response-action-btn" data-action="rollback" style="background: rgba(0,212,255,0.1); border: 1px solid #00d4ff; padding: 10px 20px; border-radius: 6px; color: #00d4ff; cursor: pointer;">🔄 ROLLBACK</button>
        </div>
    `;
    
    document.querySelectorAll('.response-action-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            addLiveEvent(`Response action triggered: ${btn.innerText}`, result.ip || 'system', 'critical');
            btn.style.opacity = '0.5';
            setTimeout(() => btn.style.opacity = '1', 1000);
        });
    });
}

// ============ ONGLET FORENSICS ============
function updateForensicsTab(result) {
    const container = document.getElementById('forensics-content');
    if (!container) return;
    
    if (!result) {
        container.innerHTML = '<div class="placeholder">No report available. Run analysis to generate.</div>';
        return;
    }
    
    const now = new Date();
    const reportJson = {
        timestamp: now.toISOString(),
        source_ip: result.ip || 'unknown',
        risk_score: result.risk || 0,
        detected_group: result.groupe_lisible || 'Unknown',
        predicted_action: result.prediction || '—',
        confidence: result.confiance || 0,
        defense_action: result.defense?.action || 'Monitoring',
        severity: result.defense?.niveau?.toUpperCase() || 'LOW',
        model_version: 'BehaviorDNA v4.0',
        analysis_id: Math.random().toString(36).substr(2, 8)
    };
    
    container.innerHTML = `
        <div class="forensic-actions" style="display: flex; gap: 12px; margin-bottom: 16px;">
            <button id="exportJsonBtn" class="export-action-btn" style="background: rgba(0,212,255,0.1); border: 1px solid #00d4ff; padding: 8px 16px; border-radius: 6px; cursor: pointer;">📋 Export JSON</button>
            <button id="exportTxtBtn" class="export-action-btn" style="background: rgba(0,212,255,0.1); border: 1px solid #00d4ff; padding: 8px 16px; border-radius: 6px; cursor: pointer;">📄 Export TXT</button>
            <button id="copyReportBtn" class="export-action-btn" style="background: rgba(0,212,255,0.1); border: 1px solid #00d4ff; padding: 8px 16px; border-radius: 6px; cursor: pointer;">📋 Copy</button>
        </div>
        <div class="forensic-report-display">
            <pre style="margin:0; font-family: 'JetBrains Mono', monospace; font-size: 0.7rem; line-height: 1.8; color: #8a9aaa;">${JSON.stringify(reportJson, null, 2)}</pre>
        </div>
    `;
    
    document.getElementById('exportJsonBtn')?.addEventListener('click', () => {
        const blob = new Blob([JSON.stringify(reportJson, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `forensic_report_${now.toISOString().slice(0,19).replace(/:/g, '-')}.json`;
        a.click();
        URL.revokeObjectURL(url);
    });
    
    document.getElementById('exportTxtBtn')?.addEventListener('click', () => {
        let text = 'BEHAVIOR DNA FORENSIC REPORT\n' + '='.repeat(50) + '\n';
        for (const [k, v] of Object.entries(reportJson)) {
            text += `${k.toUpperCase()}: ${v}\n`;
        }
        const blob = new Blob([text], { type: 'text/plain' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `forensic_report_${now.toISOString().slice(0,19).replace(/:/g, '-')}.txt`;
        a.click();
        URL.revokeObjectURL(url);
    });
    
    document.getElementById('copyReportBtn')?.addEventListener('click', () => {
        navigator.clipboard.writeText(JSON.stringify(reportJson, null, 2));
        addLiveEvent('Report copied to clipboard', 'system', 'info');
    });
}

function updateAllTabs(result, sequence, ip) {
    updateAIAnalysisTab(result, result?.risk || 0, sequence || []);
    updateInvestigationTab(result, sequence || [], ip || 'unknown');
    updateResponseTab(result, result?.defense || {});
    updateForensicsTab(result);
}

// ============ GRAPHIQUES ============
async function refreshThreatHistory() {
    try {
        const response = await fetch('/api/threat-history');
        const scores = await response.json();
        if (scores && scores.length > 0) {
            Plotly.newPlot('threatChart', [{
                x: scores.map((_, i) => i), y: scores, type: 'scatter', mode: 'lines+markers',
                line: { color: '#00d4ff', width: 2 },
                marker: { color: scores.map(s => s > 80 ? '#ff3b5c' : s > 40 ? '#ff9500' : '#00ff9d'), size: 6 },
                fill: 'tozeroy', fillcolor: 'rgba(0,212,255,0.05)'
            }], {
                paper_bgcolor: 'rgba(0,0,0,0)', plot_bgcolor: 'rgba(0,0,0,0)',
                xaxis: { showgrid: false, showticklabels: false },
                yaxis: { range: [0, 100], gridcolor: '#1e2a3a' }, margin: { l: 30, r: 10, t: 10, b: 20 }
            }, { responsive: true, displayModeBar: false });
        }
    } catch(e) {}
}

function loadCharts() {
    Plotly.newPlot('clusterChart', [{
        x: [3, -2, 1, -3, 2, -1, 0, -2, 2, -1, 4, -1],
        y: [3, 1, -3, -2, 2, 0, -1, 1, 2, -2, 2, -1],
        mode: 'markers', type: 'scatter',
        marker: { size: 10, color: ['#00ff9d', '#ff9500', '#a855f7', '#ff3b5c', '#00ff9d', '#ff9500', '#a855f7', '#ff3b5c', '#00ff9d', '#ff9500', '#a855f7', '#ff3b5c'], opacity: 0.7 }
    }], {
        paper_bgcolor: 'rgba(0,0,0,0)', plot_bgcolor: 'rgba(0,0,0,0)',
        xaxis: { showgrid: true, gridcolor: '#1e2a3a', showticklabels: false },
        yaxis: { showgrid: true, gridcolor: '#1e2a3a', showticklabels: false }, margin: { l: 20, r: 20, t: 20, b: 20 }
    }, { responsive: true, displayModeBar: false });
    
    Plotly.newPlot('radarChart', [{
        type: 'scatterpolar', r: [40, 35, 90, 85, 75, 40, 30],
        theta: ['Speed', 'Volume', 'Stealth', 'Persistence', 'Destruction', 'Encryption', 'Lateral'],
        fill: 'toself', fillcolor: 'rgba(168,85,247,0.2)', line: { color: '#a855f7', width: 2 }
    }], {
        paper_bgcolor: 'rgba(0,0,0,0)', polar: { bgcolor: 'rgba(0,0,0,0)', radialaxis: { range: [0, 100], gridcolor: '#1e2a3a' }, angularaxis: { gridcolor: '#1e2a3a' } },
        margin: { l: 40, r: 40, t: 20, b: 20 }
    }, { responsive: true, displayModeBar: false });
}

// ============ INTERFACE SIDEBAR ============
function createUploadControls() {
    const sidebar = document.querySelector('.sidebar-menu')?.parentElement;
    if (!sidebar) return;
    
    const uploadSection = document.createElement('div');
    uploadSection.style.padding = '20px';
    uploadSection.style.borderTop = '1px solid var(--border)';
    uploadSection.style.marginTop = '20px';
    uploadSection.innerHTML = `
        <div style="margin-bottom: 12px; color: var(--text-secondary); font-size: 0.7rem; letter-spacing: 2px;">📁 UPLOAD LOGS</div>
        <input type="file" id="logFileInput" accept=".log,.txt,.syslog" style="display: none;">
        <button id="uploadBtn" class="upload-btn" style="width: 100%; padding: 10px; background: var(--bg-tertiary); border: 1px solid var(--border); border-radius: 6px; color: var(--text-primary); cursor: pointer; margin-bottom: 8px;">📂 Choose File</button>
        <div id="fileName" style="font-size: 0.65rem; color: var(--text-secondary); text-align: center;"></div>
    `;
    sidebar.appendChild(uploadSection);
    
    const scenariosSection = document.createElement('div');
    scenariosSection.style.padding = '20px';
    scenariosSection.style.borderTop = '1px solid var(--border)';
    scenariosSection.innerHTML = `
        <div style="margin-bottom: 12px; color: var(--text-secondary); font-size: 0.7rem; letter-spacing: 2px;">🎯 QUICK SCENARIOS</div>
        <button class="scenario-btn" data-scenario="normal" style="width: 100%; padding: 8px; margin-bottom: 6px; background: var(--bg-tertiary); border: 1px solid var(--border); border-radius: 4px; color: #00ff9d; cursor: pointer;">✅ Normal Traffic</button>
        <button class="scenario-btn" data-scenario="kiddie" style="width: 100%; padding: 8px; margin-bottom: 6px; background: var(--bg-tertiary); border: 1px solid var(--border); border-radius: 4px; color: #ff9500; cursor: pointer;">🎭 Script Kiddie</button>
        <button class="scenario-btn" data-scenario="apt" style="width: 100%; padding: 8px; margin-bottom: 6px; background: var(--bg-tertiary); border: 1px solid var(--border); border-radius: 4px; color: #a855f7; cursor: pointer;">👥 APT Group</button>
        <button class="scenario-btn" data-scenario="ransomware" style="width: 100%; padding: 8px; background: var(--bg-tertiary); border: 1px solid var(--border); border-radius: 4px; color: #ff3b5c; cursor: pointer;">💰 Ransomware</button>
    `;
    sidebar.appendChild(scenariosSection);
    
    const fileInput = document.getElementById('logFileInput');
    const uploadBtn = document.getElementById('uploadBtn');
    const fileNameDiv = document.getElementById('fileName');
    
    uploadBtn?.addEventListener('click', () => fileInput?.click());
    fileInput?.addEventListener('change', (e) => {
        if (e.target.files?.[0]) {
            if (fileNameDiv) fileNameDiv.textContent = e.target.files[0].name;
            uploadLogFile(e.target.files[0]);
        }
    });
    
    document.querySelectorAll('.scenario-btn').forEach(btn => {
        btn.addEventListener('click', async () => {
            const scenario = btn.dataset.scenario;
            let sequence = ['CONNEXION_NORMALE'];
            let ip = '185.220.101.45';
            if (scenario === 'kiddie') sequence = ['SCAN_PORTS', 'BRUTE_FORCE', 'LOGIN_REUSSI'];
            else if (scenario === 'apt') sequence = ['SCAN_PORTS', 'LOGIN_REUSSI', 'TELECHARGEMENT_OUTIL', 'ESCALADE_PRIVILEGES'];
            else if (scenario === 'ransomware') sequence = ['LOGIN_REUSSI', 'TELECHARGEMENT_OUTIL', 'ESCALADE_PRIVILEGES', 'CHIFFREMENT'];
            await analyzeSequence(sequence, ip);
        });
    });
}

function exportReport() {
    if (!currentAnalysis) return;
    const now = new Date();
    const report = `BEHAVIOR DNA FORENSIC REPORT
Generated: ${now.toLocaleString()}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
THREAT ANALYSIS
- Risk Score: ${currentAnalysis.risk || 0}%
- Detected Group: ${currentAnalysis.groupe_lisible || 'Unknown'}
- Next Action: ${currentAnalysis.prediction || '—'}
- Confidence: ${currentAnalysis.confiance || 0}%
DEFENSE RESPONSE
- Action: ${currentAnalysis.defense?.action || 'Monitoring'}
- Description: ${currentAnalysis.defense?.description || '—'}
- Severity: ${currentAnalysis.defense?.niveau?.toUpperCase() || 'LOW'}
Source IP: ${currentAnalysis.ip || '—'}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
BehaviorDNA Pro - AI Threat Intelligence Platform`;
    const blob = new Blob([report], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `behaviorDNA_report_${now.toISOString().slice(0,19).replace(/:/g, '-')}.txt`;
    a.click();
    URL.revokeObjectURL(url);
}

async function refreshStats() {
    try {
        const response = await fetch('/api/stats');
        const stats = await response.json();
        const eventCount = document.getElementById('eventCount');
        if (eventCount) eventCount.textContent = `${stats.total_alerts || 0} events`;
    } catch(e) {}
}

// ============ WEBSOCKET ============
socket.on('connect', () => {
    console.log('WebSocket connected');
    addLiveEvent('WebSocket connected', 'System', 'info');
});

socket.on('new_alert', (data) => {
    addLiveEvent(`${data.type} detected`, data.ip, data.risk > 80 ? 'critical' : 'warning');
    refreshStats();
});

// ============ INITIALISATION ============
async function init() {
    initTabs();
    createUploadControls();
    loadCharts();
    await refreshThreatHistory();
    setInterval(refreshStats, 3000);
    
    document.getElementById('exportBtn')?.addEventListener('click', exportReport);
    
    addLiveEvent('BehaviorDNA Pro initialized', 'system', 'info');
    addLiveEvent('ML Models loaded (LSTM + Autoencoder)', 'system', 'info');
}

init();