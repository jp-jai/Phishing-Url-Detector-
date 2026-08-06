// Global state
let currentCase = {
    caseId: null,
    timelineData: null,
    antiForensicsResults: null,
    memoryResults: null,
    aiAnalysis: null
};

// Initialize new case
async function initNewCase() {
    try {
        const response = await fetch('/api/new-case', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
        });
        
        const data = await response.json();
        
        if (data.success) {
            currentCase.caseId = data.case_id;
            document.getElementById('case-id-display').textContent = `Case: ${data.case_id}`;
            showAlert('success', `New case initialized: ${data.case_id}`);
            updateCaseInfo();
        }
    } catch (error) {
        showAlert('danger', 'Failed to initialize case: ' + error.message);
    }
}

// Upload files
async function uploadFiles() {
    const fileInput = document.getElementById('file-input');
    const files = fileInput.files;
    
    if (files.length === 0) {
        showAlert('warning', 'Please select files to upload');
        return;
    }
    
    const uploadStatus = document.getElementById('upload-status');
    uploadStatus.innerHTML = '<div class="spinner-border spinner-border-sm"></div> Uploading...';
    
    for (let file of files) {
        const formData = new FormData();
        formData.append('file', file);
        
        try {
            const response = await fetch('/api/upload', {
                method: 'POST',
                body: formData
            });
            
            const data = await response.json();
            
            if (data.success) {
                uploadStatus.innerHTML += `<div class="alert alert-success alert-sm mt-2">${file.name} uploaded</div>`;
            } else {
                uploadStatus.innerHTML += `<div class="alert alert-danger alert-sm mt-2">${file.name} failed</div>`;
            }
        } catch (error) {
            uploadStatus.innerHTML += `<div class="alert alert-danger alert-sm mt-2">${file.name} error</div>`;
        }
    }
    
    updateCaseInfo();
    fileInput.value = '';
}

// Process timeline
async function processTimeline() {
    showLoading('Processing timeline...');
    
    try {
        const response = await fetch('/api/process-timeline', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
        });
        
        const data = await response.json();
        
        if (data.success) {
            currentCase.timelineStats = data.timeline_statistics;
            updateMetrics(data.timeline_statistics);
            displayTimelineStats(data.timeline_statistics);
            await loadTimeline();
            showAlert('success', 'Timeline processing complete');
        }
    } catch (error) {
        showAlert('danger', 'Timeline processing failed: ' + error.message);
    }
}

// Load and display timeline
async function loadTimeline() {
    try {
        const response = await fetch('/api/timeline');
        const data = await response.json();
        
        if (data.success) {
            currentCase.timelineData = data.timeline;
            displayTimeline(data.timeline);
        }
    } catch (error) {
        console.error('Failed to load timeline:', error);
    }
}

// Display timeline in table
function displayTimeline(timeline) {
    const tbody = document.querySelector('#timeline-table tbody');
    tbody.innerHTML = '';
    
    // Show latest 100 events
    const displayEvents = timeline.slice(-100).reverse();
    
    displayEvents.forEach(event => {
        const row = tbody.insertRow();
        row.innerHTML = `
            <td>${event.timestamp}</td>
            <td><span class="badge bg-info">${event.source}</span></td>
            <td>${event.event_type}</td>
            <td>${truncate(event.description, 80)}</td>
        `;
    });
}

// Display timeline statistics
function displayTimelineStats(stats) {
    const statsDiv = document.getElementById('timeline-stats');
    
    const sourcesHtml = Object.entries(stats.sources || {})
        .map(([source, count]) => `<span class="badge bg-secondary me-2">${source}: ${count}</span>`)
        .join('');
    
    statsDiv.innerHTML = `
        <div class="row">
            <div class="col-md-12">
                <p><strong>Time Range:</strong> ${stats.start_time || 'N/A'} to ${stats.end_time || 'N/A'}</p>
                <p><strong>Duration:</strong> ${(stats.time_span_hours || 0).toFixed(2)} hours</p>
                <p><strong>Sources:</strong> ${sourcesHtml}</p>
            </div>
        </div>
    `;
}

// Analyze anti-forensics
async function analyzeAntiForensics() {
    showLoading('Analyzing anti-forensics...');
    
    try {
        const response = await fetch('/api/analyze-anti-forensics', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
        });
        
        const data = await response.json();
        
        if (data.success) {
            currentCase.antiForensicsResults = data.anti_forensics_results;
            displayAntiForensicsResults(data.anti_forensics_results);
            updateMetrics(null, data.anti_forensics_results);
            showAlert('success', 'Anti-forensics analysis complete');
        }
    } catch (error) {
        showAlert('danger', 'Anti-forensics analysis failed: ' + error.message);
    }
}

// Display anti-forensics results
function displayAntiForensicsResults(results) {
    const container = document.getElementById('anti-forensics-results');
    
    let html = `
        <div class="alert alert-info">
            <h5>Overall Risk Score: ${results.overall_risk_score}/100</h5>
            <p>Total Anomalies: ${results.total_anomalies}</p>
        </div>
    `;
    
    // Log gaps
    if (results.log_gaps && results.log_gaps.length > 0) {
        html += '<h6><i class="fas fa-clock"></i> Log Gaps Detected:</h6>';
        results.log_gaps.forEach(gap => {
            html += `
                <div class="card finding-card ${gap.severity.toLowerCase()} mb-2">
                    <div class="card-body">
                        <span class="severity-${gap.severity.toLowerCase()}">${gap.severity}</span> - 
                        ${gap.description}
                        <br><small>Risk Score: ${gap.risk_score}/100</small>
                    </div>
                </div>
            `;
        });
    }
    
    // Mass deletions
    if (results.mass_deletions && results.mass_deletions.length > 0) {
        html += '<h6 class="mt-3"><i class="fas fa-trash"></i> Mass Deletion Events:</h6>';
        results.mass_deletions.forEach(deletion => {
            html += `
                <div class="card finding-card ${deletion.severity.toLowerCase()} mb-2">
                    <div class="card-body">
                        <span class="severity-${deletion.severity.toLowerCase()}">${deletion.severity}</span> - 
                        ${deletion.description}
                        <br><small>Risk Score: ${deletion.risk_score}/100</small>
                    </div>
                </div>
            `;
        });
    }
    
    // Timestamp manipulations
    if (results.timestamp_manipulations && results.timestamp_manipulations.length > 0) {
        html += '<h6 class="mt-3"><i class="fas fa-clock"></i> Timestamp Anomalies:</h6>';
        results.timestamp_manipulations.forEach(manip => {
            html += `
                <div class="card finding-card ${manip.severity.toLowerCase()} mb-2">
                    <div class="card-body">
                        <span class="severity-${manip.severity.toLowerCase()}">${manip.severity}</span> - 
                        ${manip.description}
                        <br><small>${manip.event}</small>
                    </div>
                </div>
            `;
        });
    }
    
    container.innerHTML = html;
}

// Submit process list for memory analysis
async function submitProcessList() {
    const processListText = document.getElementById('process-list-input').value;
    
    if (!processListText.trim()) {
        showAlert('warning', 'Please enter process list data');
        return;
    }
    
    try {
        const processes = JSON.parse(processListText);
        await analyzeMemory(processes);
    } catch (error) {
        showAlert('danger', 'Invalid JSON format: ' + error.message);
    }
}

// Upload and analyze memory dump with Volatility
async function uploadMemoryDump() {
    const fileInput = document.getElementById('memory-dump-input');
    const file = fileInput.files[0];
    
    if (!file) {
        showAlert('warning', 'Please select a memory dump file');
        return;
    }
    
    showLoading('Uploading memory dump... This may take several minutes for Volatility analysis');
    
    const formData = new FormData();
    formData.append('file', file);
    
    try {
        const response = await fetch('/api/analyze-memory-dump', {
            method: 'POST',
            body: formData
        });
        
        const data = await response.json();
        
        if (data.success) {
            currentCase.memoryResults = data.memory_analysis;
            displayMemoryResults(data.memory_analysis);
            updateMetrics(null, null, data.memory_analysis);
            showAlert('success', `Memory analysis complete! Analyzed ${data.total_processes} processes using Volatility 3`);
        } else {
            showAlert('danger', data.error || 'Memory analysis failed');
            if (data.suggestion) {
                console.log('Suggestion: ' + data.suggestion);
            }
        }
    } catch (error) {
        showAlert('danger', 'Memory analysis failed: ' + error.message);
    }
    
    fileInput.value = '';
}

// Show process input area
function showProcessInput() {
    const memoryTab = document.querySelector('a[href="#memory-tab"]');
    if (memoryTab) {
        memoryTab.click();
    }
    setTimeout(() => {
        document.getElementById('process-list-input').focus();
    }, 300);
}

// Analyze memory
async function analyzeMemory(processes) {
    showLoading('Analyzing memory...');
    
    try {
        const response = await fetch('/api/analyze-memory', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ processes })
        });
        
        const data = await response.json();
        
        if (data.success) {
            currentCase.memoryResults = data.memory_analysis;
            displayMemoryResults(data.memory_analysis);
            updateMetrics(null, null, data.memory_analysis);
            showAlert('success', 'Memory analysis complete');
        }
    } catch (error) {
        showAlert('danger', 'Memory analysis failed: ' + error.message);
    }
}

// Display memory analysis results
function displayMemoryResults(results) {
    const container = document.getElementById('memory-results');
    
    let html = `
        <div class="alert alert-info">
            <h5>Memory Analysis Summary</h5>
            <p>Total Processes: ${results.total_processes}</p>
            <p>Suspicious Processes: ${results.suspicious_processes.length}</p>
            <p>Risk Score: ${results.risk_score}/100</p>
        </div>
    `;
    
    if (results.suspicious_processes && results.suspicious_processes.length > 0) {
        html += '<h6><i class="fas fa-exclamation-triangle"></i> Suspicious Processes:</h6>';
        
        results.suspicious_processes.forEach(proc => {
            html += `
                <div class="process-item suspicious">
                    <strong>${proc.process_name}</strong> 
                    <span class="badge bg-danger">${proc.severity}</span>
                    <span class="badge bg-secondary">PID: ${proc.pid}</span>
                    <span class="badge bg-warning text-dark">Score: ${proc.suspicion_score}</span>
                    <br>
                    <small>Path: ${proc.path || 'N/A'}</small>
                    <ul class="mt-2">
                        ${proc.reasons.map(r => `<li><small>${r}</small></li>`).join('')}
                    </ul>
                </div>
            `;
        });
    }
    
    container.innerHTML = html;
}

// Run AI analysis
async function runAIAnalysis() {
    showLoading('Running AI correlation analysis...');
    
    try {
        const response = await fetch('/api/ai-analysis', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                anti_forensics_results: currentCase.antiForensicsResults || {},
                memory_results: currentCase.memoryResults || {}
            })
        });
        
        const data = await response.json();
        
        if (data.success) {
            currentCase.aiAnalysis = data;
            displayAIResults(data);
            updateRiskMetric(data.correlation.risk_rating);
            showAlert('success', 'AI analysis complete');
        }
    } catch (error) {
        showAlert('danger', 'AI analysis failed: ' + error.message);
    }
}

// Display AI analysis results
function displayAIResults(data) {
    const container = document.getElementById('ai-results');
    
    const correlation = data.correlation;
    
    let html = `
        <div class="ai-insight">
            <h5><i class="fas fa-brain"></i> AI Correlation Analysis</h5>
            <div class="alert alert-${getRiskClass(correlation.risk_rating)}">
                <strong>Risk Rating: ${correlation.risk_rating}</strong>
                <br>Confidence: ${correlation.confidence}%
            </div>
        </div>
        
        <div class="card mb-3">
            <div class="card-header">Attack Narrative</div>
            <div class="card-body">
                <p>${correlation.attack_narrative || 'No narrative available'}</p>
            </div>
        </div>
    `;
    
    if (correlation.iocs && correlation.iocs.length > 0) {
        html += `
            <div class="card mb-3">
                <div class="card-header">Indicators of Compromise (IOCs)</div>
                <div class="card-body">
                    <ul>
                        ${correlation.iocs.map(ioc => `<li>${ioc}</li>`).join('')}
                    </ul>
                </div>
            </div>
        `;
    }
    
    if (correlation.recommendations && correlation.recommendations.length > 0) {
        html += `
            <div class="card">
                <div class="card-header">Recommendations</div>
                <div class="card-body">
                    <ol>
                        ${correlation.recommendations.map(rec => `<li>${rec}</li>`).join('')}
                    </ol>
                </div>
            </div>
        `;
    }
    
    container.innerHTML = html;
}

// Generate report
async function generateReport() {
    if (!currentCase.caseId) {
        showAlert('warning', 'Please initialize a case first');
        return;
    }
    
    showLoading('Generating report...');
    
    try {
        const response = await fetch('/api/generate-report', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                evidence_summary: `Case ${currentCase.caseId} - Forensic Investigation`,
                timeline_stats: currentCase.timelineStats || {},
                anti_forensics_results: currentCase.antiForensicsResults || {},
                memory_results: currentCase.memoryResults || {},
                ai_correlation: currentCase.aiAnalysis?.correlation || {}
            })
        });
        
        const data = await response.json();
        
        if (data.success) {
            showAlert('success', 'Report generated successfully! <a href="/api/download-report/' + 
                     data.pdf_report + '" class="btn btn-sm btn-primary ms-2">Download PDF</a>');
        }
    } catch (error) {
        showAlert('danger', 'Report generation failed: ' + error.message);
    }
}

// Update metrics
function updateMetrics(timelineStats, antiForensicsResults, memoryResults) {
    if (timelineStats) {
        document.getElementById('metric-events').textContent = timelineStats.total_events || 0;
    }
    
    if (antiForensicsResults) {
        document.getElementById('metric-anomalies').textContent = antiForensicsResults.total_anomalies || 0;
    }
    
    if (memoryResults) {
        document.getElementById('metric-suspicious').textContent = 
            memoryResults.suspicious_processes?.length || 0;
    }
}

// Update risk metric
function updateRiskMetric(riskLevel) {
    const metricElement = document.getElementById('metric-risk');
    metricElement.textContent = riskLevel;
    metricElement.className = `text-${getRiskClass(riskLevel)}`;
}

// Helper functions
function showAlert(type, message) {
    // You can implement a toast notification system here
    console.log(`[${type.toUpperCase()}] ${message}`);
}

function showLoading(message) {
    console.log('Loading: ' + message);
}

function truncate(str, length) {
    return str.length > length ? str.substring(0, length) + '...' : str;
}

function getRiskClass(riskLevel) {
    if (riskLevel === 'HIGH') return 'danger';
    if (riskLevel === 'MEDIUM') return 'warning';
    return 'success';
}

async function updateCaseInfo() {
    try {
        const response = await fetch('/api/case-info');
        const data = await response.json();
        
        const caseInfoDiv = document.getElementById('case-info');
        if (data.case_id) {
            caseInfoDiv.innerHTML = `
                <small class="text-muted">
                    Files: ${data.files_uploaded}<br>
                    Timeline: ${data.has_timeline ? 'Built' : 'Pending'}
                </small>
            `;
        }
    } catch (error) {
        console.error('Failed to update case info:', error);
    }
}

// Initialize on page load
document.addEventListener('DOMContentLoaded', function() {
    console.log('Forensic Investigation System Loaded');
});
