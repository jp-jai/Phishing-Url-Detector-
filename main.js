let uploadedFiles = [];
let currentCaseId = null;

function uploadFiles() {
    const fileInput = document.getElementById('fileInput');
    const fileType = document.getElementById('fileType').value;
    
    if (fileInput.files.length === 0) {
        alert('Please select files to upload');
        return;
    }
    
    const formData = new FormData();
    for (let i = 0; i < fileInput.files.length; i++) {
        formData.append('files[]', fileInput.files[i]);
    }
    formData.append('file_types', fileType);
    
    fetch('/upload', {
        method: 'POST',
        body: formData
    })
    .then(response => response.json())
    .then(data => {
        if (data.error) {
            alert('Error: ' + data.error);
            return;
        }
        
        uploadedFiles = uploadedFiles.concat(data.files);
        updateFileList();
        document.getElementById('analyzeBtn').disabled = false;
        fileInput.value = '';
    })
    .catch(error => {
        console.error('Error:', error);
        alert('Upload failed: ' + error);
    });
}

function updateFileList() {
    const fileList = document.getElementById('fileList');
    fileList.innerHTML = '';
    
    uploadedFiles.forEach((file, index) => {
        const li = document.createElement('li');
        li.className = 'list-group-item d-flex justify-content-between align-items-center';
        li.innerHTML = `
            <span><i class="fas fa-file"></i> ${file.filename.split('_').slice(1).join('_')}</span>
            <span class="badge bg-${file.type === 'logs' ? 'primary' : 'danger'}">${file.type}</span>
        `;
        fileList.appendChild(li);
    });
}

function startAnalysis() {
    if (uploadedFiles.length === 0) {
        alert('Please upload files first');
        return;
    }
    
    // Show loading
    document.getElementById('welcomeMessage').style.display = 'none';
    document.getElementById('loadingSpinner').style.display = 'block';
    document.getElementById('resultsContainer').style.display = 'none';
    document.getElementById('analyzeBtn').disabled = true;
    
    fetch('/analyze', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({
            files: uploadedFiles
        })
    })
    .then(response => response.json())
    .then(data => {
        if (data.error) {
            alert('Analysis Error: ' + data.error);
            console.error(data.traceback);
            document.getElementById('loadingSpinner').style.display = 'none';
            document.getElementById('analyzeBtn').disabled = false;
            return;
        }
        
        currentCaseId = data.case_id;
        displayResults(data.results);
        
        document.getElementById('loadingSpinner').style.display = 'none';
        document.getElementById('resultsContainer').style.display = 'block';
        document.getElementById('analyzeBtn').disabled = false;
    })
    .catch(error => {
        console.error('Error:', error);
        alert('Analysis failed: ' + error);
        document.getElementById('loadingSpinner').style.display = 'none';
        document.getElementById('analyzeBtn').disabled = false;
    });
}

function displayResults(results) {
    // Display risk score
    const riskScore = Math.round(results.overall_risk_score);
    document.getElementById('riskScore').textContent = riskScore;
    document.getElementById('riskLevel').textContent = getRiskLevel(riskScore);
    document.getElementById('riskCard').style.display = 'block';
    
    // Update risk card color
    const riskCard = document.getElementById('riskCard');
    riskCard.querySelector('.card-header').className = 'card-header text-white ' + getRiskColor(riskScore);
    
    // Display timeline results
    displayTimelineResults(results.timeline);
    
    // Display anti-forensics results
    displayAntiForensicsResults(results.anti_forensics);
    
    // Display memory results
    displayMemoryResults(results.memory);
    
    // Display correlation
    displayCorrelation(results.correlation);
}

function displayTimelineResults(timeline) {
    const container = document.getElementById('timelineResults');
    const summary = timeline.summary || {};
    
    let html = `
        <div class="row mb-3">
            <div class="col-md-4">
                <div class="stat-box">
                    <h4>${summary.total_events || 0}</h4>
                    <p>Total Events</p>
                </div>
            </div>
            <div class="col-md-4">
                <div class="stat-box">
                    <h4>${timeline.gaps ? timeline.gaps.length : 0}</h4>
                    <p>Suspicious Gaps</p>
                </div>
            </div>
            <div class="col-md-4">
                <div class="stat-box">
                    <h4>${timeline.mass_events ? timeline.mass_events.length : 0}</h4>
                    <p>Mass Events</p>
                </div>
            </div>
        </div>
    `;
    
    // Display gaps
    if (timeline.gaps && timeline.gaps.length > 0) {
        html += '<h6><i class="fas fa-exclamation-triangle"></i> Detected Gaps:</h6>';
        timeline.gaps.slice(0, 5).forEach(gap => {
            html += `
                <div class="gap-item">
                    <strong>${gap.severity}</strong>: ${gap.duration_minutes.toFixed(0)} minute gap<br>
                    <small>${gap.gap_start} → ${gap.gap_end}</small>
                </div>
            `;
        });
    }
    
    // AI Analysis
    if (timeline.ai_analysis) {
        html += '<hr><h6><i class="fas fa-robot"></i> AI Analysis:</h6>';
        html += `<div class="ai-analysis">${timeline.ai_analysis}</div>`;
    }
    
    container.innerHTML = html;
}

function displayAntiForensicsResults(antiForensics) {
    const container = document.getElementById('antiForensicsResults');
    
    let html = `
        <div class="row mb-3">
            <div class="col-md-6">
                <div class="stat-box">
                    <h4>${antiForensics.total_anomalies || 0}</h4>
                    <p>Total Anomalies</p>
                </div>
            </div>
            <div class="col-md-6">
                <div class="stat-box">
                    <h4>${antiForensics.risk_score || 0}/100</h4>
                    <p>Tampering Risk Score</p>
                </div>
            </div>
        </div>
    `;
    
    // Display anomalies
    if (antiForensics.anomalies && antiForensics.anomalies.length > 0) {
        html += '<h6><i class="fas fa-bug"></i> Detected Anomalies:</h6>';
        antiForensics.anomalies.slice(0, 5).forEach(anom => {
            html += `
                <div class="anomaly-item ${anom.severity.toLowerCase()}">
                    <span class="badge bg-${getSeverityColor(anom.severity)}">${anom.severity}</span>
                    <strong>${anom.type}</strong><br>
                    ${anom.description}
                </div>
            `;
        });
    }
    
    // AI Analysis
    if (antiForensics.ai_analysis) {
        html += '<hr><h6><i class="fas fa-robot"></i> AI Analysis:</h6>';
        html += `<div class="ai-analysis">${antiForensics.ai_analysis}</div>`;
    }
    
    container.innerHTML = html;
}

function displayMemoryResults(memory) {
    const container = document.getElementById('memoryResults');
    
    let html = `
        <div class="row mb-3">
            <div class="col-md-6">
                <div class="stat-box">
                    <h4>${memory.total_suspicious || 0}</h4>
                    <p>Suspicious Processes</p>
                </div>
            </div>
            <div class="col-md-6">
                <div class="stat-box">
                    <h4>${memory.risk_score || 0}/100</h4>
                    <p>Memory Risk Score</p>
                </div>
            </div>
        </div>
    `;
    
    // Display suspicious processes
    if (memory.suspicious_processes && memory.suspicious_processes.length > 0) {
        html += '<h6><i class="fas fa-exclamation-circle"></i> Suspicious Processes:</h6>';
        memory.suspicious_processes.slice(0, 5).forEach(proc => {
            html += `
                <div class="process-item">
                    <span class="badge bg-${getSeverityColor(proc.severity)}">${proc.severity}</span>
                    <strong>${proc.process_name}</strong> (PID: ${proc.pid})<br>
                    <small>${proc.reasons.join(', ')}</small>
                </div>
            `;
        });
    } else {
        html += '<p class="text-muted">No memory analysis data available. Upload a process list file to analyze memory artifacts.</p>';
    }
    
    // AI Analysis
    if (memory.ai_analysis) {
        html += '<hr><h6><i class="fas fa-robot"></i> AI Analysis:</h6>';
        html += `<div class="ai-analysis">${memory.ai_analysis}</div>`;
    }
    
    container.innerHTML = html;
}

function displayCorrelation(correlation) {
    const container = document.getElementById('correlationResults');
    
    if (correlation) {
        container.innerHTML = `<div class="ai-analysis">${correlation}</div>`;
    } else {
        container.innerHTML = '<p class="text-muted">No correlation analysis available</p>';
    }
}

function getRiskLevel(score) {
    if (score >= 86) return 'CRITICAL';
    if (score >= 61) return 'HIGH';
    if (score >= 31) return 'MEDIUM';
    return 'LOW';
}

function getRiskColor(score) {
    if (score >= 86) return 'bg-purple';
    if (score >= 61) return 'bg-danger';
    if (score >= 31) return 'bg-warning';
    return 'bg-success';
}

function getSeverityColor(severity) {
    const colors = {
        'CRITICAL': 'danger',
        'HIGH': 'danger',
        'MEDIUM': 'warning',
        'LOW': 'info'
    };
    return colors[severity] || 'secondary';
}

function downloadReport() {
    if (!currentCaseId) {
        alert('No analysis available to report');
        return;
    }
    
    window.location.href = `/report/${currentCaseId}`;
}
