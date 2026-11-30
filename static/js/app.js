// app.js - Frontend logic for MMD

// Global state
let currentPage = 1;
let historyPerPage = 20;
let analysis_history = [];

// DOM Elements
const analyzeForm = document.getElementById('analyzeForm');
const messageInput = document.getElementById('messageInput');
const charCount = document.getElementById('charCount');
const analyzeBtn = document.getElementById('analyzeBtn');
const loadingIndicator = document.getElementById('loadingIndicator');
const resultsContainer = document.getElementById('resultsContainer');
const errorContainer = document.getElementById('errorContainer');

// Initialize on page load
document.addEventListener('DOMContentLoaded', () => {
    initializeEventListeners();
    refreshQuotas();
    loadHistory();
});

// Event Listeners
function initializeEventListeners() {
    // Form submission
    analyzeForm.addEventListener('submit', handleAnalyze);
    
    // Character count
    messageInput.addEventListener('input', updateCharCount);
    
    // Tab switching
    document.querySelectorAll('.tab-btn').forEach(btn => {
        btn.addEventListener('click', switchTab);
    });
}

// Update character count
function updateCharCount() {
    const count = messageInput.value.length;
    charCount.textContent = count;
    
    if (count > 50000) {
        messageInput.value = messageInput.value.substring(0, 50000);
        charCount.textContent = '50000';
    }
}

// Handle message analysis
async function handleAnalyze(e) {
    e.preventDefault();
    
    const message = messageInput.value.trim();
    
    if (!message) {
        showError('Please enter a message to analyze');
        return;
    }
    
    if (message.length > 50000) {
        showError('Message is too long (max 50000 characters)');
        return;
    }
    
    // Show loading
    loadingIndicator.classList.remove('hidden');
    resultsContainer.classList.add('hidden');
    errorContainer.classList.add('hidden');
    analyzeBtn.disabled = true;
    
    try {
        const response = await fetch('/api/analyze', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ message })
        });
        
        const data = await response.json();
        
        if (!data.success) {
            throw new Error(data.error || 'Analysis failed');
        }
        
        // Display results
        displayResults(data.result);
        
        // Refresh history and quotas
        loadHistory();
        refreshQuotas();
        
    } catch (error) {
        showError(`Error: ${error.message}`);
    } finally {
        loadingIndicator.classList.add('hidden');
        analyzeBtn.disabled = false;
    }
}

// Display analysis results
function displayResults(result) {
    // Show results container
    resultsContainer.classList.remove('hidden');
    
    // Update verdict
    const verdict = result.verdict;
    const score = result.combined_score;
    const verdictBox = document.getElementById('verdictBox');
    
    let icon = '⏳';
    let verdictColor = 'verdict-suspicious';
    
    if (verdict === 'SAFE') {
        icon = '✅';
        verdictColor = 'verdict-safe';
    } else if (verdict === 'SUSPICIOUS') {
        icon = '⚠️';
        verdictColor = 'verdict-suspicious';
    } else if (verdict === 'MALICIOUS') {
        icon = '❌';
        verdictColor = 'verdict-malicious';
    }
    
    // Update verdict styling
    verdictBox.className = `verdict-box ${verdictColor}`;
    
    document.getElementById('verdictIcon').textContent = icon;
    document.getElementById('verdictText').textContent = verdict;
    document.getElementById('verdictDesc').textContent = getVerdictDescription(verdict, score);
    document.getElementById('scoreDisplay').textContent = Math.round(score);
    
    // Update details
    document.getElementById('statusValue').textContent = verdict;
    document.getElementById('confidenceValue').textContent = result.confidence.toUpperCase();
    document.getElementById('timestampValue').textContent = new Date(result.timestamp).toLocaleString();
    
    // Update analysis tab
    const geminiScore = result.gemini_score;
    const vtMax = result.vt_max;
    
    document.getElementById('geminiBar').style.width = `${Math.min(geminiScore, 100)}%`;
    document.getElementById('geminiScore').textContent = `Score: ${geminiScore} / 100`;
    
    document.getElementById('vtBar').style.width = `${Math.min(vtMax, 100)}%`;
    document.getElementById('vtScore').textContent = `Max: ${vtMax} / 100`;
    
    document.getElementById('combinedScoreText').textContent = `${Math.round(score)} / 100`;
    
    // Update URLs & IPs tab
    const urlsList = document.getElementById('urlsList');
    const ipsList = document.getElementById('ipsList');
    
    document.getElementById('urlCount').textContent = result.urls_found.length;
    document.getElementById('ipCount').textContent = result.ips_found.length;
    
    urlsList.innerHTML = '';
    if (result.urls_found.length > 0) {
        result.urls_found.forEach(url => {
            const urlScan = result.url_scans.find(s => s.url === url);
            const score = urlScan ? urlScan.score : 0;
            const cached = urlScan ? urlScan.cached : false;
            
            const item = document.createElement('div');
            item.className = 'ioc-item';
            item.innerHTML = `
                <span class="ioc-item-label">${escapeHtml(url)}</span>
                <span class="ioc-item-value">${score}/100</span>
                ${cached ? '<span class="ioc-item-status">cached</span>' : ''}
            `;
            urlsList.appendChild(item);
        });
    } else {
        urlsList.innerHTML = '<p class="empty-message">No URLs found</p>';
    }
    
    ipsList.innerHTML = '';
    if (result.ips_found.length > 0) {
        result.ips_found.forEach(ip => {
            const ipScan = result.ip_scans.find(s => s.ip === ip);
            const score = ipScan ? ipScan.score : 0;
            const cached = ipScan ? ipScan.cached : false;
            
            const item = document.createElement('div');
            item.className = 'ioc-item';
            item.innerHTML = `
                <span class="ioc-item-label">${escapeHtml(ip)}</span>
                <span class="ioc-item-value">${score}/100</span>
                ${cached ? '<span class="ioc-item-status">cached</span>' : ''}
            `;
            ipsList.appendChild(item);
        });
    } else {
        ipsList.innerHTML = '<p class="empty-message">No IP addresses found</p>';
    }
    
    // Update Scores tab
    const vtScoresList = document.getElementById('vtScoresList');
    const ipScoresList = document.getElementById('ipScoresList');
    
    vtScoresList.innerHTML = '';
    if (result.url_scans.length > 0) {
        result.url_scans.forEach(scan => {
            const status = scan.status || (scan.cached ? 'cached' : 'scanned');
            const item = document.createElement('div');
            item.className = 'score-item';
            item.innerHTML = `
                <span class="score-item-label">${escapeHtml(scan.url)}</span>
                <span class="score-item-value">${scan.score}/100</span>
                <span class="score-item-status">${status}</span>
            `;
            vtScoresList.appendChild(item);
        });
    } else {
        vtScoresList.innerHTML = '<p class="empty-message">No URL scans</p>';
    }
    
    ipScoresList.innerHTML = '';
    if (result.ip_scans.length > 0) {
        result.ip_scans.forEach(scan => {
            const status = scan.status || (scan.cached ? 'cached' : 'scanned');
            const item = document.createElement('div');
            item.className = 'score-item';
            item.innerHTML = `
                <span class="score-item-label">${escapeHtml(scan.ip)}</span>
                <span class="score-item-value">${scan.score}/100</span>
                <span class="score-item-status">${status}</span>
            `;
            ipScoresList.appendChild(item);
        });
    } else {
        ipScoresList.innerHTML = '<p class="empty-message">No IP scans</p>';
    }
}

// Get verdict description
function getVerdictDescription(verdict, score) {
    if (verdict === 'SAFE') {
        return 'No significant threat indicators detected';
    } else if (verdict === 'SUSPICIOUS') {
        return 'Some suspicious indicators present - review with caution';
    } else if (verdict === 'MALICIOUS') {
        return 'High-confidence threat detected - likely malicious';
    }
    return 'Analyzing...';
}

// Switch tabs
function switchTab(e) {
    const tabName = e.target.dataset.tab;
    
    // Remove active class from all tabs and content
    document.querySelectorAll('.tab-btn').forEach(btn => btn.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(content => content.classList.remove('active'));
    
    // Add active class to clicked tab and corresponding content
    e.target.classList.add('active');
    document.getElementById(`${tabName}-tab`).classList.add('active');
}

// Refresh quotas
async function refreshQuotas() {
    try {
        const response = await fetch('/api/quotas');
        const data = await response.json();
        
        if (!data.success) {
            throw new Error(data.error);
        }
        
        // Update VirusTotal quotas
        const vt = data.virustotal;
        document.getElementById('vtDailyUsed').textContent = vt.daily.used;
        document.getElementById('vtDailyLimit').textContent = vt.daily.limit;
        document.getElementById('vtDailyPercent').textContent = `${vt.daily.percentage}%`;
        document.getElementById('vtDailyBar').style.width = `${vt.daily.percentage}%`;
        
        document.getElementById('vtMinuteUsed').textContent = vt.minute.used;
        document.getElementById('vtMinuteLimit').textContent = vt.minute.limit;
        document.getElementById('vtMinutePercent').textContent = `${vt.minute.percentage}%`;
        document.getElementById('vtMinuteBar').style.width = `${vt.minute.percentage}%`;
        
        document.getElementById('vtReset').textContent = new Date(vt.reset).toLocaleString();
        
        // Update Gemini quotas
        const gemini = data.gemini;
        document.getElementById('geminiDailyUsed').textContent = gemini.daily.used;
        document.getElementById('geminiDailyLimit').textContent = gemini.daily.limit;
        document.getElementById('geminiDailyPercent').textContent = `${gemini.daily.percentage}%`;
        document.getElementById('geminiDailyBar').style.width = `${gemini.daily.percentage}%`;
        
        document.getElementById('geminiMinuteUsed').textContent = gemini.minute.used;
        document.getElementById('geminiMinuteLimit').textContent = gemini.minute.limit;
        document.getElementById('geminiMinutePercent').textContent = `${gemini.minute.percentage}%`;
        document.getElementById('geminiMinuteBar').style.width = `${gemini.minute.percentage}%`;
        
        document.getElementById('geminiReset').textContent = new Date(gemini.reset).toLocaleString();
        
        // Update header status
        document.querySelector('.stat-value').textContent = `VT: ${vt.daily.remaining}/${vt.daily.limit} | Gemini: ${gemini.daily.remaining}/${gemini.daily.limit}`;
        document.querySelector('.stat-value').classList.remove('loading');
        
    } catch (error) {
        console.error('Error refreshing quotas:', error);
        document.querySelector('.stat-value').textContent = 'Error loading quotas';
    }
}

// Load history
async function loadHistory() {
    try {
        const skip = (currentPage - 1) * historyPerPage;
        const response = await fetch(`/api/history?limit=${historyPerPage}&offset=${skip}`);
        const data = await response.json();
        
        if (!data.success) {
            throw new Error(data.error);
        }
        
        analysis_history = data.history;
        const historyList = document.getElementById('historyList');
        
        if (analysis_history.length === 0) {
            historyList.innerHTML = '<p class="empty-message">No analyses yet</p>';
            document.getElementById('prevBtn').disabled = true;
            document.getElementById('nextBtn').disabled = true;
            document.getElementById('pageInfo').textContent = 'No data';
            return;
        }
        
        historyList.innerHTML = '';
        analysis_history.forEach(item => {
            const verdictClass = item.verdict.toLowerCase();
            const element = document.createElement('div');
            element.className = 'history-item';
            element.innerHTML = `
                <div class="history-info">
                    <div class="history-message">"${escapeHtml(item.message)}"</div>
                    <div class="history-timestamp">${new Date(item.timestamp).toLocaleString()}</div>
                </div>
                <div style="display: flex; align-items: center; gap: 10px;">
                    <span class="history-verdict ${verdictClass}">${item.verdict}</span>
                    <span style="color: var(--text-tertiary);">${Math.round(item.score)}/100</span>
                    <button class="btn btn-small" onclick="deleteHistoryItem(${item.id})" title="Delete">🗑️</button>
                </div>
            `;
            element.addEventListener('click', () => viewHistoryDetail(item.id));
            historyList.appendChild(element);
        });
        
        // Update pagination
        document.getElementById('pageInfo').textContent = `Page ${currentPage}`;
        document.getElementById('prevBtn').disabled = currentPage === 1;
        document.getElementById('nextBtn').disabled = analysis_history.length < historyPerPage;
        
    } catch (error) {
        console.error('Error loading history:', error);
    }
}

// Pagination
function prevPage() {
    if (currentPage > 1) {
        currentPage--;
        loadHistory();
        window.scrollTo(0, document.querySelector('.history-section').offsetTop - 100);
    }
}

function nextPage() {
    currentPage++;
    loadHistory();
    window.scrollTo(0, document.querySelector('.history-section').offsetTop - 100);
}

// View history detail
async function viewHistoryDetail(id) {
    try {
        const response = await fetch(`/api/history/${id}`);
        const data = await response.json();
        
        if (data.success) {
            displayResults(data.result.analysis);
            messageInput.value = data.result.input_message;
            updateCharCount();
            window.scrollTo(0, 0);
        }
    } catch (error) {
        showError(`Error loading history detail: ${error.message}`);
    }
}

// Delete history item
async function deleteHistoryItem(id) {
    if (!confirm('Are you sure you want to delete this analysis?')) {
        return;
    }
    
    try {
        const response = await fetch(`/api/history/${id}`, {
            method: 'DELETE'
        });
        const data = await response.json();
        
        if (data.success) {
            loadHistory();
        } else {
            showError(data.error);
        }
    } catch (error) {
        showError(`Error deleting history: ${error.message}`);
    }
}

// Error handling
function showError(message) {
    errorContainer.classList.remove('hidden');
    document.getElementById('errorText').textContent = message;
    resultsContainer.classList.add('hidden');
    loadingIndicator.classList.add('hidden');
}

function closeError() {
    errorContainer.classList.add('hidden');
}

// Utility functions
function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// Auto-refresh quotas every 30 seconds
setInterval(refreshQuotas, 30000);
