// ============================================================
//  PhishGuard — Frontend Logic (Simple Version)
// ============================================================

const urlInput       = document.getElementById('urlInput');
const analyzeBtn     = document.getElementById('analyzeBtn');
const loadingState   = document.getElementById('loadingState');
const resultsSection = document.getElementById('resultsSection');
const historySection = document.getElementById('historySection');
const historyList    = document.getElementById('historyList');
const clearAllBtn    = document.getElementById('clearAllBtn');

let scanHistory = JSON.parse(localStorage.getItem('phishguard_history') || '[]');

// ── Risk helpers ─────────────────────────────────────────────
function getRiskClass(score) {
    if (score >= 70) return 'danger';
    if (score >= 40) return 'warning';
    if (score >= 15) return 'caution';
    return 'safe';
}

function getRiskColor(score) {
    if (score >= 70) return '#dc2626';
    if (score >= 40) return '#ea580c';
    if (score >= 15) return '#ca8a04';
    return '#16a34a';
}

function getRiskLabel(score) {
    if (score >= 70) return '☠️ High Risk — Likely Phishing';
    if (score >= 40) return '⚠️ Suspicious — Proceed with Caution';
    if (score >= 15) return '⚡ Low Risk — Minor Issues Detected';
    return '✅ Safe — No Threats Detected';
}

function getRiskDesc(score, flagCount) {
    if (score >= 70) return `This URL shows ${flagCount} red flag(s) strongly associated with phishing. Do not visit this link.`;
    if (score >= 40) return `This URL has ${flagCount} suspicious indicator(s). It may be malicious — verify before clicking.`;
    if (score >= 15) return `Minor anomalies found (${flagCount} flag(s)). The URL may still be legitimate — verify the source.`;
    return `No significant phishing indicators found. URL appears safe based on all checks.`;
}

// ── History ───────────────────────────────────────────────────
function renderHistory() {
    if (scanHistory.length === 0) {
        historySection.style.display = 'none';
        return;
    }
    historySection.style.display = 'block';
    historyList.innerHTML = '';

    // Show most recent first
    [...scanHistory].reverse().forEach((entry, idx) => {
        const realIdx = scanHistory.length - 1 - idx;
        const row = document.createElement('div');
        row.className = 'history-row';
        row.innerHTML = `
            <div class="h-dot" style="background:${entry.color}"></div>
            <div class="h-url" title="${entry.url}">${entry.url}</div>
            <div class="h-score" style="color:${entry.color}">${entry.score}/100</div>
            <div class="h-time">${entry.time}</div>
            <button class="h-del" data-index="${realIdx}" title="Delete this entry" aria-label="Delete">✕</button>
        `;
        // Click row to re-scan (but not the delete button)
        row.addEventListener('click', (e) => {
            if (e.target.classList.contains('h-del')) return;
            urlInput.value = entry.url;
            urlInput.scrollIntoView({ behavior: 'smooth' });
            urlInput.focus();
        });
        // Delete button
        row.querySelector('.h-del').addEventListener('click', (e) => {
            e.stopPropagation();
            deleteHistoryItem(realIdx);
        });
        historyList.appendChild(row);
    });
}

function deleteHistoryItem(index) {
    scanHistory.splice(index, 1);
    localStorage.setItem('phishguard_history', JSON.stringify(scanHistory));
    renderHistory();
}

function saveHistory(url, score) {
    const color = getRiskColor(score);
    const time  = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    // Remove duplicate if exists
    scanHistory = scanHistory.filter(h => h.url !== url);
    scanHistory.push({ url, score, color, time });
    if (scanHistory.length > 20) scanHistory.shift();
    localStorage.setItem('phishguard_history', JSON.stringify(scanHistory));
    renderHistory();
}

clearAllBtn.addEventListener('click', () => {
    if (!confirm('Clear all scan history?')) return;
    scanHistory = [];
    localStorage.removeItem('phishguard_history');
    renderHistory();
});

// ── Render Results ────────────────────────────────────────────
function renderResults(data, url) {
    const r     = data.result;
    const cls   = getRiskClass(r.riskScore);
    const color = getRiskColor(r.riskScore);

    resultsSection.style.display = 'block';

    // Score banner
    const banner = document.getElementById('scoreBanner');
    banner.className = `score-banner ${cls}`;
    document.getElementById('scoreNum').textContent  = r.riskScore;
    document.getElementById('verdictText').textContent = getRiskLabel(r.riskScore);
    document.getElementById('verdictText').style.color = color;
    document.getElementById('verdictUrl').textContent  = url;
    document.getElementById('verdictDesc').textContent = getRiskDesc(r.riskScore, r.flags.length);

    // URL details
    const detailsGrid = document.getElementById('detailsGrid');
    const detailMap = [
        ['Protocol',    r.details.scheme?.toUpperCase()],
        ['Host',        r.details.host],
        ['Root Domain', r.details.root_domain],
        ['Path',        r.details.path || '/'],
        ['URL Length',  `${r.details.url_length} chars`],
        ['Subdomains',  String(r.details.subdomain_count)],
        ['DNS Resolved',r.details.dns_resolved],
        ['HTTPS',       r.details.https],
    ];
    detailsGrid.innerHTML = '';
    detailMap.forEach(([key, val]) => {
        let cls = '';
        if (key === 'HTTPS')        cls = val === 'Yes' ? 'ok' : 'bad';
        if (key === 'DNS Resolved') cls = val === 'Yes' ? 'ok' : 'bad';
        const cell = document.createElement('div');
        cell.className = 'detail-cell';
        cell.innerHTML = `
            <div class="detail-key">${key}</div>
            <div class="detail-val ${cls}">${val ?? '—'}</div>
        `;
        detailsGrid.appendChild(cell);
    });

    // Flags
    const flagsContainer = document.getElementById('flagsContainer');
    flagsContainer.innerHTML = '';
    if (r.flags.length === 0) {
        flagsContainer.innerHTML = `<div class="no-threats">🛡️ No phishing indicators detected — all checks passed!</div>`;
    } else {
        const wrap = document.createElement('div');
        wrap.className = 'flags-wrap';
        r.flags.forEach((flag, i) => {
            const row = document.createElement('div');
            row.className = `flag-row ${flag.severity}`;
            row.style.animationDelay = `${i * 0.05}s`;
            row.innerHTML = `
                <div class="flag-emoji">${flag.icon}</div>
                <div class="flag-body">
                    <div class="flag-name">${flag.label}</div>
                    <div class="flag-desc">${flag.detail}</div>
                </div>
            `;
            wrap.appendChild(row);
        });
        flagsContainer.appendChild(wrap);
    }

    // Scroll to results
    setTimeout(() => resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' }), 80);

    // Save to history
    saveHistory(url, r.riskScore);
}

// ── Scan ──────────────────────────────────────────────────────
async function performScan(urlOverride) {
    const url = (urlOverride || urlInput.value).trim();
    if (!url) {
        urlInput.focus();
        urlInput.style.outline = '2px solid #dc2626';
        setTimeout(() => urlInput.style.outline = '', 1500);
        return;
    }

    resultsSection.style.display = 'none';
    loadingState.style.display   = 'block';
    analyzeBtn.disabled          = true;
    analyzeBtn.textContent       = 'Scanning…';

    try {
        const res  = await fetch('analyze.php', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url })
        });
        const data = await res.json();

        loadingState.style.display = 'none';

        if (!data.success) {
            alert(data.error || 'Something went wrong.');
            return;
        }
        renderResults(data, data.url || url);

    } catch (err) {
        loadingState.style.display = 'none';
        alert('Could not reach the server. Make sure Apache/PHP is running.');
        console.error(err);
    } finally {
        analyzeBtn.disabled    = false;
        analyzeBtn.textContent = 'Scan URL';
    }
}

// ── Events ────────────────────────────────────────────────────
analyzeBtn.addEventListener('click', () => performScan());
urlInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') performScan(); });
document.querySelectorAll('.pill').forEach(pill => {
    pill.addEventListener('click', () => {
        urlInput.value = pill.dataset.url;
        performScan(pill.dataset.url);
    });
});

// ── Init ──────────────────────────────────────────────────────
renderHistory();
urlInput.focus();
