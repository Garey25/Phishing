<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PhishGuard — Phishing URL Detector</title>
    <meta name="description" content="Analyze any URL for phishing indicators using 13 heuristic checks.">
    <link rel="stylesheet" href="style.css">
</head>
<body>

<div class="container">

    <!-- Header -->
    <header class="header">
        <h1>🛡️ Phishing URL Detector</h1>
        <p>Paste any URL below to check it for phishing, spoofing, or social engineering threats.</p>
    </header>

    <!-- Scanner -->
    <div class="card">
        <div class="input-row">
            <input
                type="text"
                id="urlInput"
                placeholder="https://example.com or paste a suspicious URL…"
                autocomplete="off"
                autocorrect="off"
                autocapitalize="off"
                spellcheck="false"
                aria-label="URL to analyze"
            >
            <button id="analyzeBtn">Scan URL</button>
        </div>
        <p class="input-note">🔒 Analysis runs on the server — your URL is not sent to any third party.</p>
    </div>

    <!-- Sample URLs -->
    <div class="card">
        <div class="samples-label">Try a sample</div>
        <div class="samples-wrap">
            <span class="pill phish" data-url="http://secure-paypal-login-verify.xyz/account/update">🔴 paypal-phish</span>
            <span class="pill phish" data-url="http://192.168.10.25/secure/banking/signin.php">🔴 ip-based</span>
            <span class="pill phish" data-url="http://login.secure.apple.com.id-verify.tk/account/signin">🔴 apple-spoof</span>
            <span class="pill phish" data-url="http://netfl1x-account.support/billing/confirm-payment">🔴 netflix-typo</span>
            <span class="pill safe"  data-url="https://www.google.com">✅ google.com</span>
            <span class="pill safe"  data-url="https://github.com/login">✅ github.com</span>
            <span class="pill safe"  data-url="https://www.paypal.com/signin">✅ paypal.com</span>
        </div>
    </div>

    <!-- Loading -->
    <div id="loadingState">
        <div class="spinner"></div>
        <div class="loading-text">Scanning URL…</div>
    </div>

    <!-- Results -->
    <section id="resultsSection" aria-live="polite">

        <!-- Score Banner -->
        <div class="score-banner" id="scoreBanner">
            <div class="score-circle">
                <div class="score-num" id="scoreNum">0</div>
                <div class="score-den">/100</div>
            </div>
            <div class="score-info">
                <div class="verdict" id="verdictText"></div>
                <div class="verdict-url" id="verdictUrl"></div>
                <div class="verdict-desc" id="verdictDesc"></div>
            </div>
        </div>

        <!-- URL Details -->
        <div class="card">
            <div class="section-label">URL Breakdown</div>
            <div class="details-grid" id="detailsGrid"></div>
        </div>

        <!-- Threat Flags -->
        <div class="card">
            <div class="section-label">Threat Indicators</div>
            <div id="flagsContainer"></div>
        </div>

    </section>

    <!-- Scan History -->
    <section id="historySection">
        <div class="card">
            <div class="history-header">
                <div class="section-label" style="margin-bottom:0; border-bottom:none;">Scan History</div>
                <button class="clear-all-btn" id="clearAllBtn">Clear All</button>
            </div>
            <div class="history-list" id="historyList"></div>
        </div>
    </section>

    <!-- Footer -->
    <footer class="footer">
        <p>PhishGuard · 13 threat checks · DNS validation · Brand spoofing detection</p>
        <p style="margin-top:4px;">For enterprise use, combine with Google Safe Browsing API for live threat intelligence.</p>
    </footer>

</div>

<script src="script.js"></script>
</body>
</html>
