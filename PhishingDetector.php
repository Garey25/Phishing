<?php

class PhishingDetector
{
    // High-risk keywords often found in phishing subdomains or paths
    private array $suspiciousKeywords = [
        'login', 'verify', 'secure', 'banking', 'signin', 'account',
        'update', 'paypal', 'netflix', 'microsoft', 'google', 'apple',
        'amazon', 'ebay', 'instagram', 'facebook', 'twitter', 'support',
        'helpdesk', 'password', 'confirm', 'wallet', 'crypto', 'bitcoin',
        'invoice', 'payment', 'billing', 'refund', 'prize', 'winner',
        'suspend', 'urgent', 'alert', 'security', 'authenticate'
    ];

    // Legitimate TLDs commonly spoofed — domains with these TLDs but suspicious keywords = higher risk
    private array $highRiskTLDs = [
        '.xyz', '.tk', '.ml', '.ga', '.cf', '.gq', '.pw',
        '.top', '.click', '.link', '.online', '.site', '.tech',
        '.buzz', '.rest', '.club', '.work', '.fun', '.live',
        '.stream', '.download', '.zip', '.review'
    ];

    // Brands commonly targeted by phishing campaigns
    private array $targetedBrands = [
        'paypal', 'netflix', 'microsoft', 'google', 'apple', 'amazon',
        'facebook', 'instagram', 'twitter', 'ebay', 'wellsfargo', 'chase',
        'bankofamerica', 'citibank', 'hsbc', 'barclays', 'linkedin', 'dropbox'
    ];

    /**
     * Analyzes a URL and returns a full risk report.
     *
     * @param string $url The URL to inspect.
     * @return array Assessment results.
     */
    public function analyzeUrl(string $url): array
    {
        // Sanitize input
        $url = trim($url);

        // 1. Validate URL format
        if (empty($url)) {
            return $this->buildResult(false, 0, ['No URL provided.'], []);
        }

        // Auto-prepend scheme if missing
        if (!preg_match('#^https?://#i', $url)) {
            $url = 'http://' . $url;
        }

        if (!filter_var($url, FILTER_VALIDATE_URL)) {
            return $this->buildResult(false, 100, ['Invalid URL format — cannot be parsed.'], []);
        }

        $flags   = [];
        $details = [];
        $score   = 0;

        $parsedUrl = parse_url($url);
        $scheme    = strtolower($parsedUrl['scheme'] ?? '');
        $host      = strtolower($parsedUrl['host'] ?? '');
        $path      = $parsedUrl['path'] ?? '';
        $query     = $parsedUrl['query'] ?? '';
        $fullUrl   = $url;

        // ── Check 1: Raw IP address as host ─────────────────────────────────
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            $score += 40;
            $flags[] = [
                'severity' => 'critical',
                'icon'     => '🔴',
                'label'    => 'IP-based Domain',
                'detail'   => 'Host is a raw IP address instead of a domain name. Phishing sites commonly use IPs to avoid domain tracking.'
            ];
        }

        // ── Check 2: Non-HTTPS scheme ────────────────────────────────────────
        if ($scheme === 'http') {
            $score += 15;
            $flags[] = [
                'severity' => 'medium',
                'icon'     => '🟡',
                'label'    => 'No HTTPS Encryption',
                'detail'   => 'The URL uses HTTP instead of HTTPS. Legitimate services use encrypted connections.'
            ];
        }

        // ── Check 3: Suspicious "//" positioning (open redirect trick) ───────
        $urlWithoutScheme = substr($fullUrl, strpos($fullUrl, '//') + 2);
        if (strpos($urlWithoutScheme, '//') !== false) {
            $score += 30;
            $flags[] = [
                'severity' => 'high',
                'icon'     => '🔴',
                'label'    => 'Double-Slash Redirect',
                'detail'   => 'Suspicious "//" found in URL path — a common open-redirect or URL obfuscation trick.'
            ];
        }

        // ── Check 4: Excessive subdomains ────────────────────────────────────
        $parts          = explode('.', $host);
        $subdomainCount = max(0, count($parts) - 2);
        if ($subdomainCount >= 3) {
            $score += 25;
            $flags[] = [
                'severity' => 'high',
                'icon'     => '🔴',
                'label'    => 'Excessive Subdomains',
                'detail'   => "Detected {$subdomainCount} subdomain levels (e.g., sub.sub.sub.domain.com). Attackers nest fake brand names into subdomains."
            ];
        } elseif ($subdomainCount === 2) {
            $score += 10;
            $flags[] = [
                'severity' => 'low',
                'icon'     => '🟡',
                'label'    => 'Multiple Subdomains',
                'detail'   => "Detected {$subdomainCount} subdomain levels. While not always malicious, this pattern is common in phishing setups."
            ];
        }

        // ── Check 5: URL length ───────────────────────────────────────────────
        $urlLen = strlen($fullUrl);
        if ($urlLen > 100) {
            $score += 20;
            $flags[] = [
                'severity' => 'high',
                'icon'     => '🔴',
                'label'    => 'Extremely Long URL',
                'detail'   => "URL is {$urlLen} characters. Very long URLs often hide the real domain and confuse users."
            ];
        } elseif ($urlLen > 75) {
            $score += 10;
            $flags[] = [
                'severity' => 'medium',
                'icon'     => '🟡',
                'label'    => 'Long URL',
                'detail'   => "URL is {$urlLen} characters — longer than typical legitimate URLs (usually under 75 chars)."
            ];
        }

        // ── Check 6: Suspicious keywords in host or path ──────────────────────
        $foundKeywords = [];
        foreach ($this->suspiciousKeywords as $keyword) {
            if (stripos($host, $keyword) !== false || stripos($path, $keyword) !== false || stripos($query, $keyword) !== false) {
                // Exclude if keyword IS the legitimate domain root
                if (!preg_match('/' . preg_quote($keyword, '/') . '\.[a-z]{2,}$/i', $host)) {
                    $foundKeywords[] = $keyword;
                }
            }
        }
        if (!empty($foundKeywords)) {
            $score += min(20 * count($foundKeywords), 30);
            $flags[] = [
                'severity' => 'high',
                'icon'     => '🔴',
                'label'    => 'Suspicious Keywords',
                'detail'   => 'Contains phishing-associated keywords: <strong>' . implode(', ', $foundKeywords) . '</strong>.'
            ];
        }

        // ── Check 7: High-risk TLD ────────────────────────────────────────────
        $tldMatched = '';
        foreach ($this->highRiskTLDs as $tld) {
            if (str_ends_with($host, $tld)) {
                $tldMatched = $tld;
                break;
            }
        }
        if ($tldMatched) {
            $score += 20;
            $flags[] = [
                'severity' => 'high',
                'icon'     => '🔴',
                'label'    => 'High-Risk TLD',
                'detail'   => "Domain uses the '{$tldMatched}' TLD, which is frequently abused for free or cheap phishing domains."
            ];
        }

        // ── Check 8: Brand name in subdomain but not root domain (typosquatting) ──
        $rootDomain = implode('.', array_slice($parts, -2));
        foreach ($this->targetedBrands as $brand) {
            if (stripos($host, $brand) !== false && stripos($rootDomain, $brand) === false) {
                $score += 35;
                $flags[] = [
                    'severity' => 'critical',
                    'icon'     => '🔴',
                    'label'    => 'Brand Spoofing Detected',
                    'detail'   => "The brand name '<strong>{$brand}</strong>' appears in the URL but is NOT the root domain — a classic typosquatting / brand impersonation tactic."
                ];
                break;
            }
        }

        // ── Check 9: Special characters / obfuscation ─────────────────────────
        if (preg_match('/%[0-9a-f]{2}/i', $fullUrl) && substr_count($fullUrl, '%') > 3) {
            $score += 20;
            $flags[] = [
                'severity' => 'high',
                'icon'     => '🔴',
                'label'    => 'URL Encoding Obfuscation',
                'detail'   => 'Excessive percent-encoding detected. Attackers encode characters to bypass filters and hide true intent.'
            ];
        }

        // ── Check 10: @ symbol in URL (username trick) ────────────────────────
        if (strpos($host, '@') !== false || strpos($fullUrl, '@') !== false) {
            $score += 35;
            $flags[] = [
                'severity' => 'critical',
                'icon'     => '🔴',
                'label'    => '@ Symbol in URL',
                'detail'   => 'An "@" symbol in the URL can redirect users to a completely different host. E.g., http://legit.com@evil.com goes to evil.com.'
            ];
        }

        // ── Check 11: Hyphen abuse in domain ─────────────────────────────────
        $hyphenCount = substr_count($host, '-');
        if ($hyphenCount >= 3) {
            $score += 15;
            $flags[] = [
                'severity' => 'medium',
                'icon'     => '🟡',
                'label'    => 'Excessive Hyphens',
                'detail'   => "Domain contains {$hyphenCount} hyphens (e.g., secure-login-paypal-update.com). Phishers use hyphens to mimic brand names."
            ];
        }

        // ── Check 12: DNS lookup ──────────────────────────────────────────────
        $dnsResolved = false;
        if (!filter_var($host, FILTER_VALIDATE_IP)) {
            $dnsRecords = @dns_get_record($host, DNS_A | DNS_AAAA);
            $dnsResolved = !empty($dnsRecords);
            if (!$dnsResolved) {
                $flags[] = [
                    'severity' => 'info',
                    'icon'     => '⚪',
                    'label'    => 'DNS Not Resolved',
                    'detail'   => 'Domain could not be resolved via DNS. It may be inactive, misspelled, or already taken down.'
                ];
            }
        }

        // ── Check 13: Punycode / IDN homograph ───────────────────────────────
        if (str_starts_with($host, 'xn--') || strpos($host, '.xn--') !== false) {
            $score += 30;
            $flags[] = [
                'severity' => 'critical',
                'icon'     => '🔴',
                'label'    => 'IDN Homograph Attack',
                'detail'   => 'Domain uses Punycode (internationalized domain name), which can visually mimic legitimate domains using lookalike Unicode characters.'
            ];
        }

        // Cap score
        $finalScore = min($score, 100);

        // Build summary details
        $details = [
            'scheme'         => $scheme,
            'host'           => $host,
            'root_domain'    => $rootDomain,
            'path'           => $path ?: '/',
            'query'          => $query ?: 'None',
            'url_length'     => $urlLen,
            'subdomain_count'=> $subdomainCount,
            'dns_resolved'   => $dnsResolved ? 'Yes' : 'No',
            'https'          => ($scheme === 'https') ? 'Yes' : 'No',
            'checks_run'     => 13,
        ];

        return $this->buildResult(true, $finalScore, $flags, $details);
    }

    /**
     * Returns the risk level label from a score.
     */
    public static function getRiskLevel(int $score): array
    {
        if ($score >= 70) {
            return ['level' => 'CRITICAL', 'color' => '#ff3b3b', 'badge' => 'danger'];
        } elseif ($score >= 40) {
            return ['level' => 'SUSPICIOUS', 'color' => '#ff9800', 'badge' => 'warning'];
        } elseif ($score >= 15) {
            return ['level' => 'LOW RISK', 'color' => '#ffd600', 'badge' => 'caution'];
        } else {
            return ['level' => 'SAFE', 'color' => '#00e676', 'badge' => 'safe'];
        }
    }

    private function buildResult(bool $isValid, int $riskScore, array $flags, array $details): array
    {
        $risk = self::getRiskLevel($riskScore);
        return [
            'isValid'      => $isValid,
            'riskScore'    => $riskScore,
            'isSuspicious' => ($riskScore >= 40),
            'riskLevel'    => $risk['level'],
            'riskColor'    => $risk['color'],
            'riskBadge'    => $risk['badge'],
            'flags'        => $flags,
            'details'      => $details,
            'timestamp'    => date('Y-m-d H:i:s'),
        ];
    }
}
