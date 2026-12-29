from datetime import datetime, timezone
import ipaddress
import socket
import ssl
from urllib.parse import urljoin, urlparse

from flask import Flask, render_template_string, request
import requests

from software_check import software
from zap_report import zap


app = Flask(__name__)
app.register_blueprint(software)
app.register_blueprint(zap)

REQUEST_TIMEOUT = 8
USER_AGENT = "VULNEXA-Scanner/2.0 (Authorized Security Assessment)"

BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
)

SECURITY_HEADERS = (
    (
        "Content-Security-Policy",
        "Medium",
        "Controls which scripts and other resources the browser can load.",
        "Review which resources your site needs, then test a strict CSP before enforcing it.",
    ),
    (
        "X-Frame-Options",
        "Low",
        "Controls whether another page can display this page in a frame.",
        "Set DENY or SAMEORIGIN, or configure CSP frame-ancestors.",
    ),
    (
        "Strict-Transport-Security",
        "Medium",
        "Tells browsers to use HTTPS on future visits.",
        "Enable HSTS (e.g. max-age=31536000; includeSubDomains) once HTTPS works reliably.",
    ),
    (
        "X-Content-Type-Options",
        "Low",
        "Prevents browsers from MIME-sniffing a response away from the declared content type.",
        "Set X-Content-Type-Options: nosniff.",
    ),
    (
        "Referrer-Policy",
        "Low",
        "Controls how much referrer information is included with requests.",
        "Set Referrer-Policy: strict-origin-when-cross-origin or stricter.",
    ),
    (
        "Permissions-Policy",
        "Info",
        "Restricts powerful browser features such as camera, microphone, and geolocation.",
        "Add a Permissions-Policy header disabling unused browser APIs.",
    ),
)

COMMON_PATHS = (
    ("/.env", "Critical", "Environment file exposed", "Block access to dotfiles and rotate any exposed secrets."),
    ("/.git/HEAD", "High", "Git metadata exposed", "Deny public access to /.git/ immediately."),
    ("/robots.txt", "Info", "robots.txt accessible", "Confirm disallowed entries do not reveal sensitive paths."),
    ("/.well-known/security.txt", "Pass", "security.txt present", "Great! Security researchers have a clear contact channel."),
    ("/sitemap.xml", "Info", "sitemap.xml accessible", "Ensure internal or admin URLs are excluded."),
    ("/phpinfo.php", "High", "phpinfo.php exposed", "Remove diagnostic scripts from production."),
    ("/server-status", "Medium", "Server status endpoint exposed", "Restrict /server-status to internal networks."),
)

SEVERITY_PENALTY = {
    "Critical": 25,
    "High": 15,
    "Medium": 8,
    "Low": 3,
    "Info": 0,
    "Pass": 0,
}

HTML_TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>VULNEXA Scanner</title>
    <style>
        :root {
            --bg: #070b14;
            --glow-1: rgba(16, 185, 129, 0.16);
            --glow-2: rgba(34, 211, 238, 0.16);
            --glow-3: rgba(99, 102, 241, 0.14);
            --accent: #67e8f9;
            --accent-2: #34d399;
            --accent-border: rgba(56, 189, 248, 0.28);
            --accent-soft: rgba(34, 211, 238, 0.14);
            --btn-grad: linear-gradient(135deg, #34d399, #22d3ee);
            --brand-grad: linear-gradient(90deg, #6ee7b7, #22d3ee);
            --btn-text: #052018;
        }
        [data-theme="matrix"] {
            --bg: #040d08;
            --glow-1: rgba(16, 185, 129, 0.22);
            --glow-2: rgba(132, 204, 22, 0.14);
            --glow-3: rgba(5, 150, 105, 0.16);
            --accent: #4ade80;
            --accent-2: #a3e635;
            --accent-border: rgba(74, 222, 128, 0.3);
            --accent-soft: rgba(74, 222, 128, 0.14);
            --btn-grad: linear-gradient(135deg, #22c55e, #a3e635);
            --brand-grad: linear-gradient(90deg, #4ade80, #bef264);
            --btn-text: #041f0c;
        }
        [data-theme="synth"] {
            --bg: #0d0718;
            --glow-1: rgba(192, 132, 252, 0.22);
            --glow-2: rgba(244, 114, 182, 0.18);
            --glow-3: rgba(99, 102, 241, 0.18);
            --accent: #e879f9;
            --accent-2: #a78bfa;
            --accent-border: rgba(232, 121, 249, 0.3);
            --accent-soft: rgba(232, 121, 249, 0.14);
            --btn-grad: linear-gradient(135deg, #a78bfa, #f472b6);
            --brand-grad: linear-gradient(90deg, #c084fc, #f472b6);
            --btn-text: #1c0524;
        }
        * { box-sizing: border-box; }
        body {
            margin: 0;
            background-color: var(--bg);
            background-image:
                radial-gradient(circle at 12% 10%, var(--glow-1), transparent 38%),
                radial-gradient(circle at 88% 12%, var(--glow-2), transparent 38%),
                radial-gradient(circle at 50% 95%, var(--glow-3), transparent 42%),
                linear-gradient(rgba(148, 163, 184, 0.045) 1px, transparent 1px),
                linear-gradient(90deg, rgba(148, 163, 184, 0.045) 1px, transparent 1px);
            background-size: auto, auto, auto, 36px 36px, 36px 36px;
            background-attachment: fixed;
            color: #f1f5f9;
            font: 16px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            transition: background-color 220ms ease;
        }
        a { color: var(--accent); text-decoration: none; }
        a:hover { text-decoration: underline; }
        code {
            background: rgba(15, 23, 42, 0.85);
            border: 1px solid rgba(148, 163, 184, 0.18);
            color: var(--accent);
            padding: 2px 6px;
            border-radius: 5px;
            font-size: 0.88em;
        }
        #cyber-bg {
            position: fixed;
            inset: 0;
            width: 100%;
            height: 100%;
            z-index: 0;
            pointer-events: none;
        }
        main.container, footer { position: relative; z-index: 1; }
        .site-header {
            background: rgba(7, 11, 20, 0.72);
            backdrop-filter: blur(14px);
            -webkit-backdrop-filter: blur(14px);
            border-bottom: 1px solid var(--accent-border);
            position: sticky;
            top: 0;
            z-index: 20;
        }
        .header-inner {
            max-width: 980px;
            margin: auto;
            padding: 13px 16px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            flex-wrap: wrap;
        }
        .brand {
            font-weight: 800;
            font-size: 1.15rem;
            letter-spacing: 0.02em;
            background: var(--brand-grad);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        .nav-right { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
        .main-nav { display: flex; gap: 6px; flex-wrap: wrap; }
        .main-nav a {
            padding: 7px 13px;
            border-radius: 8px;
            color: #94a3b8;
            font-size: 0.92rem;
            font-weight: 600;
            transition: all 160ms ease;
        }
        .main-nav a:hover { background: rgba(255,255,255,0.06); color: #f8fafc; text-decoration: none; }
        .main-nav a.active {
            background: var(--accent-soft);
            border: 1px solid var(--accent-border);
            color: var(--accent);
        }
        .theme-switcher {
            display: inline-flex; gap: 4px; padding: 3px;
            background: rgba(15, 23, 42, 0.7);
            border: 1px solid rgba(148, 163, 184, 0.2);
            border-radius: 999px;
        }
        .theme-btn {
            width: 20px; height: 20px; padding: 0; border-radius: 999px;
            border: 2px solid transparent; box-shadow: none; cursor: pointer;
        }
        .theme-btn:hover { transform: scale(1.1); box-shadow: none; }
        .theme-btn.active { border-color: #fff; }
        .theme-btn[data-set-theme="cyan"] { background: linear-gradient(135deg, #34d399, #22d3ee); }
        .theme-btn[data-set-theme="matrix"] { background: linear-gradient(135deg, #22c55e, #a3e635); }
        .theme-btn[data-set-theme="synth"] { background: linear-gradient(135deg, #a78bfa, #f472b6); }
        .chart-wrap {
            display: flex; align-items: center; gap: 18px; flex-wrap: wrap;
            background: rgba(7, 11, 20, 0.55);
            border: 1px solid rgba(148, 163, 184, 0.14);
            border-radius: 12px; padding: 14px 18px; margin-bottom: 14px;
        }
        .donut-svg { width: 112px; height: 112px; flex-shrink: 0; }
        .donut-seg { cursor: pointer; transition: opacity 150ms ease, stroke-width 150ms ease; }
        .donut-seg:hover { opacity: 0.85; stroke-width: 15; }
        .chart-legend { display: flex; flex-wrap: wrap; gap: 8px 14px; font-size: 0.84rem; }
        .legend-item { display: inline-flex; align-items: center; gap: 6px; cursor: pointer; color: #cbd5e1; }
        .legend-item:hover { color: #fff; }
        .legend-dot { width: 10px; height: 10px; border-radius: 999px; display: inline-block; }
        main.container {
            width: 100%;
            max-width: 980px;
            margin: 34px auto;
            padding: 0 16px;
            flex: 1;
        }
        .card {
            background: rgba(15, 23, 42, 0.72);
            backdrop-filter: blur(16px);
            -webkit-backdrop-filter: blur(16px);
            border: 1px solid rgba(148, 163, 184, 0.18);
            border-radius: 16px;
            padding: clamp(20px, 4vw, 30px);
            margin-bottom: 22px;
            box-shadow: 0 18px 45px rgba(0, 0, 0, 0.45), inset 0 1px 0 rgba(255, 255, 255, 0.06);
        }
        h1 {
            margin-top: 0;
            font-size: 1.75rem;
            letter-spacing: -0.02em;
            background: linear-gradient(90deg, #f8fafc, #a5f3fc);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        h2 { margin-top: 0; color: #f8fafc; }
        .subtitle { color: #94a3b8; margin-top: -6px; }
        .form-row { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 12px; }
        .field { display: flex; flex-direction: column; gap: 6px; }
        .field.grow { flex: 1 1 320px; }
        .field.profile { flex: 0 1 280px; }
        label { font-weight: 600; font-size: 0.9rem; color: #cbd5e1; }
        input[type="url"], input[type="search"], select {
            width: 100%;
            padding: 11px 13px;
            background: rgba(7, 11, 20, 0.8);
            color: #f8fafc;
            border: 1px solid rgba(148, 163, 184, 0.24);
            border-radius: 9px;
            font: inherit;
            transition: border-color 160ms ease, box-shadow 160ms ease;
        }
        input:focus, select:focus {
            outline: none;
            border-color: #22d3ee;
            box-shadow: 0 0 0 3px rgba(34, 211, 238, 0.18);
        }
        .checks-row { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }
        .check-pill {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            background: rgba(7, 11, 20, 0.65);
            border: 1px solid rgba(148, 163, 184, 0.22);
            border-radius: 999px;
            padding: 6px 13px;
            font-size: 0.85rem;
            font-weight: 500;
            color: #cbd5e1;
            cursor: pointer;
            transition: border-color 150ms ease, background 150ms ease;
        }
        .check-pill:hover { border-color: rgba(52, 211, 153, 0.5); background: rgba(16, 185, 129, 0.08); }
        .check-pill input { accent-color: #34d399; }
        button, .btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            padding: 11px 20px;
            border: 0;
            border-radius: 9px;
            background: var(--btn-grad);
            color: var(--btn-text);
            font: inherit;
            font-weight: 800;
            cursor: pointer;
            text-decoration: none;
            box-shadow: 0 6px 20px var(--accent-soft);
            transition: transform 140ms ease, box-shadow 180ms ease, filter 180ms ease;
        }
        button:hover, .btn:hover {
            filter: brightness(1.08);
            transform: translateY(-1px);
            box-shadow: 0 8px 26px rgba(52, 211, 153, 0.36);
            text-decoration: none;
        }
        .btn-secondary {
            background: rgba(15, 23, 42, 0.85);
            color: #67e8f9;
            border: 1px solid rgba(56, 189, 248, 0.32);
            box-shadow: none;
            font-weight: 600;
            font-size: 0.85rem;
            padding: 7px 13px;
        }
        .btn-secondary:hover { background: rgba(34, 211, 238, 0.14); box-shadow: none; filter: none; }
        :focus-visible { outline: 2px solid #22d3ee; outline-offset: 2px; }
        .error {
            color: #fecaca;
            background: rgba(239, 68, 68, 0.14);
            border: 1px solid rgba(239, 68, 68, 0.45);
            padding: 12px 14px;
            border-radius: 9px;
            margin-top: 14px;
        }
        .results-top { display: flex; gap: 20px; align-items: center; flex-wrap: wrap; margin-bottom: 16px; }
        .score-box {
            min-width: 104px;
            padding: 14px 18px;
            border-radius: 14px;
            background: rgba(7, 11, 20, 0.85);
            border: 2px solid rgba(148, 163, 184, 0.3);
            text-align: center;
        }
        .score-val { font-size: 2.1rem; font-weight: 800; line-height: 1.05; }
        .score-grade { font-size: 0.8rem; color: #94a3b8; font-weight: 700; letter-spacing: 0.04em; }
        .grade-a { border-color: #34d399; color: #6ee7b7; box-shadow: 0 0 22px rgba(52, 211, 153, 0.25); }
        .grade-b { border-color: #22d3ee; color: #67e8f9; box-shadow: 0 0 22px rgba(34, 211, 238, 0.25); }
        .grade-c { border-color: #facc15; color: #fde047; box-shadow: 0 0 22px rgba(250, 204, 21, 0.2); }
        .grade-d { border-color: #fb923c; color: #fdba74; box-shadow: 0 0 22px rgba(251, 146, 60, 0.2); }
        .grade-f { border-color: #f87171; color: #fca5a5; box-shadow: 0 0 22px rgba(248, 113, 113, 0.22); }
        .meta { color: #94a3b8; font-size: 0.92rem; margin: 4px 0 8px; overflow-wrap: anywhere; }
        .pills { display: flex; gap: 6px; flex-wrap: wrap; }
        .pill {
            display: inline-block;
            padding: 3px 10px;
            border-radius: 999px;
            font-size: 0.74rem;
            font-weight: 800;
            text-transform: uppercase;
            letter-spacing: 0.03em;
        }
        .pill-critical { background: rgba(239,68,68,0.22); color: #fca5a5; border: 1px solid rgba(239,68,68,0.35); }
        .pill-high { background: rgba(249,115,22,0.22); color: #fdba74; border: 1px solid rgba(249,115,22,0.35); }
        .pill-medium { background: rgba(234,179,8,0.2); color: #fde047; border: 1px solid rgba(234,179,8,0.35); }
        .pill-low { background: rgba(56,189,248,0.2); color: #7dd3fc; border: 1px solid rgba(56,189,248,0.35); }
        .pill-info { background: rgba(148,163,184,0.18); color: #cbd5e1; border: 1px solid rgba(148,163,184,0.28); }
        .pill-pass { background: rgba(16,185,129,0.2); color: #6ee7b7; border: 1px solid rgba(16,185,129,0.35); }
        .toolbar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 10px;
            flex-wrap: wrap;
            margin: 14px 0;
        }
        .toolbar-group { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
        .toolbar input[type="search"] { width: 220px; padding: 8px 11px; font-size: 0.88rem; }
        .toolbar select { width: auto; padding: 8px 11px; font-size: 0.88rem; }
        .table-wrapper { overflow-x: auto; border-radius: 10px; border: 1px solid rgba(148, 163, 184, 0.16); }
        table { width: 100%; min-width: 620px; border-collapse: collapse; background: rgba(7, 11, 20, 0.45); }
        th, td {
            padding: 12px 13px;
            border-bottom: 1px solid rgba(148, 163, 184, 0.12);
            text-align: left;
            vertical-align: top;
            overflow-wrap: anywhere;
        }
        thead th { background: rgba(30, 41, 59, 0.8); color: #e2e8f0; font-size: 0.86rem; text-transform: uppercase; letter-spacing: 0.03em; }
        tbody tr:hover > * { background: rgba(34, 211, 238, 0.06); }
        footer {
            max-width: 980px;
            margin: 0 auto 24px;
            padding: 0 16px;
            color: #64748b;
            font-size: 0.84rem;
            text-align: center;
        }
        @media print {
            .site-header, .toolbar, #scan-form, footer { display: none !important; }
            body, .card { background: #fff; color: #000; border-color: #ccc; box-shadow: none; }
        }
    </style>
</head>
<body>
    <canvas id="cyber-bg" aria-hidden="true"></canvas>
    <header class="site-header">
        <div class="header-inner">
            <a class="brand" href="{{ url_for('home') }}">🛡️ VULNEXA Scanner</a>
            <div class="nav-right">
                <nav class="main-nav" aria-label="Primary navigation">
                    <a href="{{ url_for('home') }}" class="active">Website Scan</a>
                    <a href="{{ url_for('software.check') }}">Software Check</a>
                    <a href="{{ url_for('zap.import_report') }}">ZAP Report</a>
                </nav>
                <div class="theme-switcher" role="group" aria-label="Theme switcher">
                    <button type="button" class="theme-btn" data-set-theme="cyan" title="Cyber Cyan"></button>
                    <button type="button" class="theme-btn" data-set-theme="matrix" title="Matrix Green"></button>
                    <button type="button" class="theme-btn" data-set-theme="synth" title="Synthwave Purple"></button>
                </div>
            </div>
        </div>
    </header>

    <main class="container">
        <section class="card">
            <h1>Website Security Scan</h1>
            <p class="subtitle">Enter a website URL you’re authorized to check.</p>

            <form method="post" id="scan-form">
                <div class="form-row">
                    <div class="field grow">
                        <label for="url">Website URL</label>
                        <input id="url" type="url" name="url" placeholder="https://example.com" value="{{ target }}" required>
                    </div>
                    <div class="field profile">
                        <label for="profile">Scan Profile</label>
                        <select id="profile" name="profile">
                            <option value="quick" {% if profile == 'quick' %}selected{% endif %}>Quick (Headers, TLS, Cookies)</option>
                            <option value="standard" {% if profile == 'standard' %}selected{% endif %}>Standard (+ CORS)</option>
                            <option value="deep" {% if profile == 'deep' %}selected{% endif %}>Deep (+ Common Paths)</option>
                        </select>
                    </div>
                </div>

                <div class="checks-row" aria-label="Checks to run">
                    {% for key, label in check_options %}
                    <label class="check-pill">
                        <input type="checkbox" name="checks" value="{{ key }}" {% if key in selected_checks %}checked{% endif %}>
                        <span>{{ label }}</span>
                    </label>
                    {% endfor %}
                </div>

                <button type="submit" id="scan-btn">Start Scan</button>
            </form>

            {% if error %}
            <p class="error" role="alert">{{ error }}</p>
            {% endif %}
        </section>

        {% if report %}
        <section class="card" aria-labelledby="scan-heading">
            <div class="results-top">
                <div class="score-box grade-{{ report.grade|lower }}">
                    <div class="score-val">{{ report.score }}</div>
                    <div class="score-grade">Grade {{ report.grade }}</div>
                </div>
                <div>
                    <h2 id="scan-heading">Website Scan Report</h2>
                    <p class="meta">
                        <strong>Target:</strong> {{ report.final_url }} ·
                        <strong>HTTP:</strong> {{ report.status_code }} ·
                        <strong>Profile:</strong> {{ report.profile|title }}
                        {% if report.tls.protocol %}
                        · <strong>TLS:</strong> {{ report.tls.protocol }}
                        {% if report.tls.days_left is defined %} ({{ report.tls.days_left }}d left){% endif %}
                        {% endif %}
                    </p>
                    <div class="pills">
                        <span class="pill pill-critical">Critical: {{ report.counts.Critical }}</span>
                        <span class="pill pill-high">High: {{ report.counts.High }}</span>
                        <span class="pill pill-medium">Medium: {{ report.counts.Medium }}</span>
                        <span class="pill pill-low">Low: {{ report.counts.Low }}</span>
                        <span class="pill pill-info">Info: {{ report.counts.Info }}</span>
                        <span class="pill pill-pass">Pass: {{ report.counts.Pass }}</span>
                    </div>
                </div>
            </div>

            <div class="chart-wrap" id="scan-chart-wrap">
                <svg class="donut-svg" viewBox="0 0 120 120" id="scan-donut" aria-label="Findings severity chart"></svg>
                <div>
                    <div style="font-weight:700;margin-bottom:6px;font-size:0.92rem" id="scan-chart-label">Click a slice to filter findings</div>
                    <div class="chart-legend" id="scan-legend"></div>
                </div>
            </div>

            <div class="toolbar">
                <div class="toolbar-group">
                    <input type="search" id="finding-search" placeholder="Filter findings…">
                    <select id="severity-filter">
                        <option value="">All severities</option>
                        <option value="Critical">Critical</option>
                        <option value="High">High</option>
                        <option value="Medium">Medium</option>
                        <option value="Low">Low</option>
                        <option value="Info">Info</option>
                        <option value="Pass">Pass</option>
                    </select>
                </div>
                <div class="toolbar-group">
                    <button type="button" class="btn-secondary" id="export-json">Export JSON</button>
                    <button type="button" class="btn-secondary" id="export-csv">Export CSV</button>
                    <button type="button" class="btn-secondary" onclick="window.print()">Print / PDF</button>
                </div>
            </div>

            <div class="table-wrapper">
                <table id="findings-table">
                    <thead>
                        <tr>
                            <th scope="col">Severity</th>
                            <th scope="col">Category</th>
                            <th scope="col">Finding</th>
                            <th scope="col">Recommendation / Evidence</th>
                        </tr>
                    </thead>
                    <tbody>
                        {% for row in report.findings %}
                        <tr data-severity="{{ row.severity }}">
                            <td><span class="pill pill-{{ row.severity|lower }}">{{ row.severity }}</span></td>
                            <td>{{ row.category }}</td>
                            <td><strong>{{ row.title }}</strong><br><span style="color:#b7bfd9;font-size:0.88rem">{{ row.description }}</span></td>
                            <td>
                                {{ row.remediation }}
                                {% if row.evidence %}<br><code>{{ row.evidence }}</code>{% endif %}
                            </td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>
        </section>

        <script id="scan-json" type="application/json">{{ report|tojson }}</script>
        <script>
            const reportData = JSON.parse(document.getElementById("scan-json").textContent);
            const download = (name, mime, content) => {
                const url = URL.createObjectURL(new Blob([content], { type: mime }));
                const a = document.createElement("a");
                a.href = url; a.download = name; a.click();
                setTimeout(() => URL.revokeObjectURL(url), 1000);
            };
            document.getElementById("export-json").addEventListener("click", () => {
                download("vulnexa_website_report.json", "application/json", JSON.stringify(reportData, null, 2));
            });
            document.getElementById("export-csv").addEventListener("click", () => {
                const esc = (v) => '"' + String(v ?? "").replaceAll('"', '""') + '"';
                const rows = [["Severity", "Category", "Title", "Description", "Remediation", "Evidence"]];
                for (const f of reportData.findings) {
                    rows.push([f.severity, f.category, f.title, f.description, f.remediation, f.evidence]);
                }
                download("vulnexa_website_report.csv", "text/csv", rows.map(r => r.map(esc).join(",")).join("\n"));
            });
            const applyFilters = () => {
                const q = document.getElementById("finding-search").value.toLowerCase();
                const sev = document.getElementById("severity-filter").value.toLowerCase();
                document.querySelectorAll("#findings-table tbody tr").forEach(tr => {
                    const okText = !q || tr.textContent.toLowerCase().includes(q);
                    const okSev = !sev || tr.dataset.severity.toLowerCase() === sev;
                    tr.style.display = (okText && okSev) ? "" : "none";
                });
            };
            document.getElementById("finding-search").addEventListener("input", applyFilters);
            document.getElementById("severity-filter").addEventListener("change", applyFilters);

            // Interactive SVG donut chart
            (() => {
                const svg = document.getElementById("scan-donut");
                const legend = document.getElementById("scan-legend");
                const label = document.getElementById("scan-chart-label");
                const sevColors = { Critical: "#ef4444", High: "#f97316", Medium: "#eab308", Low: "#38bdf8", Info: "#94a3b8", Pass: "#34d399" };
                const entries = Object.entries(reportData.counts).filter(([, v]) => v > 0);
                const total = entries.reduce((s, [, v]) => s + v, 0);
                const r = 44, circ = 2 * Math.PI * r;
                let offset = 0;
                const ns = "http://www.w3.org/2000/svg";
                const center = document.createElementNS(ns, "text");
                center.setAttribute("x", "60"); center.setAttribute("y", "65");
                center.setAttribute("text-anchor", "middle"); center.setAttribute("fill", "#f8fafc");
                center.setAttribute("font-size", "20"); center.setAttribute("font-weight", "800");
                center.textContent = total;
                for (const [sev, val] of entries) {
                    const len = (val / total) * circ;
                    const c = document.createElementNS(ns, "circle");
                    c.setAttribute("cx", "60"); c.setAttribute("cy", "60"); c.setAttribute("r", r);
                    c.setAttribute("fill", "none"); c.setAttribute("stroke", sevColors[sev] || "#64748b");
                    c.setAttribute("stroke-width", "12");
                    c.setAttribute("stroke-dasharray", `${len} ${circ}`);
                    c.setAttribute("stroke-dashoffset", -offset);
                    c.setAttribute("transform", "rotate(-90 60 60)");
                    c.classList.add("donut-seg");
                    const pick = () => {
                        const sel = document.getElementById("severity-filter");
                        sel.value = (sel.value === sev) ? "" : sev;
                        applyFilters();
                    };
                    c.addEventListener("mouseenter", () => { center.textContent = val; label.textContent = `${sev}: ${val} finding(s) — click to filter`; });
                    c.addEventListener("mouseleave", () => { center.textContent = total; label.textContent = "Click a slice to filter findings"; });
                    c.addEventListener("click", pick);
                    svg.appendChild(c);
                    const li = document.createElement("span");
                    li.className = "legend-item";
                    li.innerHTML = `<span class="legend-dot" style="background:${sevColors[sev]}"></span>${sev}: <strong>${val}</strong>`;
                    li.addEventListener("click", pick);
                    legend.appendChild(li);
                    offset += len;
                }
                svg.appendChild(center);
            })();
        </script>
        {% endif %}
    </main>

    <footer>
        Only scan websites you own or have explicit authorization to test. Scans run in memory and are not persisted on the server.
    </footer>

    <script>
        const profileEl = document.getElementById("profile");
        const profileDefaults = {
            quick: ["headers", "tls", "cookies"],
            standard: ["headers", "tls", "cookies", "cors"],
            deep: ["headers", "tls", "cookies", "cors", "paths"],
        };
        profileEl.addEventListener("change", () => {
            const set = profileDefaults[profileEl.value] || profileDefaults.standard;
            document.querySelectorAll('input[name="checks"]').forEach(cb => { cb.checked = set.includes(cb.value); });
        });
        document.getElementById("scan-form").addEventListener("submit", () => {
            const btn = document.getElementById("scan-btn");
            btn.textContent = "Scanning…";
            btn.disabled = true;
        });
        (() => {
            const canvas = document.getElementById("cyber-bg");
            const ctx = canvas.getContext("2d");
            const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
            const palette = {
                cyan: { dot: "rgba(34,211,238,0.65)", line: "56,189,248", scan: "rgba(52,211,153,0.12)" },
                matrix: { dot: "rgba(74,222,128,0.7)", line: "74,222,128", scan: "rgba(163,230,53,0.14)" },
                synth: { dot: "rgba(232,121,249,0.68)", line: "192,132,252", scan: "rgba(244,114,182,0.14)" },
            };
            let W = 0, H = 0, nodes = [], scanY = 0, mouse = { x: -9999, y: -9999 };
            const resize = () => {
                W = canvas.width = window.innerWidth;
                H = canvas.height = window.innerHeight;
                const count = Math.min(60, Math.max(24, Math.floor((W * H) / 26000)));
                nodes = Array.from({ length: count }, () => ({
                    x: Math.random() * W, y: Math.random() * H,
                    vx: (Math.random() - 0.5) * 0.45, vy: (Math.random() - 0.5) * 0.45,
                    r: Math.random() * 1.8 + 1.1,
                }));
            };
            window.addEventListener("resize", resize);
            window.addEventListener("mousemove", (e) => { mouse.x = e.clientX; mouse.y = e.clientY; });
            window.addEventListener("mouseleave", () => { mouse.x = -9999; mouse.y = -9999; });
            resize();
            const draw = () => {
                const theme = document.documentElement.getAttribute("data-theme") || "cyan";
                const col = palette[theme] || palette.cyan;
                ctx.clearRect(0, 0, W, H);
                // Moving horizontal scanline glow
                scanY = (scanY + 0.7) % (H + 140);
                const grad = ctx.createLinearGradient(0, scanY - 120, 0, scanY);
                grad.addColorStop(0, "transparent");
                grad.addColorStop(1, col.scan);
                ctx.fillStyle = grad;
                ctx.fillRect(0, scanY - 120, W, 120);
                // Nodes and mesh links
                for (let i = 0; i < nodes.length; i++) {
                    const a = nodes[i];
                    if (!reduced) {
                        a.x += a.vx; a.y += a.vy;
                        if (a.x < 0 || a.x > W) a.vx *= -1;
                        if (a.y < 0 || a.y > H) a.vy *= -1;
                    }
                    ctx.beginPath();
                    ctx.arc(a.x, a.y, a.r, 0, Math.PI * 2);
                    ctx.fillStyle = col.dot;
                    ctx.fill();
                    for (let j = i + 1; j < nodes.length; j++) {
                        const b = nodes[j];
                        const d = Math.hypot(a.x - b.x, a.y - b.y);
                        if (d < 135) {
                            ctx.strokeStyle = `rgba(${col.line}, ${(1 - d / 135) * 0.22})`;
                            ctx.lineWidth = 1;
                            ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
                        }
                    }
                    const dm = Math.hypot(a.x - mouse.x, a.y - mouse.y);
                    if (dm < 170) {
                        ctx.strokeStyle = `rgba(${col.line}, ${(1 - dm / 170) * 0.42})`;
                        ctx.lineWidth = 1.2;
                        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(mouse.x, mouse.y); ctx.stroke();
                    }
                }
                if (!reduced) requestAnimationFrame(draw);
            };
            draw();
        })();
        (() => {
            const applyTheme = (t) => {
                document.documentElement.setAttribute("data-theme", t);
                localStorage.setItem("vulnexa-theme", t);
                document.querySelectorAll(".theme-btn").forEach(b => b.classList.toggle("active", b.dataset.setTheme === t));
            };
            applyTheme(localStorage.getItem("vulnexa-theme") || "cyan");
            document.querySelectorAll(".theme-btn").forEach(b => b.addEventListener("click", () => applyTheme(b.dataset.setTheme)));
        })();
    </script>
</body>
</html>
"""

CHECK_OPTIONS = (
    ("headers", "Security Headers & Disclosure"),
    ("tls", "TLS / SSL Certificate"),
    ("cookies", "Cookie Flags"),
    ("cors", "CORS Policy"),
    ("paths", "Common Exposed Paths"),
)


def _validate_host(hostname):
    infos = socket.getaddrinfo(hostname, None)
    for info in infos:
        try:
            ip_obj = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if any(ip_obj in net for net in BLOCKED_NETWORKS):
            raise ValueError("Scanning link-local or cloud metadata addresses is not allowed.")


def _finding(category, severity, title, description, remediation, evidence=""):
    return {
        "category": category,
        "severity": severity,
        "title": title,
        "description": description,
        "remediation": remediation,
        "evidence": evidence,
    }


def _check_tls(hostname, port=443):
    findings = []
    meta = {}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=REQUEST_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version() or "Unknown"
                meta["protocol"] = proto
                if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
                    findings.append(_finding("TLS/SSL", "High", f"Deprecated TLS protocol ({proto})", "Older TLS versions are vulnerable to downgrade attacks.", "Enforce TLS 1.2 or TLS 1.3.", proto))
                else:
                    findings.append(_finding("TLS/SSL", "Pass", f"Modern TLS protocol ({proto})", "Server negotiated a modern TLS version.", "Keep TLS settings up to date.", proto))

                not_after = cert.get("notAfter") if cert else None
                if not_after:
                    expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (expires - datetime.now(timezone.utc)).days
                    meta["days_left"] = days_left
                    if days_left < 0:
                        findings.append(_finding("TLS/SSL", "Critical", "TLS certificate expired", f"Expired {abs(days_left)} day(s) ago.", "Renew the certificate immediately.", not_after))
                    elif days_left <= 30:
                        findings.append(_finding("TLS/SSL", "Medium", f"TLS certificate expires soon ({days_left}d)", "Certificate will expire within 30 days.", "Verify automated certificate renewal.", not_after))
                    else:
                        findings.append(_finding("TLS/SSL", "Pass", f"TLS certificate valid ({days_left}d remaining)", "Certificate is currently valid.", "No immediate action required.", not_after))
    except ssl.SSLCertVerificationError as exc:
        findings.append(_finding("TLS/SSL", "High", "TLS certificate verification failed", str(exc), "Install a valid certificate from a trusted CA."))
    except OSError as exc:
        findings.append(_finding("TLS/SSL", "Info", "TLS inspection unavailable", str(exc), "Confirm HTTPS is reachable on port 443."))
    return findings, meta


def _check_cookies(response, is_https):
    raw_cookies = response.raw.headers.getlist("Set-Cookie") if hasattr(response.raw.headers, "getlist") else []
    if not raw_cookies and response.headers.get("Set-Cookie"):
        raw_cookies = [response.headers["Set-Cookie"]]
    if not raw_cookies:
        return [_finding("Cookies", "Info", "No cookies set on initial response", "No Set-Cookie headers were observed.", "Verify Secure, HttpOnly, and SameSite flags on authenticated session cookies.")]

    findings = []
    for raw in raw_cookies:
        name = raw.split("=", 1)[0].strip()
        lower = raw.lower()
        missing = []
        if is_https and "secure" not in lower:
            missing.append("Secure")
        if "httponly" not in lower:
            missing.append("HttpOnly")
        if "samesite" not in lower:
            missing.append("SameSite")
        if missing:
            sev = "Medium" if "Secure" in missing else "Low"
            findings.append(_finding("Cookies", sev, f"Cookie {name} missing {', '.join(missing)}", "Cookie lacks recommended security attributes.", f"Add {', '.join(missing)} to {name}.", raw[:160]))
        else:
            findings.append(_finding("Cookies", "Pass", f"Cookie {name} properly flagged", "Secure, HttpOnly, and SameSite are present.", "No action required.", raw[:160]))
    return findings


def _check_cors(response):
    acao = response.headers.get("Access-Control-Allow-Origin")
    acac = response.headers.get("Access-Control-Allow-Credentials", "").lower()
    if acao == "*" and acac == "true":
        return [_finding("CORS", "High", "Wildcard CORS with credentials enabled", "Server reflects * alongside Access-Control-Allow-Credentials: true.", "Restrict Access-Control-Allow-Origin to explicit trusted origins.", f"ACAO: {acao}, ACAC: {acac}")]
    if acao == "*":
        return [_finding("CORS", "Low", "Wildcard CORS policy (*)", "Any origin may read responses from this URL.", "Confirm this endpoint is intentionally public.", f"ACAO: {acao}")]
    if acao:
        return [_finding("CORS", "Info", f"CORS restricted to {acao}", "Explicit Access-Control-Allow-Origin header present.", "Verify only trusted origins are allowed.", f"ACAO: {acao}")]
    return []


def _check_common_paths(base_url):
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    findings = []
    for path, severity, title, remediation in COMMON_PATHS:
        target = urljoin(origin + "/", path.lstrip("/"))
        try:
            r = requests.get(target, headers={"User-Agent": USER_AGENT}, timeout=5, allow_redirects=False)
        except requests.RequestException:
            continue
        if r.status_code == 200:
            preview = r.text[:120].lower()
            if path in ("/.env", "/.git/HEAD", "/phpinfo.php") and "<html" in preview:
                continue
            findings.append(_finding("Common Paths", severity, title, f"{path} returned HTTP 200.", remediation, target))
    return findings


def run_scan(target, profile="standard", selected_checks=None):
    parsed = urlparse(target)
    _validate_host(parsed.hostname)

    if not selected_checks:
        if profile == "quick":
            selected_checks = {"headers", "tls", "cookies"}
        elif profile == "deep":
            selected_checks = {"headers", "tls", "cookies", "cors", "paths"}
        else:
            selected_checks = {"headers", "tls", "cookies", "cors"}

    response = requests.get(
        target,
        headers={"User-Agent": USER_AGENT},
        timeout=REQUEST_TIMEOUT,
        allow_redirects=True,
    )
    final_url = response.url
    final_parsed = urlparse(final_url)
    is_https = final_parsed.scheme == "https"

    findings = []
    tls_meta = {}

    if is_https:
        findings.append(_finding("Transport", "Pass", "HTTPS enabled", "Site resolved over HTTPS.", "Keep HTTP-to-HTTPS redirects active.", final_url))
    else:
        findings.append(_finding("Transport", "High", "Website does not enforce HTTPS", "Final URL loaded over unencrypted HTTP.", "Enable HTTPS and redirect all HTTP traffic.", final_url))

    if "headers" in selected_checks:
        for name, sev, desc, rec in SECURITY_HEADERS:
            val = response.headers.get(name)
            if val:
                findings.append(_finding("Security Headers", "Pass", f"{name} present", desc, "Review whether the header value is strict enough for your site.", val[:160]))
            else:
                findings.append(_finding("Security Headers", sev, f"{name} missing", desc, rec))
        for hdr in ("Server", "X-Powered-By", "X-AspNet-Version"):
            if response.headers.get(hdr):
                findings.append(_finding("Info Disclosure", "Low", f"{hdr} header disclosed", "Exposes technology stack details.", f"Remove or obscure the {hdr} header.", f"{hdr}: {response.headers[hdr]}"))

    if "tls" in selected_checks and is_https and final_parsed.hostname:
        tls_findings, tls_meta = _check_tls(final_parsed.hostname, final_parsed.port or 443)
        findings.extend(tls_findings)

    if "cookies" in selected_checks:
        findings.extend(_check_cookies(response, is_https))

    if "cors" in selected_checks:
        findings.extend(_check_cors(response))

    if "paths" in selected_checks:
        findings.extend(_check_common_paths(final_url))

    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4, "Pass": 5}
    findings.sort(key=lambda item: order.get(item["severity"], 99))

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0, "Pass": 0}
    score = 100
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        score -= SEVERITY_PENALTY.get(f["severity"], 0)
    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 55 else "F"

    return {
        "final_url": final_url,
        "status_code": response.status_code,
        "profile": profile,
        "score": score,
        "grade": grade,
        "counts": counts,
        "tls": tls_meta,
        "findings": findings,
    }


@app.route("/", methods=["GET", "POST"])
def home():
    target = ""
    profile = "standard"
    selected_checks = {"headers", "tls", "cookies", "cors"}
    report = None
    error = None

    if request.method == "POST":
        target = request.form.get("url", "").strip()
        profile = request.form.get("profile", "standard").strip().lower()
        form_checks = set(request.form.getlist("checks"))
        if form_checks:
            selected_checks = form_checks

        if not target.lower().startswith(("http://", "https://")):
            error = "Enter a full website URL starting with https:// or http://."
        else:
            try:
                report = run_scan(target, profile=profile, selected_checks=form_checks or None)
            except ValueError as exc:
                error = str(exc)
            except (requests.RequestException, socket.gaierror):
                error = "VULNEXA could not connect to that website. Check the URL and try again."

    return render_template_string(
        HTML_TEMPLATE,
        target=target,
        profile=profile,
        selected_checks=selected_checks,
        check_options=CHECK_OPTIONS,
        report=report,
        error=error,
    )


if __name__ == "__main__":
    app.run()
