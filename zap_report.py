import json

from defusedxml import ElementTree as ET
from flask import Blueprint, render_template_string, request


zap = Blueprint("zap", __name__)
MAX_REPORT_BYTES = 2 * 1024 * 1024

RISK_MAP = {
    "3": "High",
    "2": "Medium",
    "1": "Low",
    "0": "Informational",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Informational",
    "info": "Informational",
}

RISK_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}

SAMPLE_ZAP_REPORT = {
    "@version": "2.14.0",
    "site": [
        {
            "@name": "https://demo.example.com",
            "alerts": [
                {
                    "pluginid": "10038",
                    "alert": "Content Security Policy (CSP) Header Not Set",
                    "riskcode": "2",
                    "riskdesc": "Medium (High)",
                    "cweid": "693",
                    "solution": "Ensure that your web server is configured to set the Content-Security-Policy header.",
                    "instances": [{"uri": "https://demo.example.com/"}, {"uri": "https://demo.example.com/login"}],
                },
                {
                    "pluginid": "10020",
                    "alert": "Missing Anti-clickjacking Header",
                    "riskcode": "2",
                    "riskdesc": "Medium (Medium)",
                    "cweid": "1021",
                    "solution": "Configure X-Frame-Options or CSP frame-ancestors.",
                    "instances": [{"uri": "https://demo.example.com/"}],
                },
                {
                    "pluginid": "10010",
                    "alert": "Cookie No HttpOnly Flag",
                    "riskcode": "1",
                    "riskdesc": "Low (Medium)",
                    "cweid": "1004",
                    "solution": "Set the HttpOnly flag for all session cookies.",
                    "instances": [{"uri": "https://demo.example.com/login"}],
                },
                {
                    "pluginid": "10096",
                    "alert": "Timestamp Disclosure - Unix",
                    "riskcode": "0",
                    "riskdesc": "Informational (Low)",
                    "cweid": "200",
                    "solution": "Manually confirm that the timestamp data is not sensitive.",
                    "instances": [{"uri": "https://demo.example.com/api/status"}],
                },
            ],
        }
    ],
}

TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Import ZAP Report | VULNEXA Scanner</title>
    <style>
        :root {
            --bg: #070b14;
            --glow-1: rgba(16, 185, 129, 0.16);
            --glow-2: rgba(34, 211, 238, 0.16);
            --glow-3: rgba(99, 102, 241, 0.14);
            --accent: #67e8f9;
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
            font-size: 0.86em;
        }
        #cyber-bg {
            position: fixed;
            inset: 0;
            width: 100%;
            height: 100%;
            z-index: 0;
            pointer-events: none;
        }
        main, footer { position: relative; z-index: 1; }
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
            max-width: 980px; margin: auto; padding: 13px 16px;
            display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
        }
        .brand {
            font-weight: 800; font-size: 1.15rem; letter-spacing: 0.02em;
            background: var(--brand-grad);
            -webkit-background-clip: text; -webkit-text-fill-color: transparent;
        }
        .nav-right { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
        .main-nav { display: flex; gap: 6px; flex-wrap: wrap; }
        .main-nav a { padding: 7px 13px; border-radius: 8px; color: #94a3b8; font-size: 0.92rem; font-weight: 600; transition: all 160ms ease; }
        .main-nav a:hover { background: rgba(255,255,255,0.06); color: #f8fafc; text-decoration: none; }
        .main-nav a.active { background: var(--accent-soft); border: 1px solid var(--accent-border); color: var(--accent); }
        .theme-switcher {
            display: inline-flex; gap: 4px; padding: 3px;
            background: rgba(15, 23, 42, 0.7); border: 1px solid rgba(148, 163, 184, 0.2); border-radius: 999px;
        }
        .theme-btn { width: 20px; height: 20px; padding: 0; border-radius: 999px; border: 2px solid transparent; box-shadow: none; cursor: pointer; }
        .theme-btn:hover { transform: scale(1.1); box-shadow: none; }
        .theme-btn.active { border-color: #fff; }
        .theme-btn[data-set-theme="cyan"] { background: linear-gradient(135deg, #34d399, #22d3ee); }
        .theme-btn[data-set-theme="matrix"] { background: linear-gradient(135deg, #22c55e, #a3e635); }
        .theme-btn[data-set-theme="synth"] { background: linear-gradient(135deg, #a78bfa, #f472b6); }
        .chart-wrap {
            display: flex; align-items: center; gap: 18px; flex-wrap: wrap;
            background: rgba(7, 11, 20, 0.55); border: 1px solid rgba(148, 163, 184, 0.14);
            border-radius: 12px; padding: 14px 18px; margin-bottom: 14px;
        }
        .donut-svg { width: 112px; height: 112px; flex-shrink: 0; }
        .donut-seg { cursor: pointer; transition: opacity 150ms ease, stroke-width 150ms ease; }
        .donut-seg:hover { opacity: 0.85; stroke-width: 15; }
        .chart-legend { display: flex; flex-wrap: wrap; gap: 8px 14px; font-size: 0.84rem; }
        .legend-item { display: inline-flex; align-items: center; gap: 6px; cursor: pointer; color: #cbd5e1; }
        .legend-item:hover { color: #fff; }
        .legend-dot { width: 10px; height: 10px; border-radius: 999px; display: inline-block; }
        main { width: 100%; max-width: 980px; margin: 34px auto; padding: 0 16px; flex: 1; }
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
            margin-top: 0; font-size: 1.75rem; letter-spacing: -0.02em;
            background: linear-gradient(90deg, #f8fafc, #a5f3fc);
            -webkit-background-clip: text; -webkit-text-fill-color: transparent;
        }
        h2 { margin-top: 0; color: #f8fafc; }
        .subtitle { color: #94a3b8; margin-top: -6px; }
        .two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; }
        label { display: block; margin-bottom: 6px; font-weight: 600; font-size: 0.9rem; color: #cbd5e1; }
        .dropzone {
            position: relative; border: 2px dashed rgba(56, 189, 248, 0.32); border-radius: 12px; padding: 18px;
            background: rgba(7, 11, 20, 0.72); text-align: center; cursor: pointer;
            transition: border-color 160ms ease, background 160ms ease;
        }
        .dropzone:hover, .dropzone.dragover { border-color: #22d3ee; background: rgba(34, 211, 238, 0.08); }
        .dropzone input[type="file"] { position: absolute; inset: 0; opacity: 0; cursor: pointer; width: 100%; height: 100%; }
        .dz-sub { color: #94a3b8; font-size: 0.82rem; margin-top: 4px; }
        .dz-file { color: #6ee7b7; font-size: 0.84rem; font-weight: 700; margin-top: 6px; }
        .actions { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 16px; }
        button {
            padding: 11px 20px; border: 0; border-radius: 9px;
            background: var(--btn-grad); color: var(--btn-text);
            font: inherit; font-weight: 800; cursor: pointer;
            box-shadow: 0 6px 20px var(--accent-soft);
            transition: transform 140ms ease, box-shadow 180ms ease, filter 180ms ease;
        }
        button:hover { filter: brightness(1.08); transform: translateY(-1px); box-shadow: 0 8px 26px rgba(52, 211, 153, 0.36); }
        .btn-secondary {
            background: rgba(15, 23, 42, 0.85); color: #67e8f9;
            border: 1px solid rgba(56, 189, 248, 0.32); box-shadow: none;
            font-weight: 600; font-size: 0.86rem;
        }
        .btn-secondary:hover { background: rgba(34, 211, 238, 0.14); box-shadow: none; filter: none; }
        .error {
            color: #fecaca; background: rgba(239,68,68,0.14);
            border: 1px solid rgba(239,68,68,0.45); padding: 12px; border-radius: 9px; margin-top: 14px;
        }
        .pills { display: flex; gap: 6px; flex-wrap: wrap; margin: 10px 0 12px; }
        .pill { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 0.74rem; font-weight: 800; text-transform: uppercase; letter-spacing: 0.03em; }
        .pill-high { background: rgba(249,115,22,0.22); color: #fdba74; border: 1px solid rgba(249,115,22,0.35); }
        .pill-medium { background: rgba(234,179,8,0.2); color: #fde047; border: 1px solid rgba(234,179,8,0.35); }
        .pill-low { background: rgba(56,189,248,0.2); color: #7dd3fc; border: 1px solid rgba(56,189,248,0.35); }
        .pill-info { background: rgba(148,163,184,0.18); color: #cbd5e1; border: 1px solid rgba(148,163,184,0.28); }
        .bar { display: flex; height: 12px; border-radius: 999px; overflow: hidden; background: rgba(7, 11, 20, 0.85); margin-bottom: 14px; }
        .seg-high { background: #f97316; } .seg-medium { background: #eab308; } .seg-low { background: #38bdf8; } .seg-info { background: #64748b; }
        .diff-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-bottom: 14px; }
        .diff-card { background: rgba(7, 11, 20, 0.72); border: 1px solid rgba(148, 163, 184, 0.18); border-radius: 10px; padding: 12px; text-align: center; }
        .diff-card strong { display: block; font-size: 1.5rem; }
        .toolbar { display: flex; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin: 12px 0; }
        .toolbar input[type="search"], .toolbar select {
            padding: 8px 11px; background: rgba(7, 11, 20, 0.8); color: #f8fafc;
            border: 1px solid rgba(148, 163, 184, 0.24); border-radius: 8px; font: inherit; font-size: 0.88rem;
        }
        .table-wrapper { overflow-x: auto; border-radius: 10px; border: 1px solid rgba(148, 163, 184, 0.16); }
        table { width: 100%; min-width: 680px; border-collapse: collapse; background: rgba(7, 11, 20, 0.45); }
        th, td { padding: 12px 13px; border-bottom: 1px solid rgba(148, 163, 184, 0.12); text-align: left; vertical-align: top; overflow-wrap: anywhere; }
        thead { background: rgba(30, 41, 59, 0.8); color: #e2e8f0; }
        details summary { color: #67e8f9; cursor: pointer; font-weight: 600; }
        footer { max-width: 980px; margin: 0 auto 24px; padding: 0 16px; color: #64748b; font-size: 0.84rem; text-align: center; }
    </style>
</head>
<body>
<canvas id="cyber-bg" aria-hidden="true"></canvas>
<header class="site-header">
    <div class="header-inner">
        <a class="brand" href="{{ url_for('home') }}">🛡️ VULNEXA Scanner</a>
        <div class="nav-right">
            <nav class="main-nav" aria-label="Primary navigation">
                <a href="{{ url_for('home') }}">Website Scan</a>
                <a href="{{ url_for('software.check') }}">Software Check</a>
                <a href="{{ url_for('zap.import_report') }}" class="active">ZAP Report</a>
            </nav>
            <div class="theme-switcher" role="group" aria-label="Theme switcher">
                <button type="button" class="theme-btn" data-set-theme="cyan" title="Cyber Cyan"></button>
                <button type="button" class="theme-btn" data-set-theme="matrix" title="Matrix Green"></button>
                <button type="button" class="theme-btn" data-set-theme="synth" title="Synthwave Purple"></button>
            </div>
        </div>
    </div>
</header>

<main>
<section class="card">
    <h1>Import ZAP Report</h1>
    <p class="subtitle">Upload an OWASP ZAP <strong>Traditional JSON</strong> or <strong>XML</strong> report (up to 2 MB). Optionally add a baseline report to diff changes.</p>

    <form method="post" enctype="multipart/form-data">
        <div class="two-col">
            <div>
                <label for="report">Current Report (JSON or XML, up to 2 MB)</label>
                <div class="dropzone" data-dz>
                    <input id="report" name="report" type="file" accept=".json,.xml,application/json,application/xml,text/xml">
                    <div><strong>Choose report file</strong> or drag &amp; drop</div>
                    <div class="dz-sub">ZAP: Report → Generate Report → Traditional JSON / XML</div>
                    <div class="dz-file" data-name>No file selected</div>
                </div>
            </div>
            <div>
                <label for="baseline">Baseline Report (optional — for diff)</label>
                <div class="dropzone" data-dz>
                    <input id="baseline" name="baseline" type="file" accept=".json,.xml,application/json,application/xml,text/xml">
                    <div><strong>Choose baseline file</strong> to compare</div>
                    <div class="dz-sub">Shows New, Fixed, and Persisting alerts</div>
                    <div class="dz-file" data-name>Optional</div>
                </div>
            </div>
        </div>
        <div class="actions">
            <button type="submit">Show findings</button>
            <button type="submit" name="use_sample" value="1" class="btn-secondary" formnovalidate>Try sample ZAP report</button>
        </div>
    </form>

    {% if error %}
        <p class="error" role="alert">{{ error }}</p>
    {% endif %}
</section>

{% if rows is not none %}
<section class="card">
    <h2>Imported findings ({{ report_format }})</h2>
    <p>{{ rows|length }} alert entries in this report.</p>
    <div class="pills">
        <span class="pill pill-high">High: {{ counts.High }}</span>
        <span class="pill pill-medium">Medium: {{ counts.Medium }}</span>
        <span class="pill pill-low">Low: {{ counts.Low }}</span>
        <span class="pill pill-info">Informational: {{ counts.Informational }}</span>
    </div>

    <div class="chart-wrap">
        <svg class="donut-svg" viewBox="0 0 120 120" id="zap-donut" aria-label="ZAP risk distribution chart"></svg>
        <div>
            <div style="font-weight:700;margin-bottom:6px;font-size:0.92rem" id="zap-chart-label">Click a slice to filter alerts</div>
            <div class="chart-legend" id="zap-legend"></div>
        </div>
    </div>
    <script id="zap-counts" type="application/json">{{ counts|tojson }}</script>

    {% if diff %}
    <div class="diff-grid">
        <div class="diff-card"><strong style="color:#fca5a5">{{ diff.new_count }}</strong>New alerts</div>
        <div class="diff-card"><strong style="color:#86efac">{{ diff.fixed_count }}</strong>Fixed alerts</div>
        <div class="diff-card"><strong style="color:#fde047">{{ diff.persisting_count }}</strong>Persisting</div>
    </div>
    {% endif %}

    {% if rows %}
    <div class="toolbar">
        <div style="display:flex;gap:8px;flex-wrap:wrap">
            <input type="search" id="zap-search" placeholder="Search alerts, CWE, or URL…">
            <select id="zap-risk">
                <option value="">All risks</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
                <option value="Informational">Informational</option>
            </select>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
            <button type="button" class="btn-secondary" id="zap-json">Export JSON</button>
            <button type="button" class="btn-secondary" id="zap-csv">Export CSV</button>
        </div>
    </div>

    <div class="table-wrapper" role="region" aria-label="ZAP findings">
        <table id="zap-table">
            <thead>
                <tr>
                    <th scope="col">Risk</th>
                    <th scope="col">Finding</th>
                    <th scope="col">Website / CWE</th>
                    <th scope="col">Recommendation</th>
                </tr>
            </thead>
            <tbody>
                {% for row in rows %}
                <tr data-risk="{{ row.risk_level }}">
                    <td><span class="pill pill-{{ 'info' if row.risk_level == 'Informational' else row.risk_level|lower }}">{{ row.risk_level }}</span><br><small style="color:#a7b0ca">{{ row.risk }}</small></td>
                    <th scope="row">{{ row.finding }}</th>
                    <td>{{ row.site }}{% if row.cweid %}<br><code>CWE-{{ row.cweid }}</code>{% endif %}<br><small style="color:#a7b0ca">{{ row.count }} instance(s)</small></td>
                    <td>
                        <details>
                            <summary>View recommendation</summary>
                            {% for paragraph in row.solution.split('</p>') %}
                                {% set text = paragraph|replace('<br>', ' ')|replace('<br/>', ' ')|replace('<br />', ' ')|striptags|trim %}
                                {% if text %}<p>{{ text }}</p>{% endif %}
                            {% endfor %}
                        </details>
                    </td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
    </div>
    <script id="zap-data" type="application/json">{{ rows|tojson }}</script>
    <script>
        const zRows = JSON.parse(document.getElementById("zap-data").textContent);
        const save = (n, m, c) => {
            const u = URL.createObjectURL(new Blob([c], { type: m }));
            const a = document.createElement("a"); a.href = u; a.download = n; a.click();
            setTimeout(() => URL.revokeObjectURL(u), 1000);
        };
        document.getElementById("zap-json").addEventListener("click", () => save("vulnexa_zap_findings.json", "application/json", JSON.stringify(zRows, null, 2)));
        document.getElementById("zap-csv").addEventListener("click", () => {
            const esc = v => '"' + String(v ?? "").replaceAll('"', '""') + '"';
            const out = [["Risk", "Risk Desc", "Finding", "Site", "CWE", "Instances", "Solution"]];
            for (const r of zRows) out.push([r.risk_level, r.risk, r.finding, r.site, r.cweid, r.count, r.solution.replace(/<[^>]+>/g, " ").trim()]);
            save("vulnexa_zap_findings.csv", "text/csv", out.map(l => l.map(esc).join(",")).join("\n"));
        });
        const filterZap = () => {
            const q = document.getElementById("zap-search").value.toLowerCase();
            const rk = document.getElementById("zap-risk").value.toLowerCase();
            document.querySelectorAll("#zap-table tbody tr").forEach(tr => {
                const okQ = !q || tr.textContent.toLowerCase().includes(q);
                const okR = !rk || tr.dataset.risk.toLowerCase() === rk;
                tr.style.display = (okQ && okR) ? "" : "none";
            });
        };
        document.getElementById("zap-search").addEventListener("input", filterZap);
        document.getElementById("zap-risk").addEventListener("change", filterZap);
        (() => {
            const counts = JSON.parse(document.getElementById("zap-counts").textContent);
            const svg = document.getElementById("zap-donut");
            const legend = document.getElementById("zap-legend");
            const label = document.getElementById("zap-chart-label");
            const colors = { High: "#f97316", Medium: "#eab308", Low: "#38bdf8", Informational: "#94a3b8" };
            const entries = Object.entries(counts).filter(([, v]) => v > 0);
            const total = entries.reduce((s, [, v]) => s + v, 0);
            const r = 44, circ = 2 * Math.PI * r, ns = "http://www.w3.org/2000/svg";
            const center = document.createElementNS(ns, "text");
            center.setAttribute("x", "60"); center.setAttribute("y", "65");
            center.setAttribute("text-anchor", "middle"); center.setAttribute("fill", "#f8fafc");
            center.setAttribute("font-size", "20"); center.setAttribute("font-weight", "800");
            center.textContent = total;
            let offset = 0;
            for (const [rk, val] of entries) {
                const len = (val / total) * circ;
                const c = document.createElementNS(ns, "circle");
                c.setAttribute("cx", "60"); c.setAttribute("cy", "60"); c.setAttribute("r", r);
                c.setAttribute("fill", "none"); c.setAttribute("stroke", colors[rk]); c.setAttribute("stroke-width", "12");
                c.setAttribute("stroke-dasharray", `${len} ${circ}`); c.setAttribute("stroke-dashoffset", -offset);
                c.setAttribute("transform", "rotate(-90 60 60)");
                c.classList.add("donut-seg");
                const pick = () => {
                    const sel = document.getElementById("zap-risk");
                    sel.value = (sel.value === rk) ? "" : rk;
                    filterZap();
                };
                c.addEventListener("mouseenter", () => { center.textContent = val; label.textContent = `${rk}: ${val} alert(s) — click to filter`; });
                c.addEventListener("mouseleave", () => { center.textContent = total; label.textContent = "Click a slice to filter alerts"; });
                c.addEventListener("click", pick);
                svg.appendChild(c);
                const li = document.createElement("span");
                li.className = "legend-item";
                li.innerHTML = `<span class="legend-dot" style="background:${colors[rk]}"></span>${rk}: <strong>${val}</strong>`;
                li.addEventListener("click", pick);
                legend.appendChild(li);
                offset += len;
            }
            svg.appendChild(center);
        })();
    </script>
    {% else %}
        <p>The imported report contains no alerts.</p>
    {% endif %}
</section>
{% endif %}
</main>

<footer>
    Uploaded reports are parsed strictly in memory and are not stored on the server.
</footer>

<script>
    document.querySelectorAll("[data-dz]").forEach(dz => {
        const input = dz.querySelector('input[type="file"]');
        const label = dz.querySelector("[data-name]");
        input.addEventListener("change", () => {
            label.textContent = input.files.length ? `${input.files[0].name} (${Math.ceil(input.files[0].size / 1024)} KB)` : "No file selected";
        });
        ["dragenter", "dragover"].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.add("dragover"); }));
        ["dragleave", "drop"].forEach(ev => dz.addEventListener(ev, () => dz.classList.remove("dragover")));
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
            scanY = (scanY + 0.7) % (H + 140);
            const grad = ctx.createLinearGradient(0, scanY - 120, 0, scanY);
            grad.addColorStop(0, "transparent");
            grad.addColorStop(1, col.scan);
            ctx.fillStyle = grad;
            ctx.fillRect(0, scanY - 120, W, 120);
            for (let i = 0; i < nodes.length; i++) {
                const a = nodes[i];
                if (!reduced) {
                    a.x += a.vx; a.y += a.vy;
                    if (a.x < 0 || a.x > W) a.vx *= -1;
                    if (a.y < 0 || a.y > H) a.vy *= -1;
                }
                ctx.beginPath(); ctx.arc(a.x, a.y, a.r, 0, Math.PI * 2);
                ctx.fillStyle = col.dot; ctx.fill();
                for (let j = i + 1; j < nodes.length; j++) {
                    const b = nodes[j];
                    const d = Math.hypot(a.x - b.x, a.y - b.y);
                    if (d < 135) {
                        ctx.strokeStyle = `rgba(${col.line}, ${(1 - d / 135) * 0.22})`;
                        ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
                    }
                }
                const dm = Math.hypot(a.x - mouse.x, a.y - mouse.y);
                if (dm < 170) {
                    ctx.strokeStyle = `rgba(${col.line}, ${(1 - dm / 170) * 0.42})`;
                    ctx.lineWidth = 1.2; ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(mouse.x, mouse.y); ctx.stroke();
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


def field(record, key, fallback):
    value = record.get(key)
    return value.strip() if isinstance(value, str) and value.strip() else fallback


def normalize_risk(riskcode, riskdesc):
    rc = str(riskcode or "").strip().lower()
    if rc in RISK_MAP:
        return RISK_MAP[rc]
    return RISK_MAP.get((riskdesc or "").split("(", 1)[0].strip().lower(), "Informational")


def parse_zap_json(raw):
    try:
        report = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise ValueError("Choose a valid JSON report exported from ZAP.") from exc

    if not isinstance(report, dict) or not isinstance(report.get("site"), list):
        raise ValueError("Export the report using ZAP’s Traditional JSON Report template.")

    rows = []
    for site in report["site"]:
        if not isinstance(site, dict) or not isinstance(site.get("alerts"), list):
            raise ValueError("The report contains an invalid site entry.")
        site_name = field(site, "@name", "Website name unavailable")
        for alert in site["alerts"]:
            if not isinstance(alert, dict):
                raise ValueError("The report contains an invalid alert entry.")
            riskdesc = field(alert, "riskdesc", "Unavailable")
            rows.append({
                "site": site_name,
                "pluginid": str(alert.get("pluginid") or ""),
                "finding": field(alert, "alert", field(alert, "name", "Unnamed alert")),
                "risk": riskdesc,
                "risk_level": normalize_risk(alert.get("riskcode"), riskdesc),
                "cweid": str(alert.get("cweid") or ""),
                "count": len(alert.get("instances") or []) or int(alert.get("count") or 1),
                "solution": field(alert, "solution", "No recommendation included."),
            })
    rows.sort(key=lambda r: (RISK_ORDER.get(r["risk_level"], 99), r["finding"]))
    return rows, "JSON"


def parse_zap_xml(raw):
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError("Choose a valid XML report exported from ZAP.") from exc

    rows = []
    for site in root.findall(".//site"):
        site_name = site.attrib.get("name") or "Website name unavailable"
        for alert in site.findall("./alerts/alertitem"):
            riskdesc = alert.findtext("riskdesc") or "Unavailable"
            riskcode = alert.findtext("riskcode") or ""
            instances = alert.findall("./instances/instance")
            rows.append({
                "site": site_name,
                "pluginid": alert.findtext("pluginid") or "",
                "finding": alert.findtext("alert") or alert.findtext("name") or "Unnamed alert",
                "risk": riskdesc,
                "risk_level": normalize_risk(riskcode, riskdesc),
                "cweid": alert.findtext("cweid") or "",
                "count": len(instances) or 1,
                "solution": alert.findtext("solution") or "No recommendation included.",
            })
    rows.sort(key=lambda r: (RISK_ORDER.get(r["risk_level"], 99), r["finding"]))
    return rows, "XML"


def read_zap_report(upload, filename=""):
    raw = upload.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError("The report exceeds the 2 MB limit.")
    text = raw.decode("utf-8", errors="replace").lstrip("\ufeff")
    if filename.lower().endswith(".xml") or text.lstrip().startswith("<"):
        return parse_zap_xml(text)
    return parse_zap_json(text)


def compute_counts(rows):
    counts = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for r in rows:
        counts[r["risk_level"]] = counts.get(r["risk_level"], 0) + 1
    return counts


def compare_reports(current, baseline):
    key = lambda r: (r.get("pluginid") or r["finding"], r["finding"])
    curr_keys = {key(r) for r in current}
    base_keys = {key(r) for r in baseline}
    return {
        "new_count": len(curr_keys - base_keys),
        "fixed_count": len(base_keys - curr_keys),
        "persisting_count": len(curr_keys & base_keys),
    }


@zap.route("/zap-report", methods=["GET", "POST"])
def import_report():
    rows = error = diff = None
    counts = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    report_format = "JSON"

    if request.method == "POST":
        if request.content_length and request.content_length > (MAX_REPORT_BYTES * 2) + 131072:
            error = "The uploaded files exceed the 2 MB per-file limit."
        else:
            use_sample = request.form.get("use_sample") == "1"
            upload = request.files.get("report")
            baseline = request.files.get("baseline")
            try:
                if use_sample:
                    rows, report_format = parse_zap_json(json.dumps(SAMPLE_ZAP_REPORT))
                elif upload is None or not upload.filename:
                    raise ValueError("Choose a ZAP JSON/XML report first (or try the sample report).")
                else:
                    rows, report_format = read_zap_report(upload.stream, upload.filename)

                counts = compute_counts(rows)
                if baseline and baseline.filename:
                    base_rows, _ = read_zap_report(baseline.stream, baseline.filename)
                    diff = compare_reports(rows, base_rows)
            except ValueError as exc:
                error = str(exc)

    return render_template_string(
        TEMPLATE,
        rows=rows,
        counts=counts,
        diff=diff,
        report_format=report_format,
        error=error,
    )
