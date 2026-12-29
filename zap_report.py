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
        * { box-sizing: border-box; }
        body {
            margin: 0;
            background: #1e1e2f;
            color: #eef0f6;
            font: 16px/1.5 system-ui, -apple-system, sans-serif;
            min-height: 100vh;
            display: flex;
            flex-direction: column;
        }
        a { color: #bde2ff; text-decoration: none; }
        a:hover { text-decoration: underline; }
        code { background: rgba(0,0,0,0.25); padding: 2px 6px; border-radius: 5px; font-size: 0.88em; }
        .site-header { background: #232336; border-bottom: 1px solid #3d3d5c; }
        .header-inner {
            max-width: 960px; margin: auto; padding: 12px 16px;
            display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
        }
        .brand { font-weight: 700; font-size: 1.1rem; color: #fff; }
        .main-nav { display: flex; gap: 6px; flex-wrap: wrap; }
        .main-nav a { padding: 6px 12px; border-radius: 7px; color: #b7bfd9; font-size: 0.92rem; font-weight: 500; }
        .main-nav a:hover { background: rgba(255,255,255,0.06); color: #fff; text-decoration: none; }
        .main-nav a.active { background: rgba(189,226,255,0.14); color: #bde2ff; }
        main { width: 100%; max-width: 960px; margin: 28px auto; padding: 0 16px; flex: 1; }
        .card { background: #2b2b40; border: 1px solid #3d3d5c; border-radius: 12px; padding: clamp(18px, 4vw, 28px); margin-bottom: 20px; }
        h1, h2 { margin-top: 0; }
        .subtitle { color: #b7bfd9; margin-top: -6px; }
        .two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; }
        label { display: block; margin-bottom: 6px; font-weight: 600; font-size: 0.92rem; }
        .dropzone {
            position: relative; border: 2px dashed #454566; border-radius: 10px; padding: 16px;
            background: #232336; text-align: center; cursor: pointer;
        }
        .dropzone:hover, .dropzone.dragover { border-color: #bde2ff; background: rgba(189,226,255,0.06); }
        .dropzone input[type="file"] { position: absolute; inset: 0; opacity: 0; cursor: pointer; width: 100%; height: 100%; }
        .dz-sub { color: #a7b0ca; font-size: 0.82rem; margin-top: 4px; }
        .dz-file { color: #86efac; font-size: 0.84rem; font-weight: 600; margin-top: 6px; }
        .actions { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 14px; }
        button {
            padding: 10px 16px; border: 0; border-radius: 7px;
            background: #86efac; color: #10271a; font: inherit; font-weight: 700; cursor: pointer;
        }
        button:hover { background: #a7f3c4; }
        .btn-secondary { background: #232336; color: #bde2ff; border: 1px solid #454566; font-weight: 600; font-size: 0.88rem; }
        .btn-secondary:hover { background: #303049; }
        .error {
            color: #fecaca; background: rgba(239,68,68,0.14);
            border: 1px solid rgba(239,68,68,0.45); padding: 12px; border-radius: 8px; margin-top: 14px;
        }
        .pills { display: flex; gap: 6px; flex-wrap: wrap; margin: 10px 0 12px; }
        .pill { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 0.76rem; font-weight: 700; text-transform: uppercase; }
        .pill-high { background: rgba(249,115,22,0.2); color: #fdba74; }
        .pill-medium { background: rgba(234,179,8,0.2); color: #fde047; }
        .pill-low { background: rgba(56,189,248,0.2); color: #7dd3fc; }
        .pill-info { background: rgba(148,163,184,0.2); color: #cbd5e1; }
        .bar { display: flex; height: 12px; border-radius: 999px; overflow: hidden; background: #232336; margin-bottom: 14px; }
        .seg-high { background: #f97316; } .seg-medium { background: #eab308; } .seg-low { background: #38bdf8; } .seg-info { background: #94a3b8; }
        .diff-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-bottom: 14px; }
        .diff-card { background: #232336; border: 1px solid #3f3f59; border-radius: 8px; padding: 10px; text-align: center; }
        .diff-card strong { display: block; font-size: 1.4rem; }
        .toolbar { display: flex; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin: 12px 0; }
        .toolbar input[type="search"], .toolbar select {
            padding: 7px 10px; background: #232336; color: #fff; border: 1px solid #454566; border-radius: 7px; font: inherit; font-size: 0.88rem;
        }
        .table-wrapper { overflow-x: auto; }
        table { width: 100%; min-width: 680px; border-collapse: collapse; }
        th, td { padding: 11px 12px; border-bottom: 1px solid #3f3f59; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
        thead { background: #35354e; }
        details summary { color: #bde2ff; cursor: pointer; }
        footer { max-width: 960px; margin: 0 auto 24px; padding: 0 16px; color: #9aa3be; font-size: 0.84rem; text-align: center; }
    </style>
</head>
<body>
<header class="site-header">
    <div class="header-inner">
        <a class="brand" href="{{ url_for('home') }}">🛡️ VULNEXA Scanner</a>
        <nav class="main-nav" aria-label="Primary navigation">
            <a href="{{ url_for('home') }}">Website Scan</a>
            <a href="{{ url_for('software.check') }}">Software Check</a>
            <a href="{{ url_for('zap.import_report') }}" class="active">ZAP Report</a>
        </nav>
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

    {% if rows %}
    {% set total = rows|length %}
    <div class="bar" aria-label="Risk distribution">
        {% if counts.High %}<div class="seg-high" style="width: {{ (counts.High / total * 100)|round(1) }}%"></div>{% endif %}
        {% if counts.Medium %}<div class="seg-medium" style="width: {{ (counts.Medium / total * 100)|round(1) }}%"></div>{% endif %}
        {% if counts.Low %}<div class="seg-low" style="width: {{ (counts.Low / total * 100)|round(1) }}%"></div>{% endif %}
        {% if counts.Informational %}<div class="seg-info" style="width: {{ (counts.Informational / total * 100)|round(1) }}%"></div>{% endif %}
    </div>
    {% endif %}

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
