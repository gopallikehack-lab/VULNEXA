import json

from flask import Blueprint, render_template_string, request


zap = Blueprint("zap", __name__)
MAX_REPORT_BYTES = 2 * 1024 * 1024

TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Import ZAP Report | VULNEXA</title>
    <style>
        * { box-sizing: border-box; }
        body {
            margin: 0;
            padding: 32px 16px;
            background: #1e1e2f;
            color: #fff;
            font: 16px/1.5 system-ui, sans-serif;
        }
        main {
            max-width: 960px;
            margin: auto;
            padding: clamp(16px, 4vw, 32px);
            border-radius: 12px;
            background: #2b2b40;
        }
        a { color: #bde2ff; }
        label { display: block; margin-bottom: 8px; }
        input { max-width: 100%; margin-right: 12px; }
        button {
            margin-top: 10px;
            padding: 10px 16px;
            border: 0;
            border-radius: 7px;
            background: #86efac;
            color: #10271a;
            font: inherit;
            font-weight: 700;
            cursor: pointer;
        }
        .table-wrapper { overflow-x: auto; }
        table { width: 100%; min-width: 580px; border-collapse: collapse; }
        th, td {
            padding: 12px;
            border-bottom: 1px solid #555571;
            text-align: left;
            vertical-align: top;
            overflow-wrap: anywhere;
        }
        thead { background: #373751; }
        .error { color: #ffb5bb; }
        .table-wrapper {
    width: 100%;
    overflow-x: auto;
}

.table-wrapper table {
    width: 100%;
    min-width: 680px;
    table-layout: fixed;
    border-collapse: collapse;
}

.table-wrapper th,
.table-wrapper td {
    padding: 12px;
    text-align: left;
    vertical-align: top;
    line-height: 1.5;
    word-break: normal;
    overflow-wrap: break-word;
}

.table-wrapper thead th:nth-child(1) { width: 22%; }
.table-wrapper thead th:nth-child(2) { width: 30%; }
.table-wrapper thead th:nth-child(3) { width: 18%; }
.table-wrapper thead th:nth-child(4) { width: 30%; }

.table-wrapper summary {
    color: #bde2ff;
    cursor: pointer;
}

.table-wrapper details p {
    margin: 10px 0 0;
}
    </style>
</head>
<body>
<main>
    <nav><a href="{{ url_for('home') }}">Back to VULNEXA</a></nav>
    <h1>Import ZAP Report</h1>

    <form method="post" enctype="multipart/form-data">
        <label for="report">Traditional JSON Report (up to 2 MB)</label>
        <input id="report" name="report" type="file"
               accept=".json,application/json" required>
        <button type="submit">Show findings</button>
    </form>

    {% if error %}
        <p class="error" role="alert">{{ error }}</p>
    {% elif rows is not none %}
        <h2>Imported findings</h2>
        <p>{{ rows|length }} alert entries in this report.</p>

        {% if rows %}
        <div class="table-wrapper" role="region" aria-label="ZAP findings">
            <table>
                <thead>
                    <tr>
                        <th scope="col">Website</th>
                        <th scope="col">Finding</th>
                        <th scope="col">Risk / Confidence</th>
                        <th scope="col">Recommendation</th>
                    </tr>
                </thead>
                <tbody>
                    {% for row in rows %}
                    <tr>
                        <td>{{ row.site }}</td>
                        <th scope="row">{{ row.finding }}</th>
                        <td>{{ row.risk }}</td>
                        <td>
                            <details>
                              <summary>View recommendation</summary>
                              {% for paragraph in row.solution.split('</p>') %}
                                    {% set text = paragraph|replace('<br>', ' ')|replace('<br/>', ' ')|replace('<br />', ' ')|striptags|trim %}
                                    {% if text %}
                                       <p>{{ text }}</p>
                                    {% endif %}
                                {% endfor %}
                            </details>
                        </td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
        {% else %}
            <p>The imported report contains no alerts.</p>
        {% endif %}
    {% endif %}
</main>
</body>
</html>
"""


def field(record, key, fallback):
    value = record.get(key)
    return value.strip() if isinstance(value, str) and value.strip() else fallback


def read_zap_report(upload):
    raw = upload.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError("The report exceeds the 2 MB limit.")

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

            rows.append({
                "site": site_name,
                "finding": field(alert, "alert", field(alert, "name", "Unnamed alert")),
                "risk": field(alert, "riskdesc", "Unavailable"),
                "solution": field(alert, "solution", "No recommendation included."),
            })

    return rows


@zap.route("/zap-report", methods=["GET", "POST"])
def import_report():
    rows = error = None

    if request.method == "POST":
        # Leave room for the upload form's multipart headers.
        if request.content_length and request.content_length > MAX_REPORT_BYTES + 65536:
            error = "The report exceeds the 2 MB limit."
        else:
            upload = request.files.get("report")
            if upload is None or not upload.filename:
                error = "Choose a ZAP JSON report first."
            else:
                try:
                    rows = read_zap_report(upload.stream)
                except ValueError as exc:
                    error = str(exc)

    return render_template_string(TEMPLATE, rows=rows, error=error)
  
