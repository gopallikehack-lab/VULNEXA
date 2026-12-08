from flask import Flask, render_template_string, request
import requests

from software_check import software
from zap_report import zap


app = Flask(__name__)
app.register_blueprint(software)
app.register_blueprint(zap)

SECURITY_HEADERS = (
    (
        "Content-Security-Policy",
        "Controls which scripts and other resources the browser can load.",
        "Review which resources your site needs, then test a policy before enforcing it.",
    ),
    (
        "X-Frame-Options",
        "Controls whether another page can display this page in a frame.",
        "Check whether your Content Security Policy already uses frame-ancestors.",
    ),
    (
        "Strict-Transport-Security",
        "Tells browsers to use HTTPS on future visits.",
        "Consider enabling HSTS once HTTPS works reliably.",
    ),
)

HTML_TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>VULNEXA Scanner</title>

    <style>
        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            padding: 48px 16px;
            background: #1e1e2f;
            color: #fff;
            font: 16px/1.5 system-ui, sans-serif;
            text-align: center;
        }

        .container {
            max-width: 820px;
            margin: auto;
            padding: clamp(18px, 4vw, 32px);
            background: #2b2b40;
            border-radius: 12px;
        }

        h1 {
            margin-top: 0;
        }

        a {
            color: #bde2ff;
        }

        input, button {
            padding: 10px 14px;
            border: 1px solid transparent;
            border-radius: 7px;
            font: inherit;
        }

        input {
            width: min(100%, 420px);
            margin-bottom: 10px;
        }

        button {
            background: #86efac;
            color: #10271a;
            font-weight: 700;
            cursor: pointer;
        }

        :focus-visible {
            outline: 2px solid #93c5fd;
            outline-offset: 3px;
        }

        .result-box {
            margin-top: 24px;
            padding: clamp(14px, 3vw, 20px);
            background: #1e1e2f;
            border-radius: 8px;
            text-align: left;
        }

        .result-box h2 {
            margin-top: 0;
        }

        .target {
            overflow-wrap: anywhere;
        }

        .table-wrapper {
            overflow-x: auto;
        }

        table {
            width: 100%;
            min-width: 600px;
            border-collapse: collapse;
        }

        caption {
            padding-bottom: 8px;
            color: #d3daed;
            text-align: left;
        }

        th, td {
            padding: 12px;
            border-bottom: 1px solid #45455b;
            text-align: left;
            vertical-align: top;
        }

        thead th {
            background: #35354e;
        }

        .present { color: #86efac; }
        .missing { color: #fcd68a; }
        .error { color: #ffb5bb; }
        button {
    transition: background-color 180ms ease, box-shadow 180ms ease;
}

button:hover {
    background-color: #a7f3c4;
    box-shadow: 0 0 14px rgba(134, 239, 172, 0.30);
}

.result-box {
    animation: report-appear 260ms ease-out;
}

@keyframes report-appear {
    from { opacity: 0; }
    to { opacity: 1; }
}

tbody tr > * {
    transition: background-color 180ms ease;
}

tbody tr:hover > * {
    background-color: #303049;
}

@media (prefers-reduced-motion: reduce) {
    button, tbody tr > * {
        transition: none;
    }

    .result-box {
        animation: none;
    }
}
    </style>
</head>

<body>
    <main class="container">
        <h1>🛡️ VULNEXA Scanner</h1>
        <p>
            <a href="{{ url_for('software.check') }}">
                Check application or software
            </a>
        </p>
        <p><a href="{{ url_for('zap.import_report') }}">Import ZAP Report</a></p>
        <p>Enter a website URL you’re authorized to check.</p>

        <form method="post">
            <input type="url" name="url" aria-label="Website URL"
                   placeholder="https://example.com" value="{{ target }}" required>
            <button type="submit">Start Scan</button>
        </form>

        {% if error %}
        <p class="result-box error" role="alert">{{ error }}</p>
        {% elif rows %}
        <section class="result-box" aria-labelledby="scan-heading">
            <h2 id="scan-heading">Website Scan Report</h2>
            <p class="target"><strong>Website:</strong> {{ target }}</p>

            <div class="table-wrapper">
                <table>
                    <caption>HTTP security headers</caption>
                    <thead>
                        <tr>
                            <th scope="col">Header</th>
                            <th scope="col">Status</th>
                            <th scope="col">What it does</th>
                            <th scope="col">Recommendation</th>
                        </tr>
                    </thead>
                    <tbody>
                        {% for row in rows %}
                        <tr>
                            <th scope="row">{{ row.name }}</th>
                            <td>
                                {% if row.present %}
                                <strong class="present">Present</strong>
                                {% else %}
                                <strong class="missing">Missing</strong>
                                {% endif %}
                            </td>
                            <td>{{ row.description }}</td>
                            <td>
                                {% if row.present %}
                                Review whether the header value suits your site.
                                {% else %}
                                {{ row.recommendation }}
                                {% endif %}
                            </td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>

            <p>This report checks header presence. Header values require separate review.</p>
        </section>
        {% endif %}
    </main>
</body>
</html>
"""


@app.route("/", methods=["GET", "POST"])
def home():
    target = ""
    rows = []
    error = None

    if request.method == "POST":
        target = request.form.get("url", "").strip()

        if not target.lower().startswith(("http://", "https://")):
            error = "Enter a full website URL starting with https:// or http://."
        else:
            try:
                with requests.get(target, timeout=10, stream=True) as response:
                    rows = [
                        {
                            "name": name,
                            "present": name in response.headers,
                            "description": description,
                            "recommendation": recommendation,
                        }
                        for name, description, recommendation in SECURITY_HEADERS
                    ]
            except requests.RequestException:
                error = "VULNEXA could not connect to that website. Check the URL and try again."

    return render_template_string(
        HTML_TEMPLATE,
        target=target,
        rows=rows,
        error=error,
    )


if __name__ == "__main__":
    app.run()
