from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import re
from urllib.parse import quote

from flask import Blueprint, jsonify, render_template, request
import requests


software = Blueprint("software", __name__, template_folder="templates")
OSV_QUERY = "https://api.osv.dev/v1/querybatch"
OSV_DETAILS = "https://api.osv.dev/v1/vulns/"
ECOSYSTEMS = ("PyPI", "npm", "NuGet", "crates.io", "Go", "RubyGems")
ECOSYSTEM_HINTS = {
    "PyPI": {"placeholder": "requests==2.19.1", "sample": "requests==2.19.1\nFlask==1.1.2"},
    "npm": {"placeholder": "lodash@4.17.15", "sample": "lodash@4.17.15\naxios@0.21.1"},
    "NuGet": {"placeholder": "Newtonsoft.Json==12.0.1", "sample": "Newtonsoft.Json==12.0.1"},
    "crates.io": {"placeholder": "regex==1.5.4", "sample": "regex==1.5.4\nchrono==0.4.19"},
    "Go": {"placeholder": "golang.org/x/text@v0.3.6", "sample": "golang.org/x/text@v0.3.6"},
    "RubyGems": {"placeholder": "rails==6.0.3", "sample": "rails==6.0.3\nnokogiri==1.11.1"},
}
PACKAGE_SEP_LINE = re.compile(r"^([A-Za-z0-9@_./+-]+)\s*(?:==|@|=|:|\s)\s*([A-Za-z0-9][A-Za-z0-9.!_+~-]*)$")
MAX_MANIFEST_BYTES = 2 * 1024 * 1024


def parse_inventory(text):
    packages = []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.partition("#")[0].strip()
        if not line:
            continue

        # Support scoped npm packages like @babel/core@7.12.0
        if line.startswith("@") and line.count("@") >= 2:
            name, version = line.rsplit("@", 1)
            packages.append((name.strip(), version.strip()))
            continue

        match = PACKAGE_SEP_LINE.fullmatch(line)
        if not match:
            raise ValueError(f"Line {number} must use package==version (or package@version).")
        name = re.sub(r"\[.*\]", "", match.group(1)).strip()
        packages.append((name, match.group(2).strip()))

    packages = list(dict.fromkeys(packages))
    if not 1 <= len(packages) <= 100:
        raise ValueError("Enter between 1 and 100 distinct package versions.")
    return packages


def parse_manifest_file(filename, content):
    lower = (filename or "").lower()
    if lower.endswith("requirements.txt") or lower.endswith(".txt"):
        lines = []
        for line in content.splitlines():
            s = line.strip()
            if s and not s.startswith(("#", "-")) and "==" in s:
                lines.append(s.split(";", 1)[0].strip())
        return "PyPI", "\n".join(lines)

    if lower == "package.json":
        data = json.loads(content)
        lines = []
        for section in ("dependencies", "devDependencies"):
            for name, ver in (data.get(section) or {}).items():
                cleaned = re.sub(r"^[\^~>=<]+", "", str(ver)).strip()
                if cleaned and not cleaned.startswith(("file:", "git+", "http")):
                    lines.append(f"{name}@{cleaned}")
        return "npm", "\n".join(lines)

    if lower == "package-lock.json":
        data = json.loads(content)
        lines = []
        if isinstance(data.get("packages"), dict):
            for path, meta in data["packages"].items():
                if path and isinstance(meta, dict) and meta.get("version"):
                    lines.append(f"{path.split('node_modules/')[-1]}@{meta['version']}")
        else:
            for name, meta in (data.get("dependencies") or {}).items():
                if isinstance(meta, dict) and meta.get("version"):
                    lines.append(f"{name}@{meta['version']}")
        return "npm", "\n".join(dict.fromkeys(lines))

    if lower == "go.mod":
        lines = []
        in_req = False
        for line in content.splitlines():
            s = line.strip()
            if s.startswith("require ("):
                in_req = True
                continue
            if in_req and s == ")":
                in_req = False
                continue
            if s.startswith("require "):
                s = s[len("require "):].strip()
            elif not in_req:
                continue
            parts = s.split()
            if len(parts) >= 2 and parts[1].startswith("v"):
                lines.append(f"{parts[0]}@{parts[1]}")
        return "Go", "\n".join(lines)

    if lower == "cargo.lock":
        lines = []
        name = None
        for line in content.splitlines():
            s = line.strip()
            if s.startswith("name = "):
                name = s.split("=", 1)[1].strip().strip('"')
            elif s.startswith("version = ") and name:
                lines.append(f"{name}=={s.split('=', 1)[1].strip().strip(chr(34))}")
                name = None
        return "crates.io", "\n".join(lines)

    if lower == "gemfile.lock":
        lines = []
        for line in content.splitlines():
            m = re.match(r"^\s{4}([a-zA-Z0-9_\-]+)\s+\(([\w.\-]+)\)\s*$", line)
            if m:
                lines.append(f"{m.group(1)}=={m.group(2)}")
        return "RubyGems", "\n".join(lines)

    return None, content


def query_advisories(ecosystem, packages):
    pending = [
        (index, {
            "package": {"ecosystem": ecosystem, "name": name},
            "version": version,
        })
        for index, (name, version) in enumerate(packages)
    ]
    matches = [set() for _ in packages]

    for _ in range(5):
        response = requests.post(
            OSV_QUERY,
            json={"queries": [query for _, query in pending]},
            timeout=10,
            allow_redirects=False,
        )
        if response.status_code != 200:
            raise ValueError("Unexpected OSV response status.")

        results = response.json()["results"]
        if not isinstance(results, list) or len(results) != len(pending):
            raise ValueError("Incomplete OSV response.")

        next_page = []
        for (index, query), result in zip(pending, results):
            matches[index].update(
                advisory["id"] for advisory in result.get("vulns", [])
            )
            token = result.get("next_page_token")
            if token:
                next_page.append((index, {**query, "page_token": token}))

        if not next_page:
            return {
                package: sorted(advisory_ids)
                for package, advisory_ids in zip(packages, matches)
            }
        pending = next_page

    raise ValueError("OSV pagination exceeded the lookup limit.")


def load_advisory(advisory_id):
    try:
        response = requests.get(
            OSV_DETAILS + quote(advisory_id, safe=""),
            timeout=3,
            allow_redirects=False,
        )
        if response.status_code == 200:
            detail = response.json()
            if isinstance(detail, dict):
                return detail
    except (requests.RequestException, ValueError):
        pass

    return {}


def normalize_package_name(ecosystem, name):
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem in ("npm", "NuGet"):
        return name.lower()
    return name


def format_advisory(ecosystem, name, advisory_id, detail):
    fixes = []
    severity = detail.get("database_specific", {}).get("severity")
    checked_name = normalize_package_name(ecosystem, name)

    for affected in detail.get("affected", []):
        package = affected.get("package", {})
        if package.get("ecosystem") != ecosystem:
            continue
        if normalize_package_name(ecosystem, package.get("name", "")) != checked_name:
            continue

        if not severity:
            severity = affected.get("database_specific", {}).get("severity")

        for version_range in affected.get("ranges", []):
            if version_range.get("type") == "GIT":
                continue
            for event in version_range.get("events", []):
                if event.get("fixed"):
                    fixes.append(event["fixed"])

    return {
        "id": advisory_id,
        "summary": detail.get("summary") or "See the linked advisory for details.",
        "severity": severity,
        "fixes": list(dict.fromkeys(fixes)),
    }


def build_report(application, ecosystem, matches):
    advisory_ids = list(dict.fromkeys(
        advisory_id
        for package_matches in matches.values()
        for advisory_id in package_matches
    ))[:24]

    with ThreadPoolExecutor(max_workers=8) as pool:
        details = dict(zip(advisory_ids, pool.map(load_advisory, advisory_ids)))

    groups = []
    for (name, version), package_matches in matches.items():
        groups.append({
            "name": name,
            "version": version,
            "advisories": [
                format_advisory(ecosystem, name, advisory_id, details.get(advisory_id, {}))
                for advisory_id in package_matches
            ],
        })

    return {
        "application": application or "Software dependency inventory",
        "ecosystem": ecosystem,
        "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "count": len(matches),
        "match_count": sum(len(package_matches) for package_matches in matches.values()),
        "groups": groups,
    }


@software.route("/software/parse-manifest", methods=["POST"])
def parse_manifest_endpoint():
    upload = request.files.get("manifest")
    if not upload or not upload.filename:
        return jsonify({"error": "No file provided."}), 400
    raw = upload.read(MAX_MANIFEST_BYTES)
    try:
        eco, parsed = parse_manifest_file(upload.filename, raw.decode("utf-8", errors="replace"))
    except (ValueError, KeyError, TypeError):
        return jsonify({"error": "Could not parse manifest file."}), 400
    return jsonify({"ecosystem": eco, "inventory": parsed})


@software.route("/software", methods=["GET", "POST"])
def check():
    ecosystem = request.form.get("ecosystem", "PyPI")
    inventory = request.form.get("inventory", "")
    application = request.form.get("application", "").strip()
    report = error = None

    if request.method == "POST":
        manifest = request.files.get("manifest")
        if manifest and manifest.filename:
            try:
                raw = manifest.read(MAX_MANIFEST_BYTES)
                detected, parsed = parse_manifest_file(manifest.filename, raw.decode("utf-8", errors="replace"))
                if detected:
                    ecosystem = detected
                if parsed.strip():
                    inventory = parsed
            except (ValueError, KeyError, TypeError):
                error = "Could not parse the uploaded manifest file."

        if not error:
            try:
                if ecosystem not in ECOSYSTEMS:
                    raise ValueError("Select a supported package ecosystem.")
                if len(inventory) > 16000 or len(application) > 100:
                    raise ValueError("The inventory or application name is too long.")
                packages = parse_inventory(inventory)
            except ValueError as exc:
                error = str(exc)
            else:
                try:
                    matches = query_advisories(ecosystem, packages)
                except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError):
                    error = "The advisory lookup could not be completed. Try again later."
                else:
                    report = build_report(application, ecosystem, matches)

    return render_template(
        "software.html",
        ecosystems=ECOSYSTEMS,
        ecosystem_hints=ECOSYSTEM_HINTS,
        ecosystem=ecosystem,
        application=application,
        inventory=inventory,
        report=report,
        error=error,
    )
