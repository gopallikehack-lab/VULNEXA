from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import re
from urllib.parse import quote

from flask import Blueprint, render_template, request
import requests


software = Blueprint("software", __name__, template_folder="templates")
OSV_QUERY = "https://api.osv.dev/v1/querybatch"
OSV_DETAILS = "https://api.osv.dev/v1/vulns/"
ECOSYSTEMS = ("PyPI", "npm", "NuGet", "crates.io", "Go", "RubyGems")
PACKAGE_LINE = re.compile(r"([A-Za-z0-9@_./+-]+)==([A-Za-z0-9][A-Za-z0-9.!_+~-]*)")


def parse_inventory(text):
    packages = []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.partition("#")[0].strip()
        if not line:
            continue

        match = PACKAGE_LINE.fullmatch(line)
        if not match:
            raise ValueError(f"Line {number} must use package==exact-version.")
        packages.append(match.groups())

    packages = list(dict.fromkeys(packages))
    if not 1 <= len(packages) <= 100:
        raise ValueError("Enter between 1 and 100 distinct package versions.")
    return packages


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


@software.route("/software", methods=["GET", "POST"])
def check():
    ecosystem = request.form.get("ecosystem", "PyPI")
    inventory = request.form.get("inventory", "")
    application = request.form.get("application", "").strip()
    report = error = None

    if request.method == "POST":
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
        ecosystem=ecosystem,
        application=application,
        inventory=inventory,
        report=report,
        error=error,
    )
