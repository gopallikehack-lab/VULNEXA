from datetime import datetime, timezone
import re

from flask import Blueprint, redirect, render_template, request, session, url_for
import requests

software = Blueprint("software", __name__, template_folder="templates")

# OSV API Endpoint
OSV_QUERY = "https://api.osv.dev/v1/querybatch"

# Supported ecosystems
ECOSYSTEMS = (
    "PyPI",
    "npm",
    "NuGet",
    "crates.io",
    "Go",
    "RubyGems",
)

# package==version format
PACKAGE_LINE = re.compile(
    r"([A-Za-z0-9@_./+-]+)==([A-Za-z0-9][A-Za-z0-9.!_+~-]*)"
)


def parse_inventory(text):
    packages = []

    for number, line in enumerate(text.splitlines(), start=1):
        line = line.partition("#")[0].strip()

        if not line:
            continue

        if len(line) > 200:
            raise ValueError(
                f"Line {number}: Package entry is too long."
            )

        match = PACKAGE_LINE.fullmatch(line)

        if not match:
            raise ValueError(
                f"Line {number} must use package==exact-version format."
            )

        packages.append(match.groups())

    # Remove duplicates
    packages = list(dict.fromkeys(packages))

    if not 1 <= len(packages) <= 100:
        raise ValueError(
            "Enter between 1 and 100 distinct package versions."
        )

    return packages


def query_advisories(ecosystem, packages):
    pending = [
        (
            index,
            {
                "package": {
                    "ecosystem": ecosystem,
                    "name": name,
                },
                "version": version,
            },
        )
        for index, (name, version) in enumerate(packages)
    ]

    findings = [[] for _ in packages]

    for _ in range(5):
        response = requests.post(
            OSV_QUERY,
            json={
                "queries": [query for _, query in pending]
            },
            timeout=10,
        )

        if response.status_code != 200:
            raise ValueError(
                f"OSV returned HTTP {response.status_code}"
            )

        data = response.json()

        results = data.get("results")

        if not isinstance(results, list):
            raise ValueError("Invalid OSV response.")

        if len(results) != len(pending):
            raise ValueError("Incomplete OSV response.")

        next_page = []

        for (index, query), result in zip(pending, results):

            vulnerabilities = result.get("vulns", [])

            findings[index].extend(
                vuln.get("id")
                for vuln in vulnerabilities
                if "id" in vuln
            )

            token = result.get("next_page_token")

            if token:
                next_page.append(
                    (
                        index,
                        {
                            **query,
                            "page_token": token,
                        },
                    )
                )

        if not next_page:
            return [
                (name, version, advisory)
                for (name, version), advisories in zip(packages, findings)
                for advisory in sorted(set(advisories))
            ]

        pending = next_page

    raise ValueError(
        "OSV pagination exceeded the lookup limit."
    )


@software.before_request
def require_owner_login():
    if not session.get("logged_in"):
        return redirect(url_for("login"))


@software.route("/software", methods=["GET", "POST"])
def check():

    ecosystem = request.form.get(
        "ecosystem",
        "PyPI"
    )

    inventory = request.form.get(
        "inventory",
        ""
    )

    application = request.form.get(
        "application",
        ""
    ).strip()

    report = None
    error = None

    if request.method == "POST":

        try:
            if ecosystem not in ECOSYSTEMS:
                raise ValueError(
                    "Select a supported package ecosystem."
                )

            if len(inventory) > 16000:
                raise ValueError(
                    "Inventory is too large."
                )

            if len(application) > 100:
                raise ValueError(
                    "Application name is too long."
                )

            packages = parse_inventory(inventory)

        except ValueError as exc:
            error = str(exc)

        else:
            try:
                findings = query_advisories(
                    ecosystem,
                    packages
                )

            except (
                requests.RequestException,
                ValueError,
                KeyError,
                TypeError,
                AttributeError,
            ):
                error = (
                    "The advisory lookup could not "
                    "be completed. Try again later."
                )

            else:
                report = {
                    "application": (
                        application
                        or "Software Dependency Inventory"
                    ),
                    "ecosystem": ecosystem,
                    "checked_at": datetime.now(
                        timezone.utc
                    ).strftime(
                        "%Y-%m-%d %H:%M UTC"
                    ),
                    "count": len(packages),
                    "findings": findings,
                }

    return render_template(
        "software.html",
        ecosystems=ECOSYSTEMS,
        ecosystem=ecosystem,
        application=application,
        inventory=inventory,
        report=report,
        error=error,
    )
