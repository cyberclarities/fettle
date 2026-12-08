"""Write Fettle's SPDX 3.0.1 manifest (JSON-LD) to _manifest/spdx_3.0/.

    python tools/make_spdx.py                          # from inventory.json
    python tools/make_spdx.py --from-pip-report r.json # refresh inventory first

Refreshing the inventory, on any machine with pip:

    pip install --dry-run --ignore-installed --quiet --report r.json \
        --python-version 3.12 --platform musllinux_1_2_x86_64 --only-binary=:all: \
        -r <(grep -v psycopg2 requirements.txt)

psycopg2 builds from source, so it is left out of the dry run and added from
requirements.txt. Standard library only; nothing to install.

Microsoft sbom-tool (what Cairn uses) produces an equivalent manifest; SBOM.md
section 9 has the command. This script exists so the manifest can be rebuilt
without fetching a binary.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import uuid
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "_manifest", "spdx_3.0")
INVENTORY = os.path.join(OUT, "inventory.json")
# Files that are never part of the product.
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".venv", "venv", "_manifest", "secrets_local"}
SKIP_FILES = {".env", ".DS_Store"}
NS = "https://spdx.org/spdxdocs/fettle"

PSYCOPG2 = {"name": "psycopg2", "version": None, "license": "LGPL-3.0-or-later",
            "direct": True, "deps": []}

LICENSE_FIX = {
    # Packages whose metadata carries prose or a classifier instead of an SPDX id.
    "blinker": "MIT", "flask-sqlalchemy": "BSD-3-Clause", "flask-wtf": "BSD-3-Clause",
    "itsdangerous": "BSD-3-Clause", "jinja2": "BSD-3-Clause", "wtforms": "BSD-3-Clause",
}


CLASSIFIERS = {
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: BSD License": "BSD-3-Clause",
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
}


def _from_classifiers(classifiers):
    for c in classifiers:
        if c in CLASSIFIERS:
            return CLASSIFIERS[c]
    return "NOASSERTION"


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def inventory_from_pip_report(path):
    report = json.load(open(path))
    pkgs = {}
    for item in report["install"]:
        m = item["metadata"]
        name = norm(m["name"])
        lic = (m.get("license_expression") or "").strip()
        if not lic:
            short = (m.get("license") or "").strip()
            lic = short if short and "\n" not in short and len(short) <= 60 else ""
        if not lic:
            lic = LICENSE_FIX.get(name) or _from_classifiers(m.get("classifier") or [])
        pkgs[name] = {"name": name, "version": m["version"], "license": lic,
                      "direct": bool(item.get("requested")), "deps_raw": m.get("requires_dist") or []}
    for p in pkgs.values():
        deps = set()
        for d in p.pop("deps_raw"):
            if "extra ==" in d:
                continue
            dn = norm(re.split(r"[ ;<>=!~\[(]", d, maxsplit=1)[0])
            if dn in pkgs:
                deps.add(dn)
        p["deps"] = sorted(deps)
    req = open(os.path.join(ROOT, "requirements.txt")).read()
    ver = re.search(r"^psycopg2==([\w.]+)", req, re.M)
    pg = dict(PSYCOPG2, version=ver.group(1) if ver else "NOASSERTION")
    pkgs[pg["name"]] = pg
    return sorted(pkgs.values(), key=lambda p: p["name"])


def product_files():
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for f in sorted(files):
            if f in SKIP_FILES or f.endswith(".pyc"):
                continue
            full = os.path.join(base, f)
            rel = "./" + os.path.relpath(full, ROOT).replace(os.sep, "/")
            if rel.startswith("./secrets/") and not rel.endswith("README.md"):
                continue
            data = open(full, "rb").read()
            yield rel, hashlib.sha256(data).hexdigest(), hashlib.sha1(data, usedforsecurity=False).hexdigest()


def sid(kind, text):
    return f"{NS}/{kind}-" + hashlib.sha256(text.encode()).hexdigest()[:20]


def build(inventory, version, created):
    ci = "_:creationinfo"
    graph = []
    tool = sid("Tool", "make_spdx.py")
    org = sid("Organization", "fettle-owner")
    graph.append({"type": "CreationInfo", "@id": ci, "specVersion": "3.0.1", "created": created,
                  "createdBy": [org], "createdUsing": [tool]})
    graph.append({"type": "Organization", "spdxId": org, "creationInfo": ci,
                  "name": "Fettle owner (publisher not yet stated; see SBOM.md)"})
    graph.append({"type": "Tool", "spdxId": tool, "creationInfo": ci, "name": "tools/make_spdx.py (Fettle)"})

    licenses = {}

    def lic(expr):
        if expr not in licenses:
            licenses[expr] = sid("License", expr)
            graph.append({"type": "simplelicensing_LicenseExpression", "spdxId": licenses[expr],
                          "creationInfo": ci, "simplelicensing_licenseExpression": expr})
        return licenses[expr]

    rels = []

    def rel(frm, kind, to):
        rels.append({"type": "Relationship", "spdxId": sid("Relationship", f"{frm}|{kind}|{to}"),
                     "creationInfo": ci, "from": frm, "relationshipType": kind, "to": [to]})

    product = sid("Package", "fettle")
    graph.append({"type": "software_Package", "spdxId": product, "creationInfo": ci, "name": "Fettle",
                  "software_packageVersion": version, "software_primaryPurpose": "application",
                  "software_copyrightText": "NOASSERTION",
                  "description": "Self-hosted KEV notice and follow-up service"})
    rel(product, "hasDeclaredLicense", lic("NOASSERTION"))

    ids = {}
    for p in inventory:
        ids[p["name"]] = sid("Package", f"pypi:{p['name']}@{p['version']}")
        graph.append({"type": "software_Package", "spdxId": ids[p["name"]], "creationInfo": ci,
                      "name": p["name"], "software_packageVersion": p["version"],
                      "software_packageUrl": f"pkg:pypi/{p['name']}@{p['version']}",
                      "software_primaryPurpose": "library",
                      "externalIdentifier": [{"type": "ExternalIdentifier", "externalIdentifierType": "packageUrl",
                                              "identifier": f"pkg:pypi/{p['name']}@{p['version']}"}]})
        rel(ids[p["name"]], "hasConcludedLicense", lic(p["license"]))
        if p["direct"]:
            rel(product, "dependsOn", ids[p["name"]])
    for p in inventory:
        for d in p["deps"]:
            if d in ids:
                rel(ids[p["name"]], "dependsOn", ids[d])

    for name, tag, purl, purpose in (
            ("python", "3.12-alpine3.24", "pkg:docker/library/python@3.12-alpine3.24", "container"),
            ("postgres", "16-alpine", "pkg:docker/library/postgres@16-alpine", "container"),
            ("libpq", "18.7-r0", "pkg:apk/alpine/libpq@18.7-r0?distro=alpine-3.24", "library")):
        i = sid("Package", purl)
        graph.append({"type": "software_Package", "spdxId": i, "creationInfo": ci, "name": name,
                      "software_packageVersion": tag, "software_packageUrl": purl, "software_primaryPurpose": purpose})
        rel(product, "dependsOn", i)

    count = 0
    for path, s256, s1 in product_files():
        f = sid("File", path)
        graph.append({"type": "software_File", "spdxId": f, "creationInfo": ci, "name": path,
                      "verifiedUsing": [{"type": "Hash", "algorithm": "sha256", "hashValue": s256},
                                        {"type": "Hash", "algorithm": "sha1", "hashValue": s1}]})
        rel(product, "contains", f)
        count += 1

    doc = sid("SpdxDocument", f"fettle-{version}-{created}")
    graph.append({"type": "SpdxDocument", "spdxId": doc, "creationInfo": ci,
                  "name": f"Fettle {version}", "rootElement": [product],
                  "dataLicense": lic("CC0-1.0"),
                  "comment": f"Namespace {NS}/{uuid.uuid5(uuid.NAMESPACE_URL, NS + version + created)}"})
    graph.extend(rels)
    return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": graph}, count


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--from-pip-report", help="refresh inventory.json from a pip --report file first")
    ap.add_argument("--created", help="creation timestamp (default: now, UTC)")
    a = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    if a.from_pip_report:
        json.dump(inventory_from_pip_report(a.from_pip_report), open(INVENTORY, "w"), indent=2)
        open(INVENTORY, "a").write("\n")
    if not os.path.exists(INVENTORY):
        sys.exit("No inventory.json yet; run with --from-pip-report first.")
    inventory = json.load(open(INVENTORY))
    version = open(os.path.join(ROOT, "VERSION")).read().strip()
    created = a.created or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    manifest, files = build(inventory, version, created)
    out = os.path.join(OUT, "manifest.spdx.json")
    body = json.dumps(manifest, indent=2) + "\n"
    open(out, "w").write(body)
    open(out + ".sha256", "w").write(hashlib.sha256(body.encode()).hexdigest() + "\n")
    print(f"{out}: {len(inventory)} Python packages, 3 image/OS packages, {files} files.")


if __name__ == "__main__":
    main()
