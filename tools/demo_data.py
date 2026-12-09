"""Fill a local development database with made-up devices and findings.

    ALLOW_INSECURE_SECRET_KEY=true FETTLE_DEV_LOGIN=true python tools/demo_data.py

Refuses to run unless ALLOW_INSECURE_SECRET_KEY=true, so it cannot be pointed
at a real deployment by accident. Every name in here is invented.
"""

import os
import random
import sys
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

if os.environ.get("ALLOW_INSECURE_SECRET_KEY", "").lower() != "true":
    sys.exit("Refusing: demo data is for local development (set ALLOW_INSECURE_SECRET_KEY=true).")

os.environ.setdefault("SCHEDULER_ENABLED", "false")

from app import create_app  # noqa: E402
from app.models import Device, Finding, db, utcnow  # noqa: E402

PEOPLE = [("Jordan Ellis", "Finance"), ("Casey Nguyen", "Operations"), ("Morgan Reyes", "Communications"),
          ("Taylor Brooks", "Finance"), ("Riley Adams", "HR"), ("Sam Patel", "IT"), ("Avery Moore", "Legal"),
          ("Jamie Foster", "Operations"), ("Drew Collins", "Finance"), ("Quinn Harper", "Communications"),
          ("Rowan Price", "HR"), ("Alex Kim", "Legal")]
MANAGERS = [("Priya Shah", "priya.shah"), ("Daniel Okafor", "daniel.okafor"), ("Elena Ruiz", "elena.ruiz")]
CVES = [("CVE-2023-4863", "Google Chrome 116", "Update Google Chrome to the latest version and relaunch it"),
        ("CVE-2023-36884", "Microsoft Office 2019", "Install pending Windows and Office updates, then restart"),
        ("CVE-2024-21412", "Windows 11 23H2", "Install pending Windows updates, then restart"),
        ("CVE-2024-38112", "Windows 11 23H2", "Install pending Windows updates, then restart"),
        ("CVE-2023-41064", "macOS 13.4", "Install the latest macOS update from System Settings"),
        ("CVE-2024-4947", "Google Chrome 124", "Update Google Chrome to the latest version and relaunch it")]

# Invented CVE numbers: these are made-up non-KEV findings for the demo only.
NON_KEV = [("CVE-2026-90001", "Adobe Acrobat Reader 24", "Update Adobe Acrobat Reader from Help, then Check for Updates", "CRITICAL"),
           ("CVE-2026-90002", "Zoom Workplace 6.1", "Update Zoom from its menu: Check for Updates", "HIGH"),
           ("CVE-2026-90003", "7-Zip 23.01", "Contact the Service Desk to update 7-Zip", "HIGH")]


def main():
    app = create_app()
    rnd = random.Random(7)
    with app.app_context():
        if Device.query.count():
            sys.exit("The database already has devices; demo data goes into an empty one.")
        now = utcnow()
        n = 0
        for i, (name, dept) in enumerate(PEOPLE):
            email = name.lower().replace(" ", ".") + "@example.org"
            mgr_name, mgr = MANAGERS[i % len(MANAGERS)]
            mac = i % 5 == 3
            dev = Device(aid=f"demo{i:04d}{'a' * 28}"[:32], hostname=f"{'MB' if mac else 'LT'}-ATL-{400 + i:04d}",
                         serial=f"5CG{rnd.randint(1000, 9999)}XYZ", platform="Mac" if mac else "Windows",
                         os_version="macOS 13" if mac else "Windows 11", product_type="Workstation",
                         falcon_last_seen=now - timedelta(hours=rnd.randint(1, 30)), match_method="aid",
                         owner_email=email, owner_name=name, department=dept,
                         manager_email=f"{mgr}@example.org", manager_name=mgr_name, in_scope=True)
            db.session.add(dev)
            picks = [c for c in CVES if ("macOS" in c[1]) == mac or "Chrome" in c[1]]
            for cve, product, step in rnd.sample(picks, k=min(len(picks), rnd.randint(1, 3))):
                n += 1
                db.session.add(Finding(spotlight_id=f"demo-{n}", device=dev, cve_id=cve, product=product,
                                       remediation=step, fix_available=True, status="open", is_kev=True,
                                       severity="HIGH",
                                       first_detected=now - timedelta(days=rnd.choice([8, 22, 41, 63, 77, 104, 118, 131, 142]))))
            # Non-KEV Critical and High findings: only seen once an admin widens the scope.
            for cve, product, step, sev in rnd.sample(NON_KEV, k=rnd.randint(0, 2)):
                n += 1
                db.session.add(Finding(spotlight_id=f"demo-{n}", device=dev, cve_id=cve, product=product,
                                       remediation=step, fix_available=True, status="open", is_kev=False,
                                       severity=sev, first_detected=now - timedelta(days=rnd.choice([12, 35, 70, 95]))))
        for j in range(3):
            dev = Device(aid=f"orphan{j}{'b' * 26}"[:32], hostname=f"WS-LAB-{j + 14:03d}", platform="Windows",
                         product_type="Workstation", falcon_last_seen=now - timedelta(days=1), in_scope=True)
            db.session.add(dev)
            n += 1
            db.session.add(Finding(spotlight_id=f"demo-{n}", device=dev, cve_id="CVE-2023-4863",
                                   product="Google Chrome 116", remediation=CVES[0][2], status="open",
                                   is_kev=True, severity="HIGH",
                                   first_detected=now - timedelta(days=63)))
        db.session.commit()
        print(f"Demo data: {len(PEOPLE) + 3} devices, {n} open findings (KEV plus some non-KEV High and Critical).")


if __name__ == "__main__":
    main()
