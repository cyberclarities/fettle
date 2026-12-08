"""Oomnitza assets, read-only.

Fettle never writes to Oomnitza. It reads every asset once per ingest and
builds two lookups: Falcon AID -> asset, and serial number -> asset.

Auth is the API token in the Authorization2 header, per Oomnitza's REST API
docs. Field names differ per tenant, so every one used here is a setting
(OOMNITZA_FIELD_*). Check them in Oomnitza under Configuration > Integrations >
REST APIs (Swagger) before the first run, and use Admin > Test connections.
"""

import logging

import requests

log = logging.getLogger(__name__)


class OomnitzaError(RuntimeError):
    pass


def norm_serial(value):
    """Serials compare case-blind and without spaces or dashes."""
    return "".join(ch for ch in str(value or "").upper() if ch.isalnum()) or None


def norm_aid(value):
    return str(value or "").strip().lower() or None


class OomnitzaClient:
    def __init__(self, url, token, fields, page_size=500, timeout=60, session=None):
        if not url or not token:
            raise OomnitzaError("OOMNITZA_URL and OOMNITZA_API_TOKEN are not both set.")
        if not url.startswith("https://"):
            raise OomnitzaError("OOMNITZA_URL must be an https URL.")
        self.url = url.rstrip("/")
        self.token = token
        self.fields = fields
        self.page_size = max(1, min(int(page_size), 1000))
        self.timeout = timeout
        self.http = session or requests.Session()

    @classmethod
    def from_config(cls, cfg):
        fields = {k: cfg[f"OOMNITZA_FIELD_{k.upper()}"]
                  for k in ("aid", "serial", "asset_id", "owner_email", "owner_name", "department")}
        return cls(cfg.get("OOMNITZA_URL"), cfg.get("OOMNITZA_API_TOKEN"), fields,
                   page_size=cfg.get("OOMNITZA_PAGE_SIZE", 500))

    def _page(self, skip):
        params = {"limit": self.page_size, "skip": skip,
                  "fields": ",".join(sorted(set(self.fields.values())))}
        try:
            resp = self.http.get(f"{self.url}/api/v3/assets", params=params,
                                 headers={"Authorization2": self.token, "Accept": "application/json"},
                                 timeout=self.timeout)
        except requests.RequestException as exc:
            raise OomnitzaError(f"Could not reach Oomnitza: {exc}") from exc
        if resp.status_code in (401, 403):
            raise OomnitzaError(f"Oomnitza refused the API token (HTTP {resp.status_code}).")
        if resp.status_code != 200:
            raise OomnitzaError(f"Oomnitza asset query failed (HTTP {resp.status_code}).")
        body = resp.json()
        # v3 returns a list; some tenants wrap it. Accept both.
        if isinstance(body, dict):
            body = body.get("data") or body.get("results") or body.get("assets") or []
        return body

    def iter_assets(self, max_assets=200000):
        skip = 0
        while skip < max_assets:
            page = self._page(skip)
            for rec in page:
                yield self._shape(rec)
            if len(page) < self.page_size:
                return
            skip += len(page)
        raise OomnitzaError(f"Stopped after {max_assets} assets; raise the cap if that is real.")

    def _shape(self, rec):
        f = self.fields
        return {
            "aid": norm_aid(rec.get(f["aid"])),
            "serial": norm_serial(rec.get(f["serial"])),
            "asset_id": rec.get(f["asset_id"]),
            "owner_email": (rec.get(f["owner_email"]) or "").strip().lower() or None,
            "owner_name": rec.get(f["owner_name"]),
            "department": rec.get(f["department"]),
        }

    def load_index(self):
        """(by_aid, by_serial) dictionaries of shaped assets."""
        by_aid, by_serial = {}, {}
        for asset in self.iter_assets():
            if asset["aid"]:
                by_aid[asset["aid"]] = asset
            if asset["serial"]:
                by_serial.setdefault(asset["serial"], asset)
        return by_aid, by_serial

    def test_connection(self):
        page = self._page(0)
        if not page:
            return "Connected to Oomnitza, but the first page of assets was empty."
        sample = self._shape(page[0])
        missing = [name for name, val in sample.items() if val in (None, "")]
        note = f" Empty on the first asset: {', '.join(missing)}. Check those OOMNITZA_FIELD_* names." if missing else ""
        return f"Connected to Oomnitza. First page: {len(page)} assets.{note}"
