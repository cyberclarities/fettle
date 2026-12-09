"""CrowdStrike Falcon: Spotlight vulnerabilities and Hosts, read-only.

Plain requests, the same way Skerry talks to Spotlight. Two scopes on the API
client and no more: Vulnerabilities: Read, Hosts: Read.
"""

import logging
import time
from datetime import datetime, timezone

import requests

log = logging.getLogger(__name__)

CLOUD_REGIONS = {
    "us-1": "https://api.crowdstrike.com",
    "us-2": "https://api.us-2.crowdstrike.com",
    "eu-1": "https://api.eu-1.crowdstrike.com",
    "us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
    "us-gov-2": "https://api.us-gov-2.crowdstrike.mil",
}

FACETS = ("cve", "host_info", "remediation")
MAX_LIMIT = 5000
HOSTS_BATCH = 100

# Open, reopened and expired findings in scope. Expired stays in: Spotlight
# drops an expired finding from the API three days later, and without this
# pull Fettle could not tell "host went quiet" from "patched".
def open_filter(scope_fql="cve.is_cisa_kev:true"):
    return f"status:['open','reopen','expired']+{scope_fql}"


def closed_filter(since, scope_fql="cve.is_cisa_kev:true"):
    return f"status:'closed'+updated_timestamp:>'{since.strftime('%Y-%m-%dT%H:%M:%SZ')}'+{scope_fql}"


OPEN_FILTER = open_filter()


class SpotlightError(RuntimeError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


# What each call Fettle makes needs on the API client. Read only, always.
SCOPES_NEEDED = {
    "/spotlight/": "Vulnerabilities: Read",
    "/devices/": "Hosts: Read",
}


def scope_for(path):
    return next((scope for prefix, scope in SCOPES_NEEDED.items() if path.startswith(prefix)), None)


class FalconClient:
    def __init__(self, client_id, client_secret, region="us-1", base_url=None,
                 timeout=60, session=None):
        if not client_id or not client_secret:
            raise SpotlightError("FALCON_CLIENT_ID and FALCON_CLIENT_SECRET are not both set.")
        self.base_url = (base_url or CLOUD_REGIONS.get(region) or "").rstrip("/")
        if not self.base_url.startswith("https://"):
            raise SpotlightError(
                f"Unknown FALCON_CLOUD_REGION '{region}'. Use one of "
                f"{', '.join(sorted(CLOUD_REGIONS))}, or set FALCON_BASE_URL to an https URL.")
        self.client_id = client_id
        self.client_secret = client_secret
        self.timeout = timeout
        self.http = session or requests.Session()
        self._token = None
        self._token_expires = 0

    @classmethod
    def from_config(cls, cfg):
        return cls(cfg.get("FALCON_CLIENT_ID"), cfg.get("FALCON_CLIENT_SECRET"),
                   region=cfg.get("FALCON_CLOUD_REGION", "us-1"),
                   base_url=cfg.get("FALCON_BASE_URL") or None,
                   timeout=int(cfg.get("FALCON_HTTP_TIMEOUT", 60)))

    # -- auth ---------------------------------------------------------------
    def _authenticate(self):
        try:
            resp = self.http.post(f"{self.base_url}/oauth2/token",
                                  data={"client_id": self.client_id, "client_secret": self.client_secret},
                                  timeout=self.timeout)
        except requests.RequestException as exc:
            raise SpotlightError(f"Could not reach {self.base_url}: {exc}") from exc
        if resp.status_code not in (200, 201):
            hint = " The wrong region returns 401 with a valid key; check FALCON_CLOUD_REGION." \
                if resp.status_code in (401, 403) else ""
            raise SpotlightError(f"Falcon sign-in failed (HTTP {resp.status_code}).{hint}")
        body = resp.json()
        self._token = body["access_token"]
        self._token_expires = time.time() + int(body.get("expires_in", 1799)) - 120

    def _headers(self):
        if not self._token or time.time() >= self._token_expires:
            self._authenticate()
        return {"Authorization": f"Bearer {self._token}", "Accept": "application/json"}

    def _get(self, path, params, attempts=4):
        last = None
        for attempt in range(1, attempts + 1):
            try:
                resp = self.http.get(f"{self.base_url}{path}", params=params,
                                     headers=self._headers(), timeout=self.timeout)
            except requests.RequestException as exc:
                last = str(exc)
            else:
                if resp.status_code == 200:
                    return resp.json()
                if resp.status_code == 401:
                    self._token = None
                    last = "HTTP 401"
                elif resp.status_code == 429 or resp.status_code >= 500:
                    last = f"HTTP {resp.status_code}"
                    reset = resp.headers.get("X-RateLimit-RetryAfter")
                    if reset and reset.isdigit():
                        time.sleep(min(60, max(1, int(reset) - int(time.time()))))
                        continue
                else:
                    if resp.status_code == 403 and scope_for(path):
                        raise SpotlightError(
                            f"The Falcon API client is missing {scope_for(path)} ({path} answered HTTP 403). "
                            "Add it under Support and resources > API clients and keys; the key itself "
                            "does not change.", status=403)
                    raise SpotlightError(f"{path} failed: HTTP {resp.status_code} {_errors(resp)}",
                                         status=resp.status_code)
            time.sleep(min(30, 2 ** attempt))
        raise SpotlightError(f"{path} failed after {attempts} attempts: {last}")

    # -- Spotlight ------------------------------------------------------------
    def iter_vulnerabilities(self, fql, limit=1000, max_pages=500):
        """Yield vulnerability records. Raises if the page cap cuts the pull
        short, because a partial pull would make missing findings look fixed."""
        limit = max(1, min(int(limit), MAX_LIMIT))
        after = None
        for page in range(1, max_pages + 1):
            params = [("filter", fql), ("limit", limit), ("sort", "updated_timestamp|asc")]
            params += [("facet", f) for f in FACETS]
            if after:
                params.append(("after", after))
            body = self._get("/spotlight/combined/vulnerabilities/v1", params)
            for rec in body.get("resources") or []:
                yield rec
            after = ((body.get("meta") or {}).get("pagination") or {}).get("after")
            if not after:
                return
        raise SpotlightError(
            f"Stopped at SPOTLIGHT_MAX_PAGES ({max_pages}) with more records waiting. "
            "Raise SPOTLIGHT_MAX_PAGES or SPOTLIGHT_PAGE_SIZE; nothing was marked as not seen.")

    # -- Hosts ----------------------------------------------------------------
    def get_hosts(self, aids):
        """{aid: host record} for the given agent IDs (serial_number lives here)."""
        out = {}
        aids = [a for a in dict.fromkeys(aids) if a]
        for i in range(0, len(aids), HOSTS_BATCH):
            batch = aids[i:i + HOSTS_BATCH]
            body = self._get("/devices/entities/devices/v2", [("ids", a) for a in batch])
            for rec in body.get("resources") or []:
                if rec.get("device_id"):
                    out[rec["device_id"]] = rec
        return out

    def test_connection(self):
        """Check every permission Fettle uses, and name any that is missing.
        Sign-in problems (wrong key, wrong region) raise straight away."""
        missing, total = [], None
        try:
            body = self._get("/spotlight/queries/vulnerabilities/v1",
                             [("filter", "cve.is_cisa_kev:true+status:['open','reopen']"), ("limit", 1)])
            total = ((body.get("meta") or {}).get("pagination") or {}).get("total")
        except SpotlightError as exc:
            if exc.status != 403:
                raise
            missing.append(SCOPES_NEEDED["/spotlight/"])
        try:
            self._get("/devices/queries/devices/v1", [("limit", 1)])
        except SpotlightError as exc:
            if exc.status != 403:
                raise
            missing.append(SCOPES_NEEDED["/devices/"])
        if missing:
            raise SpotlightError(
                f"Signed in to {self.base_url}, but the API client is missing {' and '.join(missing)}. "
                "Add it under Support and resources > API clients and keys; the key itself does not change.",
                status=403)
        return (f"Connected to {self.base_url}. Vulnerabilities: Read and Hosts: Read both work. "
                f"Open KEV findings in Spotlight: {total if total is not None else 'unknown'}.")


def _errors(resp):
    try:
        errs = resp.json().get("errors") or []
        return "; ".join(e.get("message", "") for e in errs)[:300]
    except ValueError:
        return ""


def parse_ts(value):
    """Spotlight timestamp -> naive UTC datetime, or None."""
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt
