"""Microsoft Graph with app-only auth: send mail as one mailbox, look up managers.

The same approach as Skerry's graph_mail.py. Certificate auth is preferred: the
thumbprint is read from the certificate, so there is no thumbprint setting to
copy wrong.

Permissions on the "Fettle mail" app registration:
  - User.Read.All (application), for /users/{id}/manager
  - Mail.Send granted through Exchange RBAC for Applications, scoped to the
    MAIL_FROM mailbox only. Not an Entra Mail.Send grant, which would be
    tenant-wide and would override the scope.
"""

import base64
import hashlib
import json
import logging
import threading
import time
import uuid
from urllib.parse import quote

import requests

log = logging.getLogger(__name__)

LOGIN_HOST = "https://login.microsoftonline.com"
GRAPH_HOST = "https://graph.microsoft.com"
SCOPE = "https://graph.microsoft.com/.default"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
HTTP_TIMEOUT = 30
EXPIRY_MARGIN = 300

_cache = {}
_lock = threading.Lock()


class GraphError(Exception):
    """A Graph call that did not work, with the reason in words."""


def problem(cfg):
    """What is missing for Graph, in words, or None."""
    missing = [n for n in ("GRAPH_TENANT_ID", "GRAPH_CLIENT_ID") if not (cfg.get(n) or "").strip()]
    if missing:
        return f"{' and '.join(missing)} not set."
    if not (cfg.get("GRAPH_CERT_PATH") or cfg.get("GRAPH_CLIENT_SECRET")):
        return "Neither GRAPH_CERT_PATH nor GRAPH_CLIENT_SECRET is set."
    return None


def _b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _client_assertion(tenant, client_id, cert_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.serialization import Encoding

    try:
        with open(cert_path, "rb") as fh:
            pem = fh.read()
    except OSError as exc:
        raise GraphError(f"Cannot read GRAPH_CERT_PATH ({cert_path}): {exc.strerror}.") from exc
    try:
        key = serialization.load_pem_private_key(pem, password=None)
        cert = x509.load_pem_x509_certificate(pem)
    except (ValueError, TypeError) as exc:
        raise GraphError("GRAPH_CERT_PATH needs the unencrypted private key and the "
                         "certificate in one PEM file.") from exc
    der = cert.public_bytes(Encoding.DER)
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT",
              "x5t": _b64url(hashlib.sha1(der, usedforsecurity=False).digest()),
              "x5t#S256": _b64url(hashlib.sha256(der).digest())}
    claims = {"aud": f"{LOGIN_HOST}/{tenant}/oauth2/v2.0/token", "iss": client_id, "sub": client_id,
              "jti": str(uuid.uuid4()), "nbf": now, "iat": now, "exp": now + 600}
    signing_input = ".".join(_b64url(json.dumps(p, separators=(",", ":")).encode()) for p in (header, claims))
    sig = key.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{_b64url(sig)}"


_TOKEN_ERRORS = {
    "AADSTS7000215": "The client secret is wrong (use the secret's Value, not its ID).",
    "AADSTS7000222": "The client secret has expired.",
    "AADSTS700016": "No app with GRAPH_CLIENT_ID in this tenant.",
    "AADSTS90002": "GRAPH_TENANT_ID does not match a tenant.",
    "AADSTS700027": "The certificate was not accepted. Upload its public half to the app registration.",
    "AADSTS700024": "The certificate assertion is outside its valid time. Check the host's clock.",
}


def get_token(cfg, http=requests):
    p = problem(cfg)
    if p:
        raise GraphError(p)
    tenant, client_id = cfg["GRAPH_TENANT_ID"].strip(), cfg["GRAPH_CLIENT_ID"].strip()
    cert_path = (cfg.get("GRAPH_CERT_PATH") or "").strip()
    key = (tenant, client_id, cert_path or "secret")
    with _lock:
        hit = _cache.get(key)
        if hit and hit[1] - EXPIRY_MARGIN > time.time():
            return hit[0]
    data = {"client_id": client_id, "scope": SCOPE, "grant_type": "client_credentials"}
    if cert_path:
        data["client_assertion_type"] = ASSERTION_TYPE
        data["client_assertion"] = _client_assertion(tenant, client_id, cert_path)
    else:
        data["client_secret"] = cfg["GRAPH_CLIENT_SECRET"]
    try:
        resp = http.post(f"{LOGIN_HOST}/{tenant}/oauth2/v2.0/token", data=data, timeout=HTTP_TIMEOUT)
    except requests.RequestException as exc:
        raise GraphError(f"Could not reach Microsoft sign-in: {exc}") from exc
    if resp.status_code != 200:
        try:
            desc = resp.json().get("error_description", "")
        except ValueError:
            desc = ""
        code = desc.split(":", 1)[0] if desc.startswith("AADSTS") else ""
        raise GraphError(_TOKEN_ERRORS.get(code) or f"Microsoft sign-in failed: {desc.splitlines()[0] if desc else resp.status_code}")
    body = resp.json()
    with _lock:
        _cache[key] = (body["access_token"], time.time() + int(body.get("expires_in", 3599)))
    return body["access_token"]


def clear_token_cache():
    with _lock:
        _cache.clear()


def _recipients(addrs):
    return [{"emailAddress": {"address": a}} for a in addrs if a]


def send_mail(cfg, to, subject, html, cc=None, http=requests):
    """Send one message from MAIL_FROM. Raises GraphError on failure."""
    sender = (cfg.get("MAIL_FROM") or "").strip()
    if "@" not in sender:
        raise GraphError("MAIL_FROM is not set to the mailbox Fettle sends from.")
    token = get_token(cfg, http=http)
    message = {
        "subject": subject,
        "body": {"contentType": "HTML", "content": html},
        "toRecipients": _recipients(to),
        "ccRecipients": _recipients(cc or []),
        "from": {"emailAddress": {"address": sender, "name": cfg.get("MAIL_FROM_NAME") or sender}},
    }
    if cfg.get("MAIL_REPLY_TO"):
        message["replyTo"] = _recipients([cfg["MAIL_REPLY_TO"]])
    try:
        resp = http.post(f"{GRAPH_HOST}/v1.0/users/{quote(sender)}/sendMail",
                         headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                         data=json.dumps({"message": message, "saveToSentItems": True}),
                         timeout=HTTP_TIMEOUT)
    except requests.RequestException as exc:
        raise GraphError(f"Could not reach Graph: {exc}") from exc
    if resp.status_code != 202:
        try:
            code = resp.json().get("error", {}).get("code", "")
        except ValueError:
            code = ""
        if resp.status_code == 403:
            raise GraphError(f"Microsoft refused to let Fettle send as {sender}. Check the Exchange "
                             f"RBAC for Applications assignment for this app and mailbox. ({code})")
        raise GraphError(f"Send failed: HTTP {resp.status_code} {code}".strip())


def get_manager(cfg, user_email, http=requests):
    """(email, name) of the user's manager in Entra, or (None, None)."""
    token = get_token(cfg, http=http)
    try:
        resp = http.get(f"{GRAPH_HOST}/v1.0/users/{quote(user_email)}/manager",
                        params={"$select": "mail,userPrincipalName,displayName"},
                        headers={"Authorization": f"Bearer {token}"}, timeout=HTTP_TIMEOUT)
    except requests.RequestException as exc:
        raise GraphError(f"Could not reach Graph: {exc}") from exc
    if resp.status_code == 404:
        return None, None
    if resp.status_code == 403:
        raise GraphError("Graph refused the manager lookup. The mail app registration needs "
                         "User.Read.All (application) with admin consent.")
    if resp.status_code != 200:
        raise GraphError(f"Manager lookup failed: HTTP {resp.status_code}")
    body = resp.json()
    email = (body.get("mail") or body.get("userPrincipalName") or "").lower() or None
    return email, body.get("displayName")


def test_connection(cfg):
    get_token(cfg)
    return "Signed in to Microsoft Graph. Use Send test notice to check the mailbox permission."
