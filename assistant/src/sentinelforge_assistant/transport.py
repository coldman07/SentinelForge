"""Use independent private trust stores for each native assistant connection."""

import os
import ssl
from urllib.parse import urlsplit

import httpx


def required() -> bool:
    value = os.getenv("SF_MTLS_REQUIRED", "false").lower()
    if value not in ("true", "false"):
        raise ValueError("invalid SF_MTLS_REQUIRED")
    return value == "true"


def context(role: str, *, server: bool = False) -> ssl.SSLContext:
    protocol = ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
    ctx = ssl.SSLContext(protocol)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=os.environ[f"SF_{role}_CA_FILE"])
    ctx.load_cert_chain(os.environ[f"SF_{role}_CERT_FILE"], os.environ[f"SF_{role}_KEY_FILE"])
    return ctx


def client(role: str, url: str, timeout: float) -> httpx.Client:
    if not required():
        return httpx.Client(timeout=timeout)
    if urlsplit(url).scheme != "https":
        raise ValueError(f"{role} needs HTTPS in mutual TLS mode")
    return httpx.Client(verify=context(role), timeout=timeout, trust_env=False, follow_redirects=False)
