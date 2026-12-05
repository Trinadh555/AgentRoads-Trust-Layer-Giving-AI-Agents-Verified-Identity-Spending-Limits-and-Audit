"""Upstream partner APIs. API keys live ONLY here (inside the gateway), never in agents."""
import os

import requests


class UpstreamError(Exception):
    pass


CRUSTDATA_URL = "https://api.crustdata.com/company/enrich"
CRUSTDATA_VERSION = "2025-11-01"
OLOSTEP_URL = "https://api.olostep.com/v1/scrapes"


def _json_or_text(resp):
    try:
        return resp.json()
    except ValueError:
        return {"raw": resp.text[:500]}


def _crustdata(params: dict) -> dict:
    key = os.getenv("CRUSTDATA_API_KEY", "").strip()
    domain = params.get("domain")
    name = params.get("name")
    if not key:
        return {
            "source": "crustdata_sandbox_fallback",
            "company": domain or name or "retool.com",
            "headcount_growth": "+42%",
            "funding_stage": "Seed",
        }
    if domain:
        body = {"domains": [domain]}
    elif name:
        body = {"names": [name]}
    else:
        raise UpstreamError("crustdata needs params.domain or params.name")
    if params.get("fields"):
        body["fields"] = params["fields"]
    try:
        resp = requests.post(
            CRUSTDATA_URL,
            headers={
                "authorization": f"Bearer {key}",
                "content-type": "application/json",
                "x-api-version": CRUSTDATA_VERSION,
            },
            json=body,
            timeout=25,
        )
    except requests.RequestException as e:
        raise UpstreamError(f"Crustdata unreachable: {e}") from e
    data = _json_or_text(resp)
    if resp.status_code >= 400:
        raise UpstreamError(f"Crustdata returned {resp.status_code}: {str(data)[:200]}")
    return {"source": "crustdata_live", "status_code": resp.status_code, "data": data}


def _olostep(params: dict) -> dict:
    key = os.getenv("OLOSTEP_API_KEY", "").strip()
    url = params.get("url", "https://example.com")
    if not str(url).startswith(("http://", "https://")):
        raise UpstreamError("olostep params.url must start with http:// or https://")
    if not key:
        return {
            "source": "olostep_sandbox_fallback",
            "url": url,
            "extracted_title": "Verified Agent-Safe Page Content",
        }
    try:
        resp = requests.post(
            OLOSTEP_URL,
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
            json={"url_to_scrape": url, "formats": ["markdown"]},
            timeout=60,
        )
    except requests.RequestException as e:
        raise UpstreamError(f"Olostep unreachable: {e}") from e
    data = _json_or_text(resp)
    if resp.status_code >= 400:
        raise UpstreamError(f"Olostep returned {resp.status_code}: {str(data)[:200]}")
    result = data.get("result") if isinstance(data, dict) else None
    if isinstance(result, dict):  # keep responses small
        result.pop("html_content", None)
        for k, v in list(result.items()):
            if isinstance(v, str) and len(v) > 1500:
                result[k] = v[:1500] + "...[truncated]"
    return {"source": "olostep_live", "status_code": resp.status_code, "data": data}


def call_upstream_service(upstream: str, action: str, params: dict) -> dict:
    upstream = upstream.lower()
    if upstream == "crustdata":
        return _crustdata(params or {})
    if upstream == "olostep":
        return _olostep(params or {})
    return {"source": "generic_mock", "action": action, "params": params}
