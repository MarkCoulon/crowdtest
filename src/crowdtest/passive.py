"""Passive security checks: read responses already seen and send nothing."""

import re

import requests

from crowdtest.results import Finding
from crowdtest.steps import body_text

SESSION_NAMES = {"sid", "phpsessid", "connect.sid", "sessid"}
SESSION_SUFFIXES = ("session", "sessionid")  # also catches session, _session and jsessionid
LEAK_MARKERS = ("Traceback (most recent call last)", "\tat java.", "Django Debug", "Whoops, looks like something went wrong",
                "Server Error in '/' Application", "ActionController::", "at Module._compile")  # Django, Laravel, ASP.NET, Rails, Node
HTML_ONLY_HEADERS = {"content-security-policy", "referrer-policy", "x-frame-options"}  # these protect pages, not JSON or static files
HEADER_HINTS = {
    "content-security-policy": ("medium", "Set a Content-Security-Policy header so injected scripts cannot run."),
    "x-content-type-options": ("low", "Send 'X-Content-Type-Options: nosniff'."),
    "referrer-policy": ("low", "Send a Referrer-Policy header such as 'same-origin'."),
    "x-frame-options": ("low", "Send 'X-Frame-Options: DENY' or a CSP 'frame-ancestors' rule."),
    "strict-transport-security": ("low", "Send 'Strict-Transport-Security: max-age=31536000' on https."),
}


def _is_session_cookie(name: str) -> bool:
    """Whether the whole cookie name looks like a session id (never a csrf/xsrf token)."""
    lowered = name.lower()
    if "csrf" in lowered or "xsrf" in lowered:
        return False
    return lowered in SESSION_NAMES or lowered.endswith(SESSION_SUFFIXES)


def _cookie_findings(line: str, https: bool) -> list[tuple[str, str, str, str]]:
    """(id, severity, message, hint) for each flag one Set-Cookie line is missing."""
    parts = [part.strip() for part in line.split(";")]
    name = parts[0].split("=", 1)[0]
    flags = {part.split("=", 1)[0].lower() for part in parts[1:]}
    found = []
    if _is_session_cookie(name) and "httponly" not in flags:
        found.append((f"cookie:{name}:httponly", "medium", f"Cookie '{name}' can be read by page scripts (no HttpOnly).",
                      f"Set the HttpOnly flag on the '{name}' cookie."))
    if https and "secure" not in flags:
        found.append((f"cookie:{name}:secure", "low", f"Cookie '{name}' can travel over plain http (no Secure).",
                      f"Set the Secure flag on the '{name}' cookie."))
    if "samesite" not in flags:
        found.append((f"cookie:{name}:samesite", "low", f"Cookie '{name}' has no SameSite rule.",
                      f"Set SameSite=Lax (or Strict) on the '{name}' cookie."))
    return found


def _checks(response: requests.Response, https: bool) -> list[tuple[str, str, str, str]]:
    """(id, severity, message, hint) for everything one response shows."""
    found = []
    headers = response.headers
    if not 300 <= response.status_code < 400:
        for header, (severity, hint) in HEADER_HINTS.items():
            if header == "strict-transport-security" and not https:
                continue
            if header in headers:
                continue
            content_type = headers.get("content-type", "text/html")
            if header in HTML_ONLY_HEADERS and (response.status_code in (204, 304) or "html" not in content_type):
                continue
            if header == "x-frame-options" and "frame-ancestors" in headers.get("content-security-policy", ""):
                continue
            found.append((f"missing-header:{header}", severity, f"The response has no {header} header.", hint))
    for line in response.raw.headers.getlist("Set-Cookie"):
        found.extend(_cookie_findings(line, https))
    if headers.get("access-control-allow-origin") == "*" and headers.get("access-control-allow-credentials", "").lower() == "true":
        found.append(("cors:wildcard-credentials", "high", "CORS allows every origin together with credentials.",
                      "Answer with one fixed allowed origin, never '*', when credentials are allowed."))
    body = body_text(response)
    if any(marker in body for marker in LEAK_MARKERS):
        found.append(("error-leak:stack-trace", "high", "A response shows a stack trace or debug page.",
                      "Turn debug off and show a plain error page."))
    if response.status_code >= 500:
        found.append(("error-leak:5xx", "medium", f"The server answered {response.status_code}.",
                      "Look at the server log for this request and fix the error."))
    for header in ("server", "x-powered-by"):
        if re.search(r"\d+\.\d+", headers.get(header, "")):
            found.append((f"version-leak:{header}", "low", f"The {header} header shows a software version.",
                          f"Remove the version from the {header} header."))
    return found


def scan(observations: list[tuple[str, requests.Response]], *, https: bool) -> list[Finding]:
    """Findings from responses already seen; each id is reported once, at the first step that showed it."""
    seen: set[str] = set()
    findings = []
    for name, response in observations:
        for finding_id, severity, message, hint in _checks(response, https):
            if finding_id in seen:
                continue
            seen.add(finding_id)
            findings.append(Finding(finding_id, severity, name, message, hint))
    return findings
