import re
from typing import Dict, List

import requests

from .models import RiskFinding, WebFinding

COMMON_PATHS = [
    "/", "/login", "/admin", "/dashboard", "/api", "/api/docs", "/swagger", "/swagger-ui/",
    "/openapi.json", "/server-status", "/.git/HEAD", "/phpmyadmin/", "/wp-login.php",
    "/actuator", "/actuator/env", "/metrics", "/debug", "/status", "/setup", "/config"
]


def _title(html: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", html, flags=re.I | re.S)
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1)).strip()[:120]


def check_web(ip: str, open_ports: Dict[int, str], timeout: float = 3.0) -> List[WebFinding]:
    findings: List[WebFinding] = []
    web_ports = [p for p in open_ports if p in {80,443,3000,5000,8000,8080,8081,8443,8888,9000,9200} or "http" in open_ports[p]]
    for port in web_ports:
        schemes = ["https"] if port in {443,8443} else ["http", "https"]
        for scheme in schemes:
            base = f"{scheme}://{ip}:{port}"
            for path in COMMON_PATHS:
                try:
                    r = requests.get(base + path, timeout=timeout, verify=False, allow_redirects=False)
                    if r.status_code < 500 and r.status_code not in {404, 400}:
                        finding = "interesting web path" if path != "/" else "web service exposed"
                        findings.append(WebFinding(base + path, r.status_code, _title(r.text or ""), finding))
                except Exception:
                    continue
            break
    return findings


def web_risks(web_findings: List[WebFinding]) -> List[RiskFinding]:
    risks: List[RiskFinding] = []
    sensitive = ["/.git/HEAD", "/server-status", "/actuator/env", "/config", "/setup", "/phpmyadmin/", "/swagger", "/openapi.json"]
    for f in web_findings:
        for p in sensitive:
            if p in f.url and f.status_code in range(200, 400):
                risks.append(RiskFinding(
                    severity="medium" if p not in ["/.git/HEAD", "/actuator/env"] else "high",
                    category="Web Exposure",
                    finding=f"Potentially sensitive path exposed: {p}",
                    evidence=f"{f.url} returned HTTP {f.status_code} title='{f.title}'",
                    recommendation="Restrict access, require authentication, or remove the exposed endpoint if unnecessary."
                ))
    return risks
