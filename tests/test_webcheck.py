import warnings

import requests
from urllib3.exceptions import InsecureRequestWarning

from lanrecon_pro import webcheck


class _Response:
    status_code = 200
    text = "<title>Router</title>"


def test_untrusted_https_is_structured_without_warning_spam(monkeypatch):
    monkeypatch.setattr(webcheck, "COMMON_PATHS", ["/"])
    calls = []

    def fake_get(url, **kwargs):
        calls.append((url, kwargs))
        if kwargs["verify"]:
            raise requests.exceptions.SSLError("self-signed certificate")
        warnings.warn("expected unverified request", InsecureRequestWarning)
        return _Response()

    monkeypatch.setattr(webcheck.requests, "get", fake_get)
    with warnings.catch_warnings(record=True) as observed:
        warnings.simplefilter("always")
        findings = webcheck.check_web("192.168.1.1", {443: "https"})
    assert len(calls) == 2
    assert findings[0].tls_certificate_status == "untrusted_or_invalid"
    assert not [warning for warning in observed if issubclass(warning.category, InsecureRequestWarning)]
    risks = webcheck.web_risks(findings)
    assert any(risk.category == "TLS Configuration" and risk.confidence == "high" for risk in risks)
