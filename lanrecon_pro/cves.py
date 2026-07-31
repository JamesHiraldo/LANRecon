"""Conservative offline CVE correlation from exact observed fingerprints.

These checks never claim that a host is vulnerable. Nmap banners can be wrong,
and distribution packages often backport fixes without changing upstream-looking
version strings. Every result therefore remains a validation candidate.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from .models import HostResult, RiskFinding

APACHE_REFERENCE = "https://httpd.apache.org/security/vulnerabilities_24.html"
OPENSSH_REFERENCE = "https://www.openssh.org/txt/release-9.8"
SAMBA_REFERENCE = "https://www.samba.org/samba/security/CVE-2017-7494.html"
VSFTPD_REFERENCE = "https://nvd.nist.gov/vuln/detail/CVE-2011-2523"
BLUEKEEP_REFERENCE = "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2019-0708"
MS17010_REFERENCE = "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2017-0144"
CATALOG_REVISION = "2026-07-31"


def _version(value: str) -> tuple[int, int, int, int] | None:
    match = re.search(r"(?<!\d)(\d+)\.(\d+)(?:\.(\d+))?(?:p(\d+))?", value, flags=re.I)
    if not match:
        return None
    return tuple(int(part or 0) for part in match.groups())  # type: ignore[return-value]


def _fingerprints(host: HostResult) -> Iterator[tuple[int, str, str]]:
    for port, display in host.open_ports.items():
        details = host.service_details.get(port, {})
        product = " ".join(
            value for value in (details.get("name", ""), details.get("product", "")) if value
        ).strip()
        version = details.get("version", "")
        if not product:
            product = display
        if not version:
            match = re.search(r"(?<!\d)\d+\.\d+(?:\.\d+)?(?:p\d+)?", display, flags=re.I)
            version = match.group(0) if match else ""
        yield port, product.casefold(), version


def _candidate(
    host: HostResult,
    port: int,
    product: str,
    version: str,
    *,
    severity: str,
    finding: str,
    cve_ids: list[str],
    reference: str,
    confidence: str = "medium",
    qualifier: str = "",
) -> RiskFinding:
    caveat = (
        "This is banner/version correlation only; installed patches, vendor backports, architecture, and vulnerable "
        f"configuration were not authenticated. Offline catalog revision: {CATALOG_REVISION}."
    )
    return RiskFinding(
        severity=severity,
        category="Potential CVE Correlation",
        finding=finding,
        evidence=(
            f"{host.ip}:{port} Nmap fingerprint product={product!r} version={version!r}. "
            f"{qualifier + ' ' if qualifier else ''}{caveat}"
        ),
        recommendation=(
            "Validate the installed package/build and configuration against the vendor advisory and authenticated "
            "patch inventory; then upgrade or apply the vendor fix if affected."
        ),
        confidence=confidence,
        evidence_type="version_correlation",
        cve_ids=cve_ids,
        references=[reference],
    )


def _samba_7494_candidate(version: tuple[int, int, int, int]) -> bool:
    major, minor, patch, _ = version
    if (major, minor, patch) < (3, 5, 0):
        return False
    if major == 3 or (major == 4 and minor < 4):
        return True
    return (
        (major, minor) == (4, 4) and patch < 14
        or (major, minor) == (4, 5) and patch < 10
        or (major, minor) == (4, 6) and patch < 4
    )


def assess_cve_candidates(host: HostResult) -> list[RiskFinding]:
    """Return high-signal CVE candidates without probing or claiming exploitation."""
    findings: list[RiskFinding] = []
    for port, product, raw_version in _fingerprints(host):
        parsed = _version(raw_version)
        if parsed is None:
            continue
        numeric = parsed[:3]
        if "openssh" in product and (8, 5, 0) <= numeric <= (9, 7, 0) and "openbsd" not in host.os_guess.casefold():
            findings.append(_candidate(
                host,
                port,
                product,
                raw_version,
                severity="high",
                finding="Portable OpenSSH fingerprint falls in the CVE-2024-6387 upstream range.",
                cve_ids=["CVE-2024-6387"],
                reference=OPENSSH_REFERENCE,
                qualifier="Upstream identifies portable releases 8.5p1 through 9.7p1; OpenBSD is excluded.",
            ))
        if "apache" in product and ("httpd" in product or "http server" in product):
            if numeric == (2, 4, 49):
                findings.append(_candidate(
                    host,
                    port,
                    product,
                    raw_version,
                    severity="critical",
                    finding="Apache HTTP Server 2.4.49 exact-version CVE candidate.",
                    cve_ids=["CVE-2021-41773"],
                    reference=APACHE_REFERENCE,
                ))
            elif numeric == (2, 4, 50):
                findings.append(_candidate(
                    host,
                    port,
                    product,
                    raw_version,
                    severity="critical",
                    finding="Apache HTTP Server 2.4.50 exact-version CVE candidate.",
                    cve_ids=["CVE-2021-42013"],
                    reference=APACHE_REFERENCE,
                ))
            if (2, 4, 0) <= numeric <= (2, 4, 67):
                findings.append(_candidate(
                    host,
                    port,
                    product,
                    raw_version,
                    severity="medium",
                    finding="Apache version predates the 2.4.68 security release; configuration-dependent CVEs may apply.",
                    cve_ids=["CVE-2026-34355", "CVE-2026-43951"],
                    reference=APACHE_REFERENCE,
                    confidence="low",
                    qualifier="The cited issues require particular modules or backend/configuration conditions.",
                ))
        if "samba" in product and _samba_7494_candidate(parsed):
            writable = any("WRITE" in share.anonymous_access.upper() for share in host.shares)
            findings.append(_candidate(
                host,
                port,
                product,
                raw_version,
                severity="critical",
                finding="Samba version and share posture warrant CVE-2017-7494 validation.",
                cve_ids=["CVE-2017-7494"],
                reference=SAMBA_REFERENCE,
                confidence="medium" if writable else "low",
                qualifier=(
                    "An anonymously writable share was also observed."
                    if writable
                    else "Exploitation additionally requires write access to a share and vulnerable configuration."
                ),
            ))
        if "vsftpd" in product and numeric == (2, 3, 4):
            findings.append(_candidate(
                host,
                port,
                product,
                raw_version,
                severity="critical",
                finding="vsftpd 2.3.4 fingerprint warrants compromised-build validation.",
                cve_ids=["CVE-2011-2523"],
                reference=VSFTPD_REFERENCE,
                confidence="low",
                qualifier="The CVE applies to compromised downloads from a specific 2011 distribution window.",
            ))

    os_guess = host.os_guess.casefold()
    legacy_windows = any(
        marker in os_guess
        for marker in ("windows xp", "windows vista", "windows 7", "server 2003", "server 2008")
    )
    if legacy_windows and 3389 in host.open_ports:
        findings.append(_candidate(
            host,
            3389,
            host.os_guess,
            "patch state unknown",
            severity="critical",
            finding="Legacy Windows RDP exposure warrants BlueKeep patch validation.",
            cve_ids=["CVE-2019-0708"],
            reference=BLUEKEEP_REFERENCE,
            confidence="low",
            qualifier="The OS match and open RDP port do not reveal whether Microsoft security updates are installed.",
        ))
    if legacy_windows and 445 in host.open_ports:
        findings.append(_candidate(
            host,
            445,
            host.os_guess,
            "patch state unknown",
            severity="critical",
            finding="Legacy Windows SMB exposure warrants MS17-010 patch validation.",
            cve_ids=["CVE-2017-0144"],
            reference=MS17010_REFERENCE,
            confidence="low",
            qualifier="The OS match and open SMB port do not prove SMBv1 use or missing Microsoft security updates.",
        ))
    return findings
