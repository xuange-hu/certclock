"""certclock - PQC certificate migration deadline auditor.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("CC001", 'cert outlives Chrome P-256 milestone', "critical", 'a P-256 CA chain has validity beyond 2027-03-15'),
    Rule("CC002", 'classical cert outlives 2030 target', "high", 'classical algorithm certificate remains valid past the NSA target'),
    Rule("CC003", 'certificate expires within 30 days', "medium", 'certificate renewal is imminent'),
    Rule("CC004", 'unknown key algorithm', "high", 'certificate algorithm is absent or unrecognised'),
)
RULE_BY_ID = {r.id: r for r in RULES}


CHROME_P256 = "2027-03-15"
NSA_TARGET = "2030-12-31"
KNOWN_ALGOS = ("RSA", "P-256", "P-384", "ECDSA", "ED25519", "ML-DSA", "ML-KEM", "DILITHIUM")


def _day(value):
    from datetime import date
    try:
        return date.fromisoformat(str(value).strip()[:10])
    except (ValueError, TypeError):
        return None


def audit_text(text: str, source: str = "certs.json") -> Report:
    findings = []
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        report = build_report([])
        report.errors.append("input is not valid JSON")
        return report
    certs = data.get("certs", [])
    if not isinstance(certs, list):
        report = build_report([])
        report.errors.append("certs must be a JSON array")
        return report
    as_of = _day(data.get("as_of", "2026-01-01")) or _day("2026-01-01")
    scanned = 0
    for idx, cert in enumerate(certs, 1):
        if not isinstance(cert, dict):
            continue
        scanned += 1
        name = str(cert.get("name", ""))
        algo = str(cert.get("key_algo", "")).upper().strip()
        ca = str(cert.get("ca", ""))
        expires = _day(cert.get("not_after"))
        if not algo or not any(token in algo for token in KNOWN_ALGOS):
            findings.append(make(RULE_BY_ID, source, idx, "CC004",
                                 f"name={name} key_algo={algo or'<empty>'}"))
            continue
        if expires is None:
            continue
        iso = expires.isoformat()
        if "P-256" in algo and "P-256" in ca.upper() and iso > CHROME_P256:
            findings.append(make(RULE_BY_ID, source, idx, "CC001",
                                 f"name={name} not_after={iso} ca={ca} milestone={CHROME_P256}"))
        if any(token in algo for token in ("RSA", "P-256", "P-384", "ECDSA")) and iso > NSA_TARGET:
            findings.append(make(RULE_BY_ID, source, idx, "CC002",
                                 f"name={name} not_after={iso} target={NSA_TARGET}"))
        remaining = (expires - as_of).days
        if 0 <= remaining < 30:
            findings.append(make(RULE_BY_ID, source, idx, "CC003",
                                 f"name={name} not_after={iso} remaining={remaining}d"))
    return build_report(findings, scanned=scanned)


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
