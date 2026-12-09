#!/usr/bin/env python3
"""
DeliverOptima AI domain email-deliverability auditor.

Checks: DNS, MX, SPF, DKIM, DMARC, and optional public DNSBL reputation.
Designed for EU-hosted deployments and Postgres-ready JSON result storage.
"""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable


PUBLIC_DNSBL = (
    "zen.spamhaus.org",
    "b.barracudacentral.org",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize_domain(value: str) -> str:
    domain = value.strip().lower().rstrip(".")
    if "://" in domain:
        from urllib.parse import urlparse
        domain = urlparse(value).hostname or domain
    if domain.startswith("www."):
        domain = domain[4:]
    if any(char.isspace() or char in "/@#" for char in domain):
        raise ValueError("Invalid domain")
    return domain


def run_dns(command: list[str]) -> dict:
    try:
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=12,
        )
        return {
            "ok": completed.returncode == 0,
            "stdout": completed.stdout.strip(),
            "stderr": completed.stderr.strip(),
            "returncode": completed.returncode,
        }
    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        return {"ok": False, "stdout": "", "stderr": str(exc), "returncode": None}


def query_dns(domain: str, record_type: str) -> dict:
    result = run_dns(["dig", "+short", domain, record_type])
    if not result["ok"]:
        if record_type in ("A", "AAAA", "MX", "TXT", "NS", "CNAME"):
            result = run_dns(["nslookup", "-type=" + record_type, domain])
    records = [line for line in result["stdout"].splitlines() if line.strip()] if result["ok"] else []
    return {"type": record_type, "records": records, "error": result["stderr"] or None}


def read_txt_records(domain: str) -> list[str]:
    data = query_dns(domain, "TXT")
    return [record.strip('"') for record in data["records"]]


def find_policy(records: Iterable[str], prefix: str) -> str | None:
    prefix = prefix.lower()
    for record in records:
        normalized = " ".join(record.split())
        if normalized.lower().startswith(prefix):
            return normalized
    return None


def audit_dns(domain: str) -> dict:
    findings: list[dict] = []

    a = query_dns(domain, "A")
    aaaa = query_dns(domain, "AAAA")
    ns = query_dns(domain, "NS")
    mx = query_dns(domain, "MX")

    if not a["records"] and not aaaa["records"]:
        findings.append({"severity": "high", "check": "DNS", "finding": "No A or AAAA DNS records found."})
    if not ns["records"]:
        findings.append({"severity": "high", "check": "DNS", "finding": "No NS records found."})
    if not mx["records"]:
        findings.append({"severity": "high", "check": "MX", "finding": "No MX records found; inbound mail may be unavailable."})

    txt_records = read_txt_records(domain)
    spf = find_policy(txt_records, "v=spf1")
    dmarc_records = read_txt_records("_dmarc." + domain)
    dmarc = find_policy(dmarc_records, "v=dmarc1")

    if not spf:
        findings.append({"severity": "high", "check": "SPF", "finding": "No SPF TXT policy found."})
    elif "-all" not in spf.lower():
        findings.append({"severity": "medium", "check": "SPF", "finding": "SPF policy does not end with a strict -all qualifier.", "policy": spf})

    if not dmarc:
        findings.append({"severity": "high", "check": "DMARC", "finding": "No DMARC TXT policy found."})
    else:
        policy = dmarc.lower()
        if "p=reject" not in policy and "p=quarantine" not in policy:
            findings.append({"severity": "medium", "check": "DMARC", "finding": "DMARC policy is not set to quarantine or reject.", "policy": dmarc})

    return {
        "domain": domain,
        "timestamp": utc_now(),
        "dns": {"A": a, "AAAA": aaaa, "NS": ns},
        "mx": mx,
        "spf": {"present": spf is not None, "policy": spf},
        "dmarc": {"present": dmarc is not None, "policy": dmarc},
        "findings": findings,
    }


def audit_dkim(domain: str, selectors: Iterable[str]) -> dict:
    results: list[dict] = []
    findings: list[dict] = []

    for selector in selectors:
        selector = selector.strip()
        if not selector:
            continue
        name = f"{selector}._domainkey.{domain}"
        records = read_txt_records(name)
        results.append({"selector": selector, "host": name, "records": records})
        if not records:
            findings.append({"severity": "info", "check": "DKIM", "finding": f"No TXT record found for selector {selector}."})

    if not results:
        findings.append({"severity": "medium", "check": "DKIM", "finding": "No DKIM selector supplied; selector discovery is not guaranteed.", "hint": "Pass --dkim-selector repeatedly for known selectors."})
    elif all(not item["records"] for item in results):
        findings.append({"severity": "high", "check": "DKIM", "finding": "None of the supplied DKIM selectors returned a TXT record."})

    return {"selectors": results, "findings": findings}


def reverse_ipv4(address: str) -> str:
    return ".".join(reversed(address.split(".")))


def audit_blacklists(domain: str, mx_records: Iterable[str]) -> dict:
    hosts: list[str] = []
    for record in mx_records:
        parts = record.split()
        host = parts[-1].rstrip(".") if parts else ""
        if host:
            hosts.append(host)

    addresses: set[str] = set()
    for host in dict.fromkeys(hosts):
        try:
            for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
                address = info[4][0]
                if ":" not in address:
                    addresses.add(address)
        except socket.gaierror:
            continue

    checks: list[dict] = []
    findings: list[dict] = []
    for address in sorted(addresses):
        reversed_address = reverse_ipv4(address)
        for dnsbl in PUBLIC_DNSBL:
            lookup = f"{reversed_address}.{dnsbl}"
            try:
                socket.gethostbyname(lookup)
                listed = True
            except socket.gaierror:
                listed = False
            checks.append({"ip": address, "dnsbl": dnsbl, "listed": listed})
            if listed:
                findings.append({"severity": "high", "check": "Blacklist", "finding": f"MX IP {address} is listed in {dnsbl}."})

    if not addresses:
        findings.append({"severity": "info", "check": "Blacklist", "finding": "No MX IP addresses could be resolved for blacklist checks."})

    return {"mx_hosts": hosts, "mx_ips": sorted(addresses), "checks": checks, "findings": findings}


def draft_report(report: dict) -> str:
    lines = [
        "# Domain Deliverability Audit — Draft Findings",
        "",
        f"**Domain:** `{report['domain']}`",
        f"**Audit time:** {report['timestamp']}",
        "",
        "## Executive summary",
        "",
    ]

    severity_order = {"high": 0, "medium": 1, "info": 2}
    findings = sorted(report["findings"], key=lambda item: severity_order.get(item["severity"], 3))
    if not findings:
        lines.append("No findings were identified by the automated checks.")
    else:
        for finding in findings:
            lines.append(f"- **{finding['severity'].upper()}** — {finding['check']}: {finding['finding']}")

    lines += [
        "",
        "## DNS",
        "",
        f"- A: `{report['dns']['A']['records'] or 'None'}`",
        f"- AAAA: `{report['dns']['AAAA']['records'] or 'None'}`",
        f"- NS: `{report['dns']['NS']['records'] or 'None'}`",
        f"- MX: `{report['dns']['mx']['records'] or 'None'}`",
        "",
        "## SPF",
        "",
        f"Present: **{'Yes' if report['dns']['spf']['present'] else 'No'}**",
        f"Policy: `{report['dns']['spf']['policy'] or 'None'}`",
        "",
        "## DKIM",
        "",
    ]

    selectors = report["dkim"]["selectors"]
    if not selectors:
        lines.append("No DKIM selectors were supplied.")
    else:
        for item in selectors:
            lines.append(f"- `{item['selector']}` (`{item['host']}`): {item['records'] or 'No record'}")

    lines += [
        "",
        "## DMARC",
        "",
        f"Present: **{'Yes' if report['dns']['dmarc']['present'] else 'No'}**",
        f"Policy: `{report['dns']['dmarc']['policy'] or 'None'}`",
        "",
        "## Blacklists",
        "",
        f"MX hosts: `{report['blacklists']['mx_hosts'] or 'None'}`",
        f"MX IPs: `{report['blacklists']['mx_ips'] or 'None'}`",
        "",
        "## Validation and next steps",
        "",
        "1. Confirm all findings against the authorized mail provider configuration.",
        "2. Validate DKIM using selector names obtained from the provider.",
        "3. Apply SPF, DKIM, and DMARC changes during a controlled maintenance window.",
        "4. Roll out DMARC enforcement gradually and monitor aggregate and forensic reports.",
        "",
        "_Automated screening only. A qualified mail administrator should verify remediation._",
    ]
    return "\n".join(lines)


def postgres_document() -> dict:
    """Stable JSON shape for a future audits/findings Postgres model."""
    return {
        "table": "domain_audits",
        "columns": {
            "id": "BIGSERIAL PRIMARY KEY",
            "domain": "TEXT NOT NULL",
            "audited_at": "TIMESTAMPTZ NOT NULL",
            "report_json": "JSONB NOT NULL",
            "created_at": "TIMESTAMPTZ NOT NULL DEFAULT NOW()",
        },
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Audit email DNS security and reputation.")
    parser.add_argument("domain", help="Domain to audit, for example example.com")
    parser.add_argument("--dkim-selector", action="append", default=[], help="DKIM selector; may be repeated")
    parser.add_argument("--json", type=Path, help="Write machine-readable JSON report")
    parser.add_argument("--markdown", type=Path, help="Write draft Markdown findings report")
    parser.add_argument("--postgres-schema", action="store_true", help="Print the suggested Postgres audit schema shape")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        domain = normalize_domain(args.domain)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    dns_report = audit_dns(domain)
    dkim_report = audit_dkim(domain, args.dkim_selector)
    blacklist_report = audit_blacklists(domain, dns_report["mx"]["records"])

    report = {
        "domain": domain,
        "timestamp": utc_now(),
        "dns": dns_report,
        "dkim": dkim_report,
        "blacklists": blacklist_report,
        "findings": dns_report["findings"] + dkim_report["findings"] + blacklist_report["findings"],
        "postgres_schema": postgres_document(),
    }

    if args.postgres_schema:
        print(json.dumps(report["postgres_schema"], indent=2))

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    markdown = draft_report(report)
    if args.markdown:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(markdown, encoding="utf-8")

    print(markdown)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
