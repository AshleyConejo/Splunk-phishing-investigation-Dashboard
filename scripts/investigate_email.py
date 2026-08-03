from __future__ import annotations

import argparse
import csv
import hashlib
import ipaddress
import json
import re
import sys
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlparse


URL_RE = re.compile(
    r"https?://[^\s<>'\"\])}]+",
    re.IGNORECASE,
)

IP_RE = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
)

AUTH_RE = {
    "spf": re.compile(
        r"\bspf=(pass|fail|softfail|neutral|none|"
        r"temperror|permerror)\b",
        re.I,
    ),
    "dkim": re.compile(
        r"\bdkim=(pass|fail|neutral|none|"
        r"temperror|permerror)\b",
        re.I,
    ),
    "dmarc": re.compile(
        r"\bdmarc=(pass|fail|bestguesspass|none|"
        r"temperror|permerror)\b",
        re.I,
    ),
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def domain_from_address(value: str | None) -> str:
    address = parseaddr(value or "")[1].lower()

    if "@" not in address:
        return ""

    return address.rsplit("@", 1)[1]


def defang(value: str) -> str:
    return (
        value.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
    )


def safe_filename(value: str) -> str:
    name = Path(value).name.replace("\x00", "_")
    return name or "unnamed_attachment.bin"


def extract_text(message) -> str:
    sections: list[str] = []

    for part in message.walk():
        if part.get_content_disposition() == "attachment":
            continue

        if part.get_content_type() not in {
            "text/plain",
            "text/html",
        }:
            continue

        try:
            content = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True) or b""

            content = payload.decode(
                "utf-8",
                errors="replace",
            )

        if isinstance(content, str):
            sections.append(content)

    return "\n".join(sections)


def auth_result(
    header_values: list[str],
    name: str,
) -> str:
    combined = " ".join(header_values)
    match = AUTH_RE[name].search(combined)

    return match.group(1).lower() if match else "unknown"


def valid_ips(values: list[str]) -> list[str]:
    found: set[str] = set()

    for value in values:
        for candidate in IP_RE.findall(value):
            try:
                found.add(
                    str(ipaddress.ip_address(candidate))
                )
            except ValueError:
                pass

    return sorted(found)


def read_trace(
    trace_path: Path,
    message_id: str,
) -> dict[str, object]:
    result = {
        "recipient_count": 0,
        "delivered_count": 0,
        "quarantined_count": 0,
        "reported_count": 0,
        "user_clicked": False,
        "credentials_entered": False,
    }

    if not trace_path.exists():
        return result

    normalized_message_id = message_id.strip("<>")
    matching_rows: list[dict[str, str]] = []

    with trace_path.open(
        newline="",
        encoding="utf-8-sig",
    ) as handle:
        for row in csv.DictReader(handle):
            row_id = (
                row.get("message_id") or ""
            ).strip("<>")

            if row_id == normalized_message_id:
                matching_rows.append(row)

    result["recipient_count"] = len(matching_rows)

    result["delivered_count"] = sum(
        1
        for row in matching_rows
        if (
            row.get("delivery_status") or ""
        ).lower() == "delivered"
    )

    result["quarantined_count"] = sum(
        1
        for row in matching_rows
        if (
            row.get("delivery_status") or ""
        ).lower() == "quarantined"
    )

    result["reported_count"] = sum(
        1
        for row in matching_rows
        if (
            row.get("user_action") or ""
        ).lower() == "reported"
    )

    result["user_clicked"] = any(
        (
            row.get("user_clicked") or ""
        ).lower() == "true"
        for row in matching_rows
    )

    result["credentials_entered"] = any(
        (
            row.get("credentials_entered") or ""
        ).lower() == "true"
        for row in matching_rows
    )

    return result


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Static phishing email investigation lab."
        )
    )

    parser.add_argument(
        "--case-id",
        required=True,
    )

    parser.add_argument(
        "--eml",
        required=True,
        type=Path,
    )

    parser.add_argument(
        "--project-root",
        required=True,
        type=Path,
    )

    parser.add_argument(
        "--trace",
        type=Path,
    )

    args = parser.parse_args()

    project_root = args.project_root.resolve()
    eml_path = args.eml.resolve()

    trace_path = (
        args.trace
        or project_root
        / "evidence"
        / "message_trace.csv"
    ).resolve()

    if not eml_path.exists():
        raise FileNotFoundError(
            f"EML file not found: {eml_path}"
        )

    reports_dir = project_root / "reports"
    logs_dir = project_root / "logs"

    attachments_dir = (
        project_root
        / "extracted_attachments"
        / args.case_id
    )

    for directory in (
        reports_dir,
        logs_dir,
        attachments_dir,
    ):
        directory.mkdir(
            parents=True,
            exist_ok=True,
        )

    raw_email = eml_path.read_bytes()

    message = BytesParser(
        policy=policy.default
    ).parsebytes(raw_email)

    email_sha256 = sha256_bytes(raw_email)
    body_text = extract_text(message)

    urls = sorted(
        {
            match.rstrip(".,;:")
            for match in URL_RE.findall(body_text)
        }
    )

    domains = sorted(
        {
            host.lower()
            for url in urls
            if (
                host := urlparse(url).hostname
            )
        }
    )

    received_headers = message.get_all(
        "Received",
        [],
    )

    auth_headers = message.get_all(
        "Authentication-Results",
        [],
    )

    originating_values = (
        received_headers
        + [message.get("X-Originating-IP", "")]
    )

    source_ips = valid_ips(originating_values)

    attachments: list[dict[str, object]] = []

    for part in message.walk():
        filename = part.get_filename()

        if not filename:
            continue

        payload = part.get_payload(decode=True) or b""
        filename = safe_filename(filename)

        output_path = attachments_dir / filename
        output_path.write_bytes(payload)

        attachments.append(
            {
                "filename": filename,
                "content_type": (
                    part.get_content_type()
                ),
                "size_bytes": len(payload),
                "sha256": sha256_bytes(payload),
                "saved_path": str(output_path),
            }
        )

    sender = parseaddr(
        message.get("From", "")
    )[1].lower()

    reply_to = parseaddr(
        message.get("Reply-To", "")
    )[1].lower()

    return_path = parseaddr(
        message.get("Return-Path", "")
    )[1].lower()

    sender_domain = domain_from_address(
        message.get("From")
    )

    reply_to_domain = domain_from_address(
        message.get("Reply-To")
    )

    return_path_domain = domain_from_address(
        message.get("Return-Path")
    )

    message_id = message.get(
        "Message-ID",
        "",
    ).strip()

    trace = read_trace(
        trace_path,
        message_id,
    )

    spf = auth_result(
        auth_headers,
        "spf",
    )

    dkim = auth_result(
        auth_headers,
        "dkim",
    )

    dmarc = auth_result(
        auth_headers,
        "dmarc",
    )

    findings: list[str] = []

    if (
        sender_domain
        and reply_to_domain
        and sender_domain != reply_to_domain
    ):
        findings.append(
            "From and Reply-To domains do not match"
        )

    if (
        sender_domain
        and return_path_domain
        and sender_domain != return_path_domain
    ):
        findings.append(
            "From and Return-Path domains do not match"
        )

    if spf in {
        "fail",
        "softfail",
        "permerror",
    }:
        findings.append(
            f"SPF result is {spf}"
        )

    if dkim in {
        "fail",
        "none",
        "permerror",
    }:
        findings.append(
            f"DKIM result is {dkim}"
        )

    if dmarc in {
        "fail",
        "permerror",
    }:
        findings.append(
            f"DMARC result is {dmarc}"
        )

    if urls:
        findings.append(
            "Email contains one or more URLs"
        )

    if attachments:
        findings.append(
            "Email contains one or more attachments"
        )

    subject_lower = message.get(
        "Subject",
        "",
    ).lower()

    if any(
        token in subject_lower
        for token in (
            "urgent",
            "disabled",
            "verify",
            "suspend",
        )
    ):
        findings.append(
            "Subject uses urgency or "
            "account-threat language"
        )

    malicious_score = len(findings)

    if malicious_score >= 5:
        verdict = "malicious"
    elif malicious_score >= 2:
        verdict = "suspicious"
    else:
        verdict = "benign"

    if trace["credentials_entered"]:
        severity = "high"
    elif trace["user_clicked"]:
        severity = "medium"
    elif trace["delivered_count"]:
        severity = "low"
    else:
        severity = "informational"

    event_time = (
        datetime.now(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )

    event = {
        "event_time": event_time,
        "case_id": args.case_id,
        "event_type": "phishing_investigation",
        "email_file": eml_path.name,
        "email_sha256": email_sha256,
        "sender": sender,
        "sender_domain": sender_domain,
        "reply_to": reply_to,
        "reply_to_domain": reply_to_domain,
        "return_path": return_path,
        "return_path_domain": return_path_domain,
        "subject": message.get("Subject", ""),
        "message_id": message_id,
        "source_ips": source_ips,
        "spf_result": spf,
        "dkim_result": dkim,
        "dmarc_result": dmarc,
        "urls": urls,
        "defanged_urls": [
            defang(url)
            for url in urls
        ],
        "domains": domains,
        "attachment_names": [
            item["filename"]
            for item in attachments
        ],
        "attachment_hashes": [
            item["sha256"]
            for item in attachments
        ],
        "attachment_count": len(attachments),
        **trace,
        "findings": findings,
        "indicator_count": (
            len(urls)
            + len(domains)
            + len(source_ips)
            + len(attachments)
        ),
        "verdict": verdict,
        "severity": severity,
        "confidence": (
            "high"
            if malicious_score >= 5
            else "medium"
        ),
        "mitre_techniques": [
            "T1566",
            "T1566.001",
            "T1566.002",
        ],
    }

    analysis = {
        "case": event,
        "headers": {
            "from": message.get("From"),
            "to": message.get("To"),
            "date": message.get("Date"),
            "received": received_headers,
            "authentication_results": (
                auth_headers
            ),
        },
        "attachments": attachments,
    }

    analysis_path = (
        reports_dir
        / f"{args.case_id}-analysis.json"
    )

    analysis_path.write_text(
        json.dumps(
            analysis,
            indent=2,
        ),
        encoding="utf-8",
    )

    log_path = (
        logs_dir
        / "phishing_events.jsonl"
    )

    with log_path.open(
        "a",
        encoding="utf-8",
        newline="\n",
    ) as handle:
        handle.write(
            json.dumps(
                event,
                separators=(",", ":"),
            )
            + "\n"
        )

    ioc_lines = [
        f"Case ID: {args.case_id}",
        f"Email SHA-256: {email_sha256}",
        f"Sender: {sender}",
        f"Reply-To: {reply_to}",
        f"Return-Path: {return_path}",
        (
            "Source IPs: "
            + (
                ", ".join(source_ips)
                or "None"
            )
        ),
        (
            "Domains: "
            + (
                ", ".join(
                    defang(domain)
                    for domain in domains
                )
                or "None"
            )
        ),
        (
            "URLs: "
            + (
                ", ".join(
                    defang(url)
                    for url in urls
                )
                or "None"
            )
        ),
    ]

    for attachment in attachments:
        ioc_lines.append(
            "Attachment: "
            f"{attachment['filename']} "
            "| SHA-256: "
            f"{attachment['sha256']}"
        )

    ioc_path = (
        reports_dir
        / f"{args.case_id}-iocs.txt"
    )

    ioc_path.write_text(
        "\n".join(ioc_lines) + "\n",
        encoding="utf-8",
    )

    findings_markdown = "\n".join(
        f"- {finding}"
        for finding in findings
    )

    report = f"""# Phishing Investigation Report

## Case information

- Case ID: {args.case_id}
- Investigation time: {event_time}
- Verdict: {verdict.title()}
- Severity: {severity.title()}
- Confidence: {event['confidence'].title()}
- Email SHA-256: `{email_sha256}`

## Executive summary

The message impersonated a trusted service and used urgency to
direct the recipient to a suspicious URL and HTML attachment.
Static analysis identified sender-domain inconsistencies,
simulated email-authentication failures, embedded URLs, and an
attachment. The sample is a harmless training artifact.

## Scope

- Recipients: {trace['recipient_count']}
- Delivered: {trace['delivered_count']}
- Quarantined: {trace['quarantined_count']}
- Reported: {trace['reported_count']}
- User clicked: {trace['user_clicked']}
- Credentials entered: {trace['credentials_entered']}

## Header findings

- From: `{sender}`
- Reply-To: `{reply_to}`
- Return-Path: `{return_path}`
- SPF: `{spf}`
- DKIM: `{dkim}`
- DMARC: `{dmarc}`
- Source IPs: `{", ".join(source_ips) or "None"}`

## Indicators

- Domains: `{", ".join(defang(domain) for domain in domains) or "None"}`
- URLs: `{", ".join(defang(url) for url in urls) or "None"}`
- Attachments: `{", ".join(item['filename'] for item in attachments) or "None"}`

## Findings

{findings_markdown}

## MITRE ATT&CK mapping

- T1566 — Phishing
- T1566.001 — Spearphishing Attachment
- T1566.002 — Spearphishing Link

## Recommended response

Remove matching messages, block confirmed malicious indicators,
notify recipients, review user activity, and escalate if a link
was opened, credentials were entered, or an attachment was
executed.
"""

    report_path = (
        reports_dir
        / f"{args.case_id}-report.md"
    )

    report_path.write_text(
        report,
        encoding="utf-8",
    )

    print(f"[+] Case: {args.case_id}")
    print(f"[+] Email SHA-256: {email_sha256}")
    print(f"[+] Verdict: {verdict}")
    print(f"[+] Severity: {severity}")
    print(f"[+] URLs: {len(urls)}")
    print(f"[+] Attachments: {len(attachments)}")
    print(f"[+] Analysis report: {analysis_path}")
    print(
        "[+] Splunk JSONL event appended to: "
        f"{log_path}"
    )

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(
            f"[-] Investigation failed: {error}",
            file=sys.stderr,
        )
        raise SystemExit(1)