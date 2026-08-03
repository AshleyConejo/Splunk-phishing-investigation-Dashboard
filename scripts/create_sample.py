from datetime import datetime, timezone
from email import policy
from email.message import EmailMessage
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
OUTPUT = PROJECT_ROOT / "samples" / "phishing_sample.eml"

message = EmailMessage(policy=policy.default)

message["From"] = (
    "Microsoft Security "
    "<security@micros0ft-support.example>"
)
message["To"] = "Employee <employee@company.example>"
message["Subject"] = (
    "URGENT: Your Microsoft account will be disabled"
)
message["Date"] = datetime.now(timezone.utc)
message["Message-ID"] = (
    "<20260730.201500.randommailer"
    "@example-mailer.example>"
)

message["Reply-To"] = (
    "account-review@outlook-security.example"
)

message["Return-Path"] = (
    "<bounce@randommailer.example>"
)

message["Received"] = (
    "from mail.randommailer.example "
    "(mail.randommailer.example [203.0.113.50]) "
    "by mx.company.example with ESMTP id LAB001; "
    "Thu, 30 Jul 2026 20:15:00 -0400"
)

message["Authentication-Results"] = (
    "mx.company.example; "
    "spf=fail smtp.mailfrom=randommailer.example; "
    "dkim=none; "
    "dmarc=fail "
    "header.from=micros0ft-support.example"
)

message["X-Originating-IP"] = "[203.0.113.50]"

message.set_content(
    """Dear user,

We detected unusual activity associated with your Microsoft account.

Your account will be disabled within 30 minutes unless you confirm
your identity using the security review page below:

https://micros0ft-login.example/security-review

You may also open the attached Security Update file.

Microsoft Account Protection Team
"""
)

html_attachment = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Microsoft Security Update</title>
</head>
<body>
    <h1>Account Security Review</h1>
    <p>Your account requires immediate verification.</p>
    <a href="https://micros0ft-login.example/security-review">
        Verify your account
    </a>
</body>
</html>
"""

message.add_attachment(
    html_attachment.encode("utf-8"),
    maintype="text",
    subtype="html",
    filename="Security_Update.html",
)

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
OUTPUT.write_bytes(message.as_bytes())

print(f"[+] Safe sample created: {OUTPUT}")