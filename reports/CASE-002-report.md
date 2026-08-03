# Phishing Investigation Report

## Case information

- Case ID: CASE-002
- Investigation time: 2026-08-03T19:21:14.540713Z
- Verdict: Malicious
- Severity: Medium
- Confidence: High
- Email SHA-256: `aba5ae2024b896b22364e54f7a8b7dfab23c67be6d706a22cf60f60adb79741c`

## Executive summary

The message impersonated a trusted service and used urgency to
direct the recipient to a suspicious URL and HTML attachment.
Static analysis identified sender-domain inconsistencies,
simulated email-authentication failures, embedded URLs, and an
attachment. The sample is a harmless training artifact.

## Scope

- Recipients: 3
- Delivered: 2
- Quarantined: 1
- Reported: 0
- User clicked: True
- Credentials entered: False

## Header findings

- From: `security@micros0ft-support.example`
- Reply-To: `account-review@outlook-security.example`
- Return-Path: `bounce@randommailer.example`
- SPF: `fail`
- DKIM: `none`
- DMARC: `fail`
- Source IPs: `203.0.113.50`

## Indicators

- Domains: `micros0ft-login[.]example`
- URLs: `hxxps://micros0ft-login[.]example/security-review`
- Attachments: `Security_Update.html`

## Findings

- From and Reply-To domains do not match
- From and Return-Path domains do not match
- SPF result is fail
- DKIM result is none
- DMARC result is fail
- Email contains one or more URLs
- Email contains one or more attachments
- Subject uses urgency or account-threat language

## MITRE ATT&CK mapping

- T1566 — Phishing
- T1566.001 — Spearphishing Attachment
- T1566.002 — Spearphishing Link

## Recommended response

Remove matching messages, block confirmed malicious indicators,
notify recipients, review user activity, and escalate if a link
was opened, credentials were entered, or an attachment was
executed.
