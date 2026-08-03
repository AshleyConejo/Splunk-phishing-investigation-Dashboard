# Splunk Phishing Investigation Lab
<img width="1278" height="668" alt="phishing dashboard 1" src="https://github.com/user-attachments/assets/ccb02eb3-8700-4369-89da-89f83687ae7f" />
<img width="1277" height="676" alt="phioshing dashboard 2" src="https://github.com/user-attachments/assets/cb248663-1b25-448d-a8f3-ca25b9a10c4e" />

## Project overview

This project simulates the investigation of a suspicious email using
a Windows analysis endpoint, Python, Splunk Universal Forwarder, and
Splunk Enterprise.

## Architecture

- Windows 11 investigation VM
- Ubuntu Splunk Enterprise server
- Splunk Universal Forwarder
- TCP 9997
- Python email analysis
- JSONL event ingestion
- Splunk Dashboard Studio

## Investigation features

- Email-header analysis
- SPF, DKIM, and DMARC review
- Sender-domain comparison
- URL and domain extraction
- Source IP extraction
- Attachment extraction
- SHA-256 hashing
- Message-trace scoping
- Verdict and severity assignment
- MITRE ATT&CK mapping
- Splunk alerts and dashboard

## MITRE ATT&CK

- T1566 — Phishing
- T1566.001 — Spearphishing Attachment
- T1566.002 — Spearphishing Link

## Safety

The included sample is harmless and uses fictional training domains.
No phishing messages are sent, no credentials are collected, and no
malware is included.
