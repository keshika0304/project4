# CLI-Based Phishing Detection System

## Product Requirements Document (PRD)

### Version
1.0

### Author
Project Team

---

# 1. Project Overview

The CLI-Based Phishing Detection System is a cybersecurity tool designed to analyze URLs and detect potential phishing attempts. The system accepts a URL as input through the command line and evaluates various phishing indicators such as suspicious domains, IP-based URLs, redirects, URL length, HTTPS usage, and blacklist status.

The tool generates a risk score and a detailed report to help users identify potentially malicious websites.

---

# 2. Problem Statement

Phishing attacks are one of the most common cybersecurity threats. Attackers create fake websites that resemble legitimate services to steal credentials, financial information, and sensitive data.

Users often struggle to determine whether a URL is safe. This project automates phishing detection using multiple security checks and risk analysis techniques.

---

# 3. Objectives

- Accept URL input from users.
- Analyze phishing indicators.
- Generate a phishing risk score.
- Display detailed findings.
- Export scan reports.

---

# 4. Functional Requirements

## FR-1 URL Input
The system shall accept a URL via command-line arguments.

## FR-2 Domain Analysis
Analyze suspicious keywords, typosquatting patterns, unusual TLDs, and domain age.

## FR-3 IP-Based URL Detection
Detect URLs that use IP addresses instead of domain names.

## FR-4 URL Length Analysis
Identify unusually long URLs that may indicate phishing attempts.

## FR-5 Redirect Analysis
Detect excessive redirect chains.

## FR-6 Blacklist Verification
Check URLs against local and external blacklist databases.

## FR-7 HTTPS Validation
Verify SSL certificate validity and HTTPS usage.

## FR-8 Suspicious Character Detection
Detect characters such as @, excessive hyphens, and encoded patterns.

## FR-9 Risk Scoring Engine
Calculate an overall phishing risk score from 0–100.

## FR-10 Report Generation
Generate Console, TXT, and JSON reports.

---

# 5. Technology Stack

- Python 3.11+
- argparse
- requests
- urllib.parse
- python-whois
- ipaddress
- colorama

---

# 6. Project Structure

```text
phishing-detection-system/
│
├── main.py
├── requirements.txt
├── analyzers/
├── scoring/
├── reports/
├── data/
└── tests/
```

---

# 7. Future Enhancements

- Machine Learning-based phishing detection
- Browser extension
- Web dashboard
- Threat intelligence integration
- REST API support
