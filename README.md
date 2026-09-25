<div align="center">

# 🛡️ CyberShield

### Autonomous Multi-Vector Threat Intelligence & Scam Detection Platform

[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue.svg?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Pydantic v2](https://img.shields.io/badge/Pydantic-v2.0+-e92063.svg?logo=pydantic&logoColor=white)](https://docs.pydantic.dev/)
[![Tests](https://img.shields.io/badge/Tests-21%20Passing-brightgreen.svg?logo=pytest&logoColor=white)]()
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED.svg?logo=docker&logoColor=white)](Dockerfile)

<p align="center">
  <b>Real-time cyber defense engine analyzing Malicious URLs, Phishing Emails, Disinformation, and Advance-Fee Job Scams with verified Ministry of Corporate Affairs (MCA) corporate records.</b>
</p>

[Quickstart](#-quickstart-guide) •
[Features](#-core-detection-modules) •
[API Reference](#-api-documentation) •
[Testing](#-running-automated-tests) •
[Deploy with Docker](#-docker-deployment) •
[Push to GitHub](#-publishing-to-github)

---

</div>

## 📌 Overview

**CyberShield** is an explainable threat intelligence platform engineered to protect everyday consumers, job seekers, and organizations from social engineering and modern cyber threats. Built with a high-performance **FastAPI** backend and a reactive dark-mode cyber defense frontend, CyberShield provides actionable threat scores (0–100), transparent evidence extraction, and real-time guidance.

```
+-------------------------------------------------------------------------+
|                               CYBERSHIELD                               |
+-------------------------------------------------------------------------+
       |                         |                       |
       v                         v                       v
 [ 🌐 URLs ]              [ 📧 Emails ]            [ 📰 News ]
 • Brand Spoofing          • Impersonation          • Clickbait Tropes
 • IP / Punycode           • Urgency Coercion       • Viral Manipulation
 • High-risk TLDs          • Credential Stealing    • Emotion Typography
 • Domain Entropy          • Attachment Traps       • Unverified Sources
       |                         |                       |
       +-------------------------+-----------------------+
                                 |
                                 v
                 [ 💼 Internship & Job Scams ]
                 • MCA Master Corporate Registry Check
                 • Recruiter Domain vs Website Alignment
                 • Advance-Fee & Security Deposit Fraud
                 • Unrealistic Terms & Telegram Hiring Traps
                                 |
                                 v
               +-----------------------------------+
               | Unified Threat Scoring & Evidence |
               | Score (0-100) | Verdict | Guidance|
               +-----------------------------------+
```

---

## ⚡ Core Detection Modules

### 1. 🌐 Malicious & Phishing URL Scanner
- **Protocol Security**: Flags missing SSL/HTTPS encryption.
- **Brand Impersonation**: Catches typo-squatting and brand mimicry (e.g., `paypal-security-update.xyz`).
- **Obfuscation Detection**: Detects direct IP hosts (`http://192.168.1.1/login`), Punycode IDN homograph attacks (`xn--...`), and basic authentication tricks (`@` / `%40`).
- **High-Risk TLDs**: Flags domains using top-level domains heavily associated with cybercrime (`.xyz`, `.top`, `.tk`, `.club`, `.buzz`, `.icu`).
- **Domain Entropy**: Computes Shannon entropy on hostnames to flag dynamically generated algorithm (DGA) malware domains.

### 2. 📧 Phishing & Social Engineering Email Scanner
- **Executive & Departmental Impersonation**: Flags corporate claims originating from free consumer webmail (`support@gmail.com`).
- **Psychological Pressure Analysis**: Flags high-urgency keywords ("account suspended within 24 hours", "immediate wire transfer required").
- **Credential Harvesting**: Flags deceptive authentication requests and fake password reset prompts.
- **Dangerous Attachment Syntax**: Identifies executable, script, and macro extensions (`.exe`, `.scr`, `.iso`, `.vbs`, `.xlsm`).

### 3. 📰 Fake News & Clickbait Classifier
- **Sensationalism Index**: Detects clickbait triggers ("shocking truth", "secret cure doctors hate").
- **Viral Panic Detection**: Detects coercive sharing tactics ("share before deleted", "media won't show this").
- **Stylometric & Typography Scoring**: Quantifies excessive uppercase text ratios and hyper-punctuated emotion bursts (`!!!`, `???`).
- **Source Trust Filtering**: Evaluates hosting domain reputation and discounts scores for recognized wire services (Reuters, AP).

### 4. 💼 Internship & Job Scam Verifier
- **MCA Registry Verification**: Verifies company authenticity against registered Indian and multinational corporate records, validating Corporate Identification Numbers (CIN) and legal status.
- **Advance-Fee Fraud Flagging**: Instantly triggers critical alert on upfront registration fees, security deposits, training costs, or laptop courier fees.
- **Domain Alignment Check**: Cross-references recruiter email domains against the company's verified website to catch spoofed HR identities.
- **Unrealistic Guarantees**: Flags promises of instant hiring with "no interview" and excessive pay for entry-level work.
- **Off-Platform Redirection**: Flags recruitment conducted exclusively through Telegram channels or WhatsApp.

---

## 🚀 Quickstart Guide

### Prerequisites
- **Python 3.10+** (Tested on Python 3.10, 3.11, 3.12, 3.13)
- Modern web browser (Chrome, Edge, Firefox, Safari)

### 1. Clone & Set Up Workspace

```bash
git clone https://github.com/your-username/cybershield.git
cd cybershield
```

### 2. Create Virtual Environment

```bash
# Windows (PowerShell)
python -m venv venv
.\venv\Scripts\Activate.ps1

# Linux / macOS
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Start the Application

You can start the server with the included launcher:

```bash
python run_server.py
```

*Or via uvicorn directly:*
```bash
uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000 --reload
```

### 5. Access the Platform

- **Cyber Defense Dashboard**: [http://127.0.0.1:8000/app/](http://127.0.0.1:8000/app/) *(or open `frontend/index.html` directly)*
- **Interactive Swagger API Docs**: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- **API Health Check**: [http://127.0.0.1:8000/api/v1/health](http://127.0.0.1:8000/api/v1/health)

---

## 🧪 Running Automated Tests

CyberShield comes with a complete unit and integration test suite with **zero external test dependencies** (built using Python's standard `unittest`):

```bash
python run_tests.py
```

### Test Suite Output:
```text
============================================================
[TEST] Running CyberShield Test Suite
============================================================
test_health_endpoint (test_api_endpoints.TestAPIEndpoints) ... ok
test_legacy_route_compatibility (test_api_endpoints.TestAPIEndpoints) ... ok
test_root_endpoint (test_api_endpoints.TestAPIEndpoints) ... ok
test_scan_email_v1 (test_api_endpoints.TestAPIEndpoints) ... ok
test_scan_internship_v1 (test_api_endpoints.TestAPIEndpoints) ... ok
test_scan_news_v1 (test_api_endpoints.TestAPIEndpoints) ... ok
test_scan_url_v1 (test_api_endpoints.TestAPIEndpoints) ... ok
test_dangerous_attachment_mention (test_email_analyzer.TestEmailAnalyzer) ... ok
test_legitimate_internal_email (test_email_analyzer.TestEmailAnalyzer) ... ok
test_phishing_account_suspension (test_email_analyzer.TestEmailAnalyzer) ... ok
test_advance_fee_scam_demands_deposit (test_internship_analyzer.TestInternshipAnalyzer) ... ok
test_corporate_impersonation_with_gmail (test_internship_analyzer.TestInternshipAnalyzer) ... ok
test_verified_legitimate_internship (test_internship_analyzer.TestInternshipAnalyzer) ... ok
test_legitimate_factual_news (test_news_analyzer.TestNewsAnalyzer) ... ok
test_sensational_clickbait_and_viral_panic (test_news_analyzer.TestNewsAnalyzer) ... ok
test_brand_phishing_spoofing (test_url_analyzer.TestURLAnalyzer) ... ok
test_direct_ip_url (test_url_analyzer.TestURLAnalyzer) ... ok
test_insecure_http_url (test_url_analyzer.TestURLAnalyzer) ... ok
test_legitimate_https_url (test_url_analyzer.TestURLAnalyzer) ... ok
test_punycode_homograph (test_url_analyzer.TestURLAnalyzer) ... ok
test_url_shortener (test_url_analyzer.TestURLAnalyzer) ... ok

----------------------------------------------------------------------
Ran 21 tests in 0.005s

OK
[SUCCESS] All CyberShield tests passed successfully!
```

---

## 📡 API Documentation

### Unified Response Schema
All detection endpoints return a consistent `AnalysisResponse` object:

```json
{
  "score": 75,
  "label": "DANGEROUS",
  "risk_level": "High",
  "confidence": 0.85,
  "reasons": [
    "Targeted brand spoofing: References brand 'paypal' alongside security keyword 'verify'.",
    "High-risk Top-Level Domain detected (.xyz)."
  ],
  "evidence": {
    "host": "secure-login-update-paypal.xyz",
    "brand_spoofing_target": "paypal",
    "suspicious_tld": ".xyz"
  },
  "recommendations": [
    "Do not log in. Visit the official Paypal website directly.",
    "Never enter passwords or sensitive personal info on non-HTTPS sites."
  ],
  "scanner": "url",
  "timestamp": "2026-09-25T17:15:30.123456+00:00"
}
```

### Example Requests

#### 1. Scan URL
```bash
curl -X POST "http://127.0.0.1:8000/api/v1/scan/url" \
     -H "Content-Type: application/json" \
     -d '{"url": "http://secure-login-update-paypal.xyz/auth"}'
```

#### 2. Scan Email
```bash
curl -X POST "http://127.0.0.1:8000/api/v1/scan/email" \
     -H "Content-Type: application/json" \
     -d '{
       "sender": "support@paypal-security-alert.tk",
       "subject": "URGENT: Your account has been suspended",
       "email_text": "Dear customer, click below within 24 hours to verify password."
     }'
```

#### 3. Scan News Article
```bash
curl -X POST "http://127.0.0.1:8000/api/v1/scan/news" \
     -H "Content-Type: application/json" \
     -d '{
       "text": "SHOCKING TRUTH: The secret cure doctors hate! SHARE BEFORE DELETED!!!"
     }'
```

#### 4. Verify Internship Posting
```bash
curl -X POST "http://127.0.0.1:8000/api/v1/scan/internship" \
     -H "Content-Type: application/json" \
     -d '{
       "company_name": "Tata Consultancy Services Limited",
       "website": "https://www.tcs.com",
       "recruiter_email": "campus.recruiter@tcs.com",
       "title": "Graduate Engineering Trainee",
       "description": "Full-time graduate engineering program.",
       "asks_for_payment": false
     }'
```

---

## 🐳 Docker Deployment

Run the complete CyberShield stack with one command using Docker:

```bash
# Build and run with Docker Compose
docker compose up --build

# Run in background
docker compose up -d
```

Access the UI at `http://localhost:8000/app/` and API at `http://localhost:8000/docs`.

---

## 📂 Project Structure

```text
cybershield/
├── backend/
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py                     # FastAPI application & route mounting
│   │   ├── core/
│   │   │   ├── __init__.py
│   │   │   └── config.py               # Application configuration & CORS settings
│   │   ├── api/
│   │   │   ├── __init__.py
│   │   │   ├── routes/                 # Backwards-compatible legacy route endpoints
│   │   │   └── v1/
│   │   │       ├── __init__.py
│   │   │       ├── api.py              # Consolidated v1 router
│   │   │       └── endpoints/
│   │   │           ├── __init__.py
│   │   │           ├── url.py          # /api/v1/scan/url
│   │   │           ├── email.py        # /api/v1/scan/email
│   │   │           ├── news.py         # /api/v1/scan/news
│   │   │           ├── internship.py   # /api/v1/scan/internship
│   │   │           └── health.py       # /api/v1/health
│   │   ├── schemas/
│   │   │   ├── __init__.py
│   │   │   ├── common.py               # Pydantic models & unified response
│   │   │   └── internship.py
│   │   └── services/
│   │       ├── __init__.py
│   │       ├── scoring.py              # Orchestrator & legacy facade
│   │       ├── url_analyzer.py         # Advanced URL heuristic engine
│   │       ├── email_analyzer.py       # Phishing & social engineering analyzer
│   │       ├── news_analyzer.py        # Sensationalism & misinformation detector
│   │       ├── internship_analyzer.py  # Advance-fee job scam engine
│   │       └── mca_service.py          # Ministry of Corporate Affairs verifier
│   └── tests/
│       ├── __init__.py
│       ├── test_url_analyzer.py
│       ├── test_email_analyzer.py
│       ├── test_news_analyzer.py
│       ├── test_internship_analyzer.py
│       └── test_api_endpoints.py
├── frontend/
│   ├── index.html                      # Modern cybersecurity dark UI
│   ├── css/
│   │   └── styles.css                  # Responsive design tokens & glassmorphism
│   └── js/
│       └── app.js                      # API client, radial gauge, history
├── .env.example                        # Environment variable configuration template
├── .gitignore                          # Comprehensive exclusions (venv, caches, etc.)
├── Dockerfile                          # Production container specification
├── docker-compose.yml                  # 1-command container orchestration
├── LICENSE                             # MIT Open Source License
├── requirements.txt                    # Locked production dependencies
├── requirements-dev.txt                # Development dependencies
├── run_server.py                       # 1-Click server launcher
├── run_tests.py                        # 1-Click automated test runner
└── README.md                           # Documentation
```

---

## 🐙 Publishing to GitHub

To push this clean repository to your GitHub account:

### Step 1: Initialize Git
*(If git is not installed, download it from [git-scm.com](https://git-scm.com/download/win))*

```bash
git init
git add .
git commit -m "feat: initial commit of CyberShield threat detection platform"
```

### Step 2: Link to GitHub Repository
Create a new public repository on GitHub named `cybershield`, then run:

```bash
git branch -M main
git remote add origin https://github.com/<YOUR-USERNAME>/cybershield.git
git push -u origin main
```

---

## 🛡️ License

This project is licensed under the **MIT License** - see the [LICENSE](LICENSE) file for details.
