# 🛡️ PhishSentinel AI

**Phishing Email Detection Using NLP** | Cyber AI Hackathon 2026 — Cybersecurity & Digital Trust

Detect → Explain → Respond

An educational reconstruction and extension of the hackathon's original rule-based HTML prototype. This Python implementation combines text classification with transparent security indicators to help users review suspicious emails.

## Features
- TF-IDF word and bigram features with Logistic Regression.
- Explainable urgency, credential, threat, payment, URL and attachment indicators.
- Hybrid 0–100 risk score, four risk levels, advisory response recommendations.
- Streamlit dashboard, session history and JSON analysis export.
- Offline model training; no API key or external reputation service required.

## Architecture
```mermaid
flowchart TD
 A[Email subject and body] --> B[TF-IDF vectorization]
 B --> C[Logistic Regression]
 A --> D[Rule-based language and URL checks]
 E[Optional sender and attachment names] --> D
 C --> F[Hybrid risk score]
 D --> F
 F --> G[Explain indicators and recommend action]
```

The risk score is a heuristic combination of 55% model estimate and 45% rule score. Thresholds: 0–24 Low, 25–49 Medium, 50–74 High, 75–100 Critical. The estimates and thresholds are illustrative, not calibrated. Rules match phrases, not intent, and can flag benign warnings too.

## Run locally
Use Python 3.11 or 3.12.
```bash
python -m venv .venv
```
Activate on Windows PowerShell: `.venv\Scripts\Activate.ps1` (or use `.venv\Scripts\python.exe` directly).
On macOS/Linux: `source .venv/bin/activate`.
```bash
python -m pip install -r requirements.txt
python -m streamlit run app.py
```
The model trains automatically on startup. No model download is required.

## Evaluate and test
```bash
python train.py
python -m unittest discover -s tests -v
```
`train.py` evaluates a stratified holdout of the included synthetic data. Its scores are only a smoke test, not evidence of real-world detection accuracy.

## Repository structure
```text
PhishSentinel-AI/
├── app.py              # Streamlit interface
├── detector.py         # NLP model and rule-based scoring
├── train.py            # Demo evaluation
├── data/
│   ├── emails.csv      # 48 fictional training snippets
│   └── README.md
├── tests/
│   └── test_detector.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Deployment
Upload the contents of this folder to a GitHub repository. In Streamlit Community Cloud, select the repository and `app.py` as the entry point. No secrets are required. Use redacted or synthetic input on public hosting.

## Limitations and responsible use
- Tiny synthetic dataset: not suitable for operational filtering or claims of real-world accuracy.
- English-oriented text features. No verified SPF/DKIM/DMARC, sender reputation, URL reputation, attachment content inspection or malware sandboxing.
- The app never opens links or executes attachments; it only examines text and filenames. Recommendations do not perform actions on real email accounts.
- A low score does not establish safety. Verify unusual messages through a trusted independent channel.
- On shared hosting, email input is processed on the hosting server. Do not submit confidential messages or secrets.

## Future scope
Train with a licensed representative email corpus, use a separate external test set, calibrate thresholds, and add authenticated header parsing and safe reputation integrations.

## Project credits
Originally conceived for Cyber AI Hackathon 2026. This repository is a new implementation of the project concept. Add your actual team members and their contributions before publishing.
