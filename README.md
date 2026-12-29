# PhishGuard — Explainable Multi-Layer Phishing Detection & SOC Dashboard

An advanced **Academic Semester Project** built with React, Vite, Recharts, and Lucide icons. PhishGuard demonstrates explainable phishing detection (XAI), URL lexical & Shannon entropy analysis, SMTP header inspection, live model benchmarking, and SOC case investigation workflows.

## Key Features (Advanced Mode)

1. **Security Operations Overview (`OverviewView`)**
   - Live KPIs computed from the persisted investigation queue
   - 7-day / 14-day detection telemetry chart, queue risk distribution donut, and attack category breakdown

2. **Email & Header Threat Analyzer (`src/engines/emailEngine.js`)**
   - Optional raw SMTP header parser (`From`, `Reply-To`, `Return-Path`, `SPF`, `DKIM`, `DMARC`)
   - Brand & display-name impersonation + free webmail corporate abuse checks
   - NLP social-engineering trigger detection (Urgency/Coercion, Credential/OTP harvesting, Linkless BEC wire lures, risky attachments, zero-width & homoglyph evasion)
   - Automatic URL extraction & HTML anchor `<a href>` mismatch detection
   - **Explainable AI (XAI)** feature contribution bars, highlighted email trigger preview, MITRE ATT&CK mapping, and one-click Demo Presets

3. **URL & Domain Lexical Inspector (`src/engines/urlEngine.js`)**
   - **Shannon Entropy** $H(X) = -\sum p(x)\log_2 p(x)$ for randomized/DGA subdomains
   - **Levenshtein Edit Distance** typosquatting check against protected brands
   - **IDN Punycode (`xn--`)**, raw IPv4/hex hosts, `@` credential redirects, subdomain depth, and high-risk TLDs
   - Color-coded URL Structural Anatomy visualizer + **Batch Scanner** (up to 25 URLs)

4. **Architecture & Model Evaluation Lab (`src/engines/benchmarkEngine.js`)**
   - Interactive 5-stage System Architecture Pipeline diagram
   - **Live 24-Sample Benchmark** (12 emails + 12 URLs) computing real-time **Confusion Matrix (TP, FP, TN, FN)**, Accuracy, Precision, Recall, F1-Score, and FPR
   - Interactive Classification Threshold Slider ($\tau = 25..85$) with a live Precision/Recall/F1 tradeoff curve
   - Enterprise Allowlist / Blocklist policy overrides

5. **Investigation Casefiles & Reports**
   - LocalStorage-persisted investigation queue with search, filters, editable dispositions, analyst notes, and audit trail
   - Printable Security & Academic Evaluation Report (`Print / Save PDF`) plus CSV & JSON exports

6. **Presentation Mode & Slides Deck**
   - **Projector Mode** toggle in the top bar for larger classroom-friendly typography
   - Built-in **6-Slide Presentation Deck + Viva Q&A Bank** with one-click live demo jumps

## Run Locally

```bash
npm install
npm run dev
```

Open the local URL printed by Vite (typically `http://localhost:5173`).

To build for production:

```bash
npm run build
npm run preview
```

## Safety & Scope Note

All email and URL analyses run locally in a zero-network static sandbox. PhishGuard never fetches submitted URLs, resolves live DNS, or transmits data to external servers.
