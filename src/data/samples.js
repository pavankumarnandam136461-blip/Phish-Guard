export const INITIAL_POLICY = {
  allowlist: ["college.edu", "github.com", "google.com", "microsoft.com", "acm.org"],
  blocklist: ["paypa1-verify-center.xyz", "evil-redirect-host.top", "payroll-secure-check.example"]
};

export const INITIAL_CASES = [
  {
    id: "INV-1042",
    type: "Email",
    subject: "Urgent: verify your payroll account",
    indicator: "hr-alerts@payroll-secure-check.example",
    severity: "Critical",
    status: "Open",
    analyst: "A. Sharma",
    date: "2026-12-15",
    score: 96,
    confidence: 94,
    threatCategory: "Credential Theft",
    mitre: "T1566.002 · Spearphishing Link",
    summary: "Spoofed HR payroll update with 24-hour suspension threat, failed DMARC header, and credential harvesting URL.",
    indicators: [
      "Header Auth & Routing Integrity: SPF=fail · DMARC=fail · Reply-To mismatch",
      "Urgency & Fear Coercion Triggers: within 24 hours, account will be suspended",
      "Embedded Links & Anchor Mismatches: 1 URL extracted (risk 89/100)"
    ],
    notes: [
      { time: "2026-12-15 09:42", author: "A. Sharma", text: "Quarantined across 14 employee mailboxes; awaiting gateway block confirmation." }
    ],
    auditLog: [
      { time: "2026-12-15 09:30", event: "Case auto-created from Email Analyzer (Score 96/100)" },
      { time: "2026-12-15 09:42", event: "Assigned to A. Sharma · Priority set to Critical" }
    ]
  },
  {
    id: "INV-1041",
    type: "URL",
    subject: "Typosquatted SSO portal review",
    indicator: "https://login.mircosoft-sso-check.xyz/oauth/verify",
    severity: "High",
    status: "Reviewing",
    analyst: "R. Patel",
    date: "2026-12-15",
    score: 88,
    confidence: 91,
    threatCategory: "Brand Spoofing",
    mitre: "T1656 · Impersonation",
    summary: "Lookalike domain mimicking Microsoft SSO ('mircosoft') hosted on high-abuse .xyz TLD with credential path tokens.",
    indicators: [
      "Brand Spoofing & IDN Homograph: Typosquatting 'microsoft' (edit distance 2)",
      "TLD Reputation & Link Shorteners: High-abuse TLD '.xyz'",
      "Credential & Action Lure Keywords: login, sso, oauth, verify"
    ],
    notes: [
      { time: "2026-12-15 11:10", author: "R. Patel", text: "Levenshtein distance flagged against microsoft.com; submitted to proxy blocklist." }
    ],
    auditLog: [
      { time: "2026-12-15 10:55", event: "URL flagged by lexical inspection engine (Score 88/100)" },
      { time: "2026-12-15 11:10", event: "Status updated from Open to Reviewing" }
    ]
  },
  {
    id: "INV-1040",
    type: "Email",
    subject: "Final Notice: Updated vendor invoice #88412",
    indicator: "billing@vendor-portal.top",
    severity: "High",
    status: "Escalated",
    analyst: "A. Sharma",
    date: "2026-12-14",
    score: 79,
    confidence: 86,
    threatCategory: "Malicious Attachment",
    mitre: "T1566.001 · Spearphishing Attachment",
    summary: "Overdue invoice pretext referencing macro-enabled Word attachment (invoice_88412.docm) and wire routing change.",
    indicators: [
      "Business Email Compromise (BEC) Lures: overdue invoice, routing number",
      "Risky Attachments & Text Obfuscation: Risky file reference: invoice_88412.docm"
    ],
    notes: [
      { time: "2026-12-14 16:20", author: "A. Sharma", text: "Escalated to Finance Security Lead; verified vendor confirmed invoice is fraudulent." }
    ],
    auditLog: [
      { time: "2026-12-14 15:40", event: "Case created (Score 79/100)" },
      { time: "2026-12-14 16:20", event: "Status changed to Escalated" }
    ]
  },
  {
    id: "INV-1039",
    type: "URL",
    subject: "Punycode IDN homograph check",
    indicator: "https://xn--pple-43d.com/icloud/unlock",
    severity: "High",
    status: "Closed",
    analyst: "M. Das",
    date: "2026-12-13",
    score: 84,
    confidence: 90,
    threatCategory: "Brand Spoofing",
    mitre: "T1656 · Impersonation",
    summary: "Internationalized Domain Name (IDN) Punycode prefix xn-- masquerading as Apple iCloud unlock portal.",
    indicators: [
      "Brand Spoofing & IDN Homograph: Punycode/non-ASCII IDN detected",
      "Credential & Action Lure Keywords: unlock"
    ],
    notes: [
      { time: "2026-12-13 14:05", author: "M. Das", text: "Blocked at DNS sinkhole and closed." }
    ],
    auditLog: [
      { time: "2026-12-13 13:15", event: "Case created (Score 84/100)" },
      { time: "2026-12-13 14:05", event: "Case closed after DNS sinkhole rule applied" }
    ]
  },
  {
    id: "INV-1038",
    type: "Email",
    subject: "Cybersecurity Lab Demo Schedule - Friday",
    indicator: "mnair@college.edu",
    severity: "Low",
    status: "Closed",
    analyst: "R. Patel",
    date: "2026-12-12",
    score: 8,
    confidence: 88,
    threatCategory: "Benign Communication",
    mitre: "None",
    summary: "Verified faculty schedule announcement passing SPF/DKIM/DMARC from allowlisted campus domain.",
    indicators: ["Workspace Allowlist Rule: Sender domain college.edu is allowlisted"],
    notes: [],
    auditLog: [{ time: "2026-12-12 08:40", event: "Verified benign & closed automatically" }]
  },
  {
    id: "INV-1037",
    type: "URL",
    subject: "Shortened link review in SMS alert",
    indicator: "https://bit.ly/3xKy9Verify",
    severity: "Medium",
    status: "Reviewing",
    analyst: "M. Das",
    date: "2026-12-11",
    score: 52,
    confidence: 76,
    threatCategory: "Suspicious Redirect",
    mitre: "T1566.002 · Spearphishing Link",
    summary: "Obfuscated URL shortener paired with credential verification token.",
    indicators: [
      "TLD Reputation & Link Shorteners: URL shortener (bit.ly)",
      "Credential & Action Lure Keywords: verify"
    ],
    notes: [],
    auditLog: [{ time: "2026-12-11 17:12", event: "Case created (Score 52/100)" }]
  }
];

export const TREND_7D = [
  { day: "Mon", scanned: 180, phishing: 28, suspicious: 34 },
  { day: "Tue", scanned: 220, phishing: 42, suspicious: 39 },
  { day: "Wed", scanned: 195, phishing: 31, suspicious: 29 },
  { day: "Thu", scanned: 260, phishing: 56, suspicious: 48 },
  { day: "Fri", scanned: 230, phishing: 39, suspicious: 41 },
  { day: "Sat", scanned: 145, phishing: 22, suspicious: 25 },
  { day: "Sun", scanned: 205, phishing: 47, suspicious: 36 }
];

export const TREND_14D = [
  { day: "D-13", scanned: 160, phishing: 21, suspicious: 28 },
  { day: "D-12", scanned: 175, phishing: 26, suspicious: 30 },
  { day: "D-11", scanned: 190, phishing: 33, suspicious: 32 },
  { day: "D-10", scanned: 210, phishing: 38, suspicious: 35 },
  { day: "D-9", scanned: 202, phishing: 29, suspicious: 31 },
  { day: "D-8", scanned: 165, phishing: 24, suspicious: 22 },
  { day: "D-7", scanned: 188, phishing: 30, suspicious: 27 },
  ...TREND_7D
];

export const EMAIL_PRESETS = [
  {
    id: "paypal_spear",
    label: "Credential Harvest (Spoofed)",
    badge: "Critical",
    sender: "PayPal Security <alerts@paypa1-verify-center.xyz>",
    subject: "URGENT: Your account will be suspended within 24 hours",
    rawHeaders: `From: "PayPal Security" <alerts@paypa1-verify-center.xyz>
Reply-To: harvest-desk@protonmail.com
Return-Path: <bounce@mailer-982.xyz>
Authentication-Results: mx.phishguard.local; spf=fail; dkim=fail; dmarc=fail`,
    body: `Dear Customer,

We detected an unusual sign-in attempt on your account. Your account will be suspended within 24 hours unless you verify your identity immediately.

Please click here to verify your password and security code:
<a href="http://paypa1-verify-center.xyz/login/confirm?token=884a91f0">https://www.paypal.com/security/verify</a>

Failure to act now will result in permanent restriction.
Security Compliance Team`
  },
  {
    id: "bec_wire",
    label: "BEC / CEO Wire Fraud (Linkless)",
    badge: "High",
    sender: "Director Office <exec.director.office@gmail.com>",
    subject: "Confidential wire transfer needed immediately",
    rawHeaders: `From: "Director Office" <exec.director.office@gmail.com>
Reply-To: finance.urgent.desk@yandex.com
Authentication-Results: spf=pass; dkim=pass; dmarc=none`,
    body: `Hi,

Are you available right now? I am stuck in a confidential acquisition meeting and cannot take calls. I need an urgent wire transfer processed before 4 PM today.

Please keep this discreet and reply with the updated bank details and routing number so I can send the overdue invoice_q4.docm for remittance.

Sent from mobile`
  },
  {
    id: "bank_kyc",
    label: "Bank KYC Scam",
    badge: "Critical",
    sender: "HDFC Alert <hdfc.kyc.alerts@gmail.com>",
    subject: "FINAL NOTICE: Account will be locked - Update KYC",
    rawHeaders: `From: "HDFC Alert" <hdfc.kyc.alerts@gmail.com>
Authentication-Results: spf=softfail; dkim=none; dmarc=fail`,
    body: `Dear Account Holder,

Your KYC verification has expired. Your banking access will be deactivated within 12 hours.
Enter your password and OTP immediately at http://198.51.100.24:8080/hdfc/kyc/verify to unlock your account.`
  },
  {
    id: "legit_github",
    label: "Legitimate Security Alert",
    badge: "Safe",
    sender: "GitHub <notifications@github.com>",
    subject: "[phishguard-dashboard] Dependabot security alert resolved",
    rawHeaders: `From: "GitHub" <notifications@github.com>
Reply-To: noreply@github.com
Authentication-Results: mx.phishguard.local; spf=pass; dkim=pass; dmarc=pass`,
    body: `Hello,

Pull request #24 in college-sec/phishguard-dashboard was merged into main.
You can review the build logs at https://github.com/college-sec/phishguard-dashboard/actions

Thanks,
The GitHub Team`
  }
];

export const URL_PRESETS = [
  { label: "Typosquatted PayPal", url: "https://paypa1-security-check.xyz/login/verify", tag: "Critical" },
  { label: "IDN Punycode Homograph", url: "https://xn--pple-43d.com/icloud/unlock", tag: "High" },
  { label: "Raw IP + Port Harvester", url: "http://198.51.100.44:8080/microsoft/signin/password", tag: "Critical" },
  { label: "Shortened Redirect Lure", url: "https://bit.ly/3xVerifyKYCNow", tag: "Medium" },
  { label: "Legitimate Campus Portal", url: "https://portal.college.edu/courses/cybersecurity", tag: "Safe" }
];

export const PRESENTATION_SLIDES = [
  {
    step: 1,
    title: "Problem Statement & Threat Landscape",
    subtitle: "Why rule-only mail filters miss modern social engineering",
    points: [
      "90%+ of enterprise breaches start with phishing—modern attacks combine lookalike domains, failed DMARC spoofing, HTML anchor mismatches, and linkless BEC.",
      "Black-box scores fail SOC analysts: defenders need Explainable AI (XAI) feature attribution showing *why* an email or URL was flagged.",
      "PhishGuard bridges multi-layer static detection with live triage, MITRE ATT&CK mapping, and reproducible evaluation metrics."
    ],
    vivaTip: "Mention that static multi-feature analysis avoids detonating live malware or leaking sensitive links to untrusted third parties.",
    demoTarget: { page: "Overview", label: "Show Security Overview" }
  },
  {
    step: 2,
    title: "System Architecture & Detection Pipeline",
    subtitle: "Modular 5-stage client-side security operations pipeline",
    points: [
      "Stage 1 — Ingestion: Structured/raw email headers (SPF/DKIM/DMARC, Reply-To) and single or batch URLs.",
      "Stage 2 — Feature Extraction: NLP psychological triggers, HTML anchor spoofing, URL lexical anatomy, Shannon Entropy, and Levenshtein edit distance.",
      "Stage 3 — Weighted Scoring & Policy Engine: Transparent 0–100 risk aggregation with workspace Allowlist/Blocklist overrides.",
      "Stage 4 — XAI & MITRE Mapping: Per-feature point attribution + ATT&CK technique tagging (T1566.001, T1566.002, T1656).",
      "Stage 5 — SOC Case Workflow: Persistent investigation records, audit timeline, analyst notes, and printable reports."
    ],
    vivaTip: "Walk evaluators through the interactive pipeline diagram inside the Architecture & Model Lab tab.",
    demoTarget: { page: "Architecture & Model Lab", label: "Open Architecture Lab" }
  },
  {
    step: 3,
    title: "Email & NLP Header Analysis Engine",
    subtitle: "Inspecting authentication, deception, and embedded payloads",
    points: [
      "Header Parser extracts SPF, DKIM, DMARC verdicts and flags Reply-To / Return-Path mismatches.",
      "Identity Checker catches corporate role impersonation sent via consumer webmail (e.g., 'HDFC Alert <...@gmail.com>').",
      "NLP Lexicon scores Urgency/Coercion, Credential/OTP harvesting, BEC wire lures, and risky attachments (.docm, .iso, .exe).",
      "Embedded URLs and HTML <a href> label mismatches are automatically extracted and scored by the URL Engine."
    ],
    vivaTip: "Click 'Credential Harvest (Spoofed)' preset in Email Analyzer to demonstrate live highlighted triggers and feature weights!",
    demoTarget: { page: "Email Analyzer", presetId: "paypal_spear", label: "Demo Spoofed Email Attack" }
  },
  {
    step: 4,
    title: "URL Lexical, Entropy & Homograph Engine",
    subtitle: "Mathematical & structural URL inspection without visiting the target",
    points: [
      "Shannon Entropy H(X) = -Σ p(x)log₂p(x) detects randomized DGA domains and high-entropy credential tokens.",
      "Levenshtein Edit Distance compares second-level domains against protected brands (e.g., paypa1 vs paypal -> distance 1).",
      "IDN Punycode (xn--), raw IP literals, '@' userinfo redirects, subdomain depth, and high-abuse TLDs are scored independently.",
      "Color-coded URL Anatomy visualizer decomposes Scheme, Subdomain, Registrable Domain, TLD, and Path."
    ],
    vivaTip: "Explain Shannon Entropy formula on the whiteboard and show the live Punycode or Typosquatting URL preset.",
    demoTarget: { page: "URL & Domain Analysis", urlPreset: "https://paypa1-security-check.xyz/login/verify", label: "Demo Typosquatting URL" }
  },
  {
    step: 5,
    title: "Hybrid 3-Model Ensemble, ROC-AUC & 4-Fold CV",
    subtitle: "Combining Rule Expert, L2 Logistic Regression & Multinomial Naive Bayes",
    points: [
      "Unified 10D normalized feature vector powers live in-browser L2-regularized Logistic Regression (gradient descent loss curve & learned weights).",
      "Laplace-smoothed Multinomial Naive Bayes generates SHAP-style positive/negative log-odds token attributions.",
      "40-sample labeled benchmark suite evaluates ROC-AUC curves, Confusion Matrix, and honest 4-Fold Out-of-Sample Cross-Validation.",
      "Interactive weight sliders and risk threshold τ (25–85) let evaluators optimize Precision vs. Recall in real time."
    ],
    vivaTip: "Switch to 'Live Trainer' inside ML Model Lab and drag the Learning Rate or L2 slider to show live loss convergence!",
    demoTarget: { page: "Architecture & Model Lab", label: "Open ML Model Lab" }
  },
  {
    step: 6,
    title: "SOC Investigation Workflow, Reporting & Future Scope",
    subtitle: "From triage to audit-ready reports and production roadmap",
    points: [
      "Every scan automatically generates a persisted investigation case with status transitions, analyst notes, and audit logs.",
      "Printable Security Reports & CSV/JSON exports support compliance and academic documentation.",
      "Future Scope: FastAPI + PostgreSQL persistence, isolated headless browser URL detonation, WHOIS/TLS live checks, and transformer-based NLP classifier."
    ],
    vivaTip: "Show a persisted case modal with its audit trail and open Reports -> Print/Save PDF.",
    demoTarget: { page: "Investigation History", label: "Open Investigation Queue" }
  }
];

export const VIVA_QA = [
  {
    q: "Why did you choose explainable weighted features instead of only a black-box ML score?",
    a: "In a Security Operations Center (SOC), analysts cannot act on an unexplained '87% malicious' label. Feature attribution shows exact evidence—such as failed DMARC, edit-distance typosquatting, or HTML anchor mismatch—making triage fast and auditable."
  },
  {
    q: "How does your system detect lookalike domains like paypa1.com?",
    a: "We extract the registrable domain and compute the Levenshtein Edit Distance against a protected brand list, combined with Punycode (xn--) detection for IDN homograph attacks and brand-in-subdomain checks."
  },
  {
    q: "What is Shannon Entropy used for in URL analysis?",
    a: "Shannon Entropy H(X) = -Σ p(x)log₂p(x) measures character randomness. Legitimate domains usually have predictable English syllables (lower entropy), whereas Domain Generation Algorithms (DGAs) and obfuscated tracking paths exhibit elevated entropy."
  },
  {
    q: "Is it safe to analyze malicious URLs inside this dashboard?",
    a: "Yes. All lexical, structural, and NLP checks run purely on the submitted string without issuing HTTP requests, DNS lookups, or loading remote scripts—preventing SSRF or accidental drive-by execution."
  },
  {
    q: "How does your hybrid ensemble combine multiple ML models in the browser?",
    a: "We extract a shared 10-dimensional feature vector for L2-regularized Logistic Regression (trained via batch gradient descent) and tokenize text for a Laplace-smoothed Multinomial Naive Bayes model. Their probabilities are blended with the deterministic Rule Expert using live adjustable weights, and evaluated with ROC-AUC and 4-fold out-of-sample cross-validation."
  }
];
