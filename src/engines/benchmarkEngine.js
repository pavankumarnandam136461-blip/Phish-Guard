import { analyzeEmail } from "./emailEngine.js";
import { analyzeUrl } from "./urlEngine.js";
import {
  computeRocAndAuc,
  DEFAULT_ENSEMBLE_WEIGHTS,
  fitEnsembleModels,
  scoreWithEnsemble
} from "./mlModelEngine.js";

export const LABELED_DATASET = [
  // --- Emails (20: 10 Phishing + 10 Benign) ---
  {
    id: "DS-E01", kind: "Email", label: 1, category: "Credential Theft",
    title: "PayPal account suspension lure",
    input: {
      sender: "PayPal Security <alerts@paypa1-verify-center.xyz>",
      subject: "URGENT: Your account will be suspended within 24 hours",
      body: "Dear Customer, unusual sign-in detected. Verify your account immediately or access will be restricted: http://paypa1-verify-center.xyz/login/confirm",
      rawHeaders: "Authentication-Results: spf=fail dkim=fail dmarc=fail"
    }
  },
  {
    id: "DS-E02", kind: "Email", label: 1, category: "BEC / Wire Fraud",
    title: "CEO gift card & wire request (linkless)",
    input: {
      sender: "CEO Office <director.exec.office@gmail.com>",
      subject: "Confidential transfer needed immediately",
      body: "Are you at your desk? I am in a board meeting and need a discreet wire transfer processed today. Please reply with updated bank details and gift cards confirmation.",
      rawHeaders: "Reply-To: urgent.finance.desk@protonmail.com"
    }
  },
  {
    id: "DS-E03", kind: "Email", label: 1, category: "Malicious Attachment",
    title: "Overdue vendor invoice with .docm macro",
    input: {
      sender: "Accounts Billing <billing@vendor-portal.top>",
      subject: "Final Notice: Overdue Invoice #88412",
      body: "Please review the attached overdue invoice_88412.docm and confirm remittance routing number within 24 hours.",
      rawHeaders: "Authentication-Results: spf=softfail dkim=none dmarc=fail"
    }
  },
  {
    id: "DS-E04", kind: "Email", label: 1, category: "Brand Spoofing",
    title: "Microsoft 365 MFA re-authentication",
    input: {
      sender: "Microsoft IT Helpdesk <support@mircosoft-sso-check.com>",
      subject: "Action Required: Re-authenticate MFA security code",
      body: "Your Office365 session expired. Click below to verify your password and one-time password: https://login.microsoftonline.auth-reset.click/oauth",
      rawHeaders: ""
    }
  },
  {
    id: "DS-E05", kind: "Email", label: 1, category: "KYC Scam",
    title: "HDFC KYC expiry phishing",
    input: {
      sender: "HDFC Alert <hdfc.kyc.update@gmail.com>",
      subject: "URGENT: Account will be locked - Update KYC today",
      body: "Verify your KYC and enter your password and OTP immediately via https://hdfcbank-kyc-portal.ml/verify",
      rawHeaders: ""
    }
  },
  {
    id: "DS-E06", kind: "Email", label: 1, category: "Anchor Mismatch",
    title: "HTML href mismatch credential lure",
    input: {
      sender: "Google Workspace <security@workspace-alerts.icu>",
      subject: "Unauthorized access warning",
      body: 'Review activity at <a href="http://198.51.100.44/google/login">https://accounts.google.com/security</a> within 12 hours.',
      rawHeaders: "Authentication-Results: spf=fail dkim=fail dmarc=fail"
    }
  },
  {
    id: "DS-E07", kind: "Email", label: 1, category: "Evasion / Zero-Width",
    title: "Zero-width obfuscated payroll phishing",
    input: {
      sender: "Payroll Desk <payroll-notify@hr-portal-update.work>",
      subject: "ACTION REQUIRED: Payroll direct deposit change",
      body: "We noticed an un\u200Bauthorized change. Confirm your password and routing number immediately at http://hr-portal-update.work/payroll/verify",
      rawHeaders: "Reply-To: verify@yandex.com\nAuthentication-Results: spf=fail dkim=none dmarc=fail"
    }
  },
  {
    id: "DS-E08", kind: "Email", label: 1, category: "Brand Spoofing",
    title: "Apple ID billing lock warning",
    input: {
      sender: "Apple Support <billing@apple-unlock-verify.cam>",
      subject: "Last Warning: iCloud account will be closed",
      body: "Your Apple ID was locked due to billing issues. Enter your password within 6 hours at https://xn--pple-43d.com/icloud/unlock",
      rawHeaders: "Authentication-Results: spf=softfail dkim=fail dmarc=fail"
    }
  },
  {
    id: "DS-E09", kind: "Email", label: 1, category: "Malicious Attachment",
    title: "Shipping delivery notice with .iso payload",
    input: {
      sender: "DHL Express <delivery-alerts@track-parcel.gq>",
      subject: "Final Notice: Parcel held at customs",
      body: "Open the attached shipment_manifest.iso file immediately to verify your identity and clear the fee.",
      rawHeaders: "Authentication-Results: spf=fail dkim=none dmarc=fail"
    }
  },
  {
    id: "DS-E10", kind: "Email", label: 0, category: "Benign Notification",
    title: "GitHub pull request review notification",
    input: {
      sender: "GitHub <notifications@github.com>",
      subject: "[phishguard] Pull request #14 merged",
      body: "Merged #14 into main. View commit history on https://github.com/college-sec/phishguard/pull/14",
      rawHeaders: "Authentication-Results: spf=pass dkim=pass dmarc=pass"
    }
  },
  {
    id: "DS-E11", kind: "Email", label: 0, category: "Internal Memo",
    title: "Weekly semester lab schedule",
    input: {
      sender: "Prof. Meera Nair <mnair@college.edu>",
      subject: "Cybersecurity Lab Demo Schedule - Friday 10 AM",
      body: "Hi everyone, please bring your project architecture slides and test reports to Lab 302 on Friday morning.",
      rawHeaders: "Authentication-Results: spf=pass dkim=pass dmarc=pass"
    }
  },
  {
    id: "DS-E12", kind: "Email", label: 0, category: "Benign Newsletter",
    title: "Monthly engineering digest",
    input: {
      sender: "Engineering Digest <digest@acm.org>",
      subject: "November Security Engineering Reading List",
      body: "Read this month's peer-reviewed papers on DNS security and static program analysis at https://dl.acm.org/journal/tissec",
      rawHeaders: "Authentication-Results: spf=pass dkim=pass dmarc=pass"
    }
  },
  {
    id: "DS-E13", kind: "Email", label: 0, category: "Benign Account Notice",
    title: "Legitimate Google Cloud billing statement",
    input: {
      sender: "Google Cloud Billing <cloudbilling-noreply@google.com>",
      subject: "Your monthly statement is available",
      body: "Your cloud billing summary for November is ready in the console. Visit https://console.cloud.google.com/billing for details.",
      rawHeaders: "Authentication-Results: spf=pass dkim=pass dmarc=pass"
    }
  },
  {
    id: "DS-E14", kind: "Email", label: 0, category: "Benign Team Email",
    title: "Project presentation rehearsal invite",
    input: {
      sender: "Aarav Sharma <aarav.sharma@college.edu>",
      subject: "Slides review for semester viva",
      body: "Hey team, I uploaded the updated presentation deck to our shared drive. Let us rehearse at 4 PM.",
      rawHeaders: ""
    }
  },
  {
    id: "DS-E15", kind: "Email", label: 0, category: "Borderline Benign",
    title: "Legitimate IT password policy reminder (no link)",
    input: {
      sender: "Campus IT <it-desk@college.edu>",
      subject: "Reminder: Quarterly campus portal password rotation",
      body: "Please remember to update your campus portal password from the official settings menu before the end of the month.",
      rawHeaders: "Authentication-Results: spf=pass dkim=pass dmarc=pass"
    }
  },
  {
    id: "DS-E16", kind: "Email", label: 0, category: "Benign Academic",
    title: "Conference CFP announcement",
    input: {
      sender: "IEEE Security <cfp@ieee.org>",
      subject: "Call for Papers: Applied ML in Cybersecurity 2027",
      body: "We invite submissions covering explainable threat detection, adversarial robustness, and email authentication standards.",
      rawHeaders: "Authentication-Results: spf=pass dkim=pass dmarc=pass"
    }
  },
  {
    id: "DS-E17", kind: "Email", label: 0, category: "Benign DevOps",
    title: "CI build pipeline passed alert",
    input: {
      sender: "GitHub Actions <noreply@github.com>",
      subject: "Build #412 succeeded on branch main",
      body: "All unit tests and Vite production bundling checks passed without warnings. View logs at https://github.com/college-sec/phishguard/actions",
      rawHeaders: "Authentication-Results: spf=pass dkim=pass dmarc=pass"
    }
  },
  {
    id: "DS-E18", kind: "Email", label: 0, category: "Benign Vendor",
    title: "Software release notes",
    input: {
      sender: "Microsoft Learn <news@microsoft.com>",
      subject: "Updated documentation for Entra ID conditional access",
      body: "Explore best practices and sample policies for securing identity workflows at https://learn.microsoft.com/en-us/entra/identity/",
      rawHeaders: "Authentication-Results: spf=pass dkim=pass dmarc=pass"
    }
  },
  {
    id: "DS-E19", kind: "Email", label: 1, category: "Subtle Spearphish",
    title: "Borderline cloud storage share lure (clean headers)",
    input: {
      sender: "Shared Docs <noreply@cloud-docs-share.info>",
      subject: "Action Required: Review shared Q4 salary sheet",
      body: "A confidential document was shared with you. Please sign in to verify your account access within 48 hours at https://cloud-docs-share.info/view/q4",
      rawHeaders: "Authentication-Results: spf=neutral dkim=none dmarc=none"
    }
  },
  {
    id: "DS-E20", kind: "Email", label: 0, category: "Borderline Benign",
    title: "Urgent legitimate hackathon deadline reminder",
    input: {
      sender: "CS Department <events@college.edu>",
      subject: "URGENT Reminder: Final project submission due within 24 hours",
      body: "Please submit your final report PDF and verify your team name before tomorrow noon at https://portal.college.edu/submissions",
      rawHeaders: "Authentication-Results: spf=pass dkim=pass dmarc=pass"
    }
  },

  // --- URLs (20: 10 Phishing + 10 Benign) ---
  { id: "DS-U01", kind: "URL", label: 1, category: "Typosquatting", title: "PayPal typosquat + login path", input: "https://paypa1-security-check.com/login/verify" },
  { id: "DS-U02", kind: "URL", label: 1, category: "IP Literal", title: "Raw IPv4 credential harvester", input: "http://192.0.2.88:8080/microsoft/signin/password" },
  { id: "DS-U03", kind: "URL", label: 1, category: "IDN Homograph", title: "Punycode Apple homograph", input: "https://xn--pple-43d.com/icloud/unlock" },
  { id: "DS-U04", kind: "URL", label: 1, category: "Subdomain Spoof", title: "Deeply nested brand subdomain", input: "http://login.verify.amazon.account-update.xyz/confirm" },
  { id: "DS-U05", kind: "URL", label: 1, category: "High-Risk TLD", title: "Free .tk KYC lure", input: "http://sbi-kyc-portal.tk/otp/validate" },
  { id: "DS-U06", kind: "URL", label: 1, category: "Credential Trick", title: "'@' userinfo redirect trick", input: "https://google.com@evil-redirect-host.top/oauth" },
  { id: "DS-U07", kind: "URL", label: 1, category: "DGA / High Entropy", title: "Randomized DGA phishing host", input: "http://x7q9k2m8v4p1z6n3.xyz/secure/login?token=99a8f1b2" },
  { id: "DS-U08", kind: "URL", label: 1, category: "Shortener Lure", title: "Shortened link with KYC keyword", input: "https://bit.ly/3xVerifyKYCNow" },
  { id: "DS-U09", kind: "URL", label: 1, category: "Typosquatting", title: "Netflix billing scam on .icu", input: "http://netf1ix-billing-update.icu/account/confirm" },
  { id: "DS-U10", kind: "URL", label: 0, category: "Benign Tech", title: "Official GitHub repository", input: "https://github.com/facebook/react" },
  { id: "DS-U11", kind: "URL", label: 0, category: "Benign Docs", title: "MDN Web Docs reference", input: "https://developer.mozilla.org/en-US/docs/Web/Security" },
  { id: "DS-U12", kind: "URL", label: 0, category: "Benign Auth", title: "Official Google Accounts URL", input: "https://accounts.google.com/signin" },
  { id: "DS-U13", kind: "URL", label: 0, category: "Benign Education", title: "MIT OpenCourseWare", input: "https://ocw.mit.edu/courses/electrical-engineering-and-computer-science" },
  { id: "DS-U14", kind: "URL", label: 0, category: "Benign Cloud", title: "Official Microsoft Docs", input: "https://learn.microsoft.com/en-us/entra/identity/" },
  { id: "DS-U15", kind: "URL", label: 0, category: "Benign Banking", title: "Official HDFC portal", input: "https://www.hdfcbank.com/personal/ways-to-bank" },
  { id: "DS-U16", kind: "URL", label: 0, category: "Benign Research", title: "arXiv CS Security papers", input: "https://arxiv.org/list/cs.CR/recent" },
  { id: "DS-U17", kind: "URL", label: 0, category: "Benign Standards", title: "NIST Cybersecurity Framework", input: "https://www.nist.gov/cyberframework" },
  { id: "DS-U18", kind: "URL", label: 0, category: "Benign Campus", title: "Official university portal", input: "https://portal.college.edu/courses/cybersecurity" },
  { id: "DS-U19", kind: "URL", label: 1, category: "Subtle Lure", title: "New domain invoice viewer (HTTPS)", input: "https://secure-invoice-billing.org/account/login?id=4481" },
  { id: "DS-U20", kind: "URL", label: 0, category: "Borderline Benign", title: "Legitimate OAuth verification doc URL", input: "https://auth0.com/docs/secure/tokens/verify-jwt" }
];

function computeBinaryMetrics(scoredItems, threshold) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const s of scoredItems) {
    const predicted = s.score >= threshold ? 1 : 0;
    const actual = s.actual;
    if (predicted === 1 && actual === 1) tp++;
    else if (predicted === 1 && actual === 0) fp++;
    else if (predicted === 0 && actual === 0) tn++;
    else fn++;
  }
  const total = Math.max(1, scoredItems.length);
  const accuracy = (tp + tn) / total;
  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;

  return {
    tp, fp, tn, fn,
    accuracy: Number((accuracy * 100).toFixed(1)),
    precision: Number((precision * 100).toFixed(1)),
    recall: Number((recall * 100).toFixed(1)),
    f1: Number((f1 * 100).toFixed(1)),
    fpr: Number((fpr * 100).toFixed(1))
  };
}

export function evaluateAtThreshold(
  threshold = 55,
  policy = { allowlist: [], blocklist: [] },
  ensembleBundle = null,
  ensembleWeights = DEFAULT_ENSEMBLE_WEIGHTS
) {
  const bundle = ensembleBundle || fitEnsembleModels(LABELED_DATASET, policy);

  const results = LABELED_DATASET.map((sample) => {
    const analysis = sample.kind === "Email"
      ? analyzeEmail(sample.input, policy)
      : analyzeUrl(sample.input, policy);
    const ens = scoreWithEnsemble(sample.kind, sample.input, analysis, bundle, ensembleWeights);
    const predicted = ens.ensembleScore >= threshold ? 1 : 0;
    const actual = sample.label;

    return {
      id: sample.id,
      kind: sample.kind,
      title: sample.title,
      category: sample.category,
      actual,
      predicted,
      score: ens.ensembleScore,
      heuristicScore: ens.models.heuristic.score,
      logisticScore: ens.models.logistic.score,
      nbScore: ens.models.naiveBayes.score,
      consensus: ens.consensus,
      correct: predicted === actual,
      topSignals: analysis.features.filter((f) => f.points > 0).map((f) => f.name).slice(0, 3)
    };
  });

  const ensMetrics = computeBinaryMetrics(results.map((r) => ({ actual: r.actual, score: r.score })), threshold);
  const heurMetrics = computeBinaryMetrics(results.map((r) => ({ actual: r.actual, score: r.heuristicScore })), threshold);
  const logMetrics = computeBinaryMetrics(results.map((r) => ({ actual: r.actual, score: r.logisticScore })), threshold);
  const nbMetrics = computeBinaryMetrics(results.map((r) => ({ actual: r.actual, score: r.nbScore })), threshold);

  const ensRoc = computeRocAndAuc(results.map((r) => ({ actual: r.actual, score: r.score })));
  const heurRoc = computeRocAndAuc(results.map((r) => ({ actual: r.actual, score: r.heuristicScore })));
  const logRoc = computeRocAndAuc(results.map((r) => ({ actual: r.actual, score: r.logisticScore })));
  const nbRoc = computeRocAndAuc(results.map((r) => ({ actual: r.actual, score: r.nbScore })));

  const modelComparison = [
    { key: "ensemble", name: "Hybrid Ensemble (A+B+C)", ...ensMetrics, auc: ensRoc.auc },
    { key: "logistic", name: "Logistic Regression (L2)", ...logMetrics, auc: logRoc.auc },
    { key: "heuristic", name: "Rule Expert (XAI)", ...heurMetrics, auc: heurRoc.auc },
    { key: "naiveBayes", name: "Naive Bayes (NLP)", ...nbMetrics, auc: nbRoc.auc }
  ];

  // Build combined ROC chart dataset aligned on grid points
  const rocComparison = ensRoc.roc.map((pt, idx) => ({
    fprPct: pt.fprPct,
    ensemble: pt.tprPct,
    heuristic: heurRoc.roc[idx]?.tprPct ?? pt.tprPct,
    logistic: logRoc.roc[idx]?.tprPct ?? pt.tprPct,
    naiveBayes: nbRoc.roc[idx]?.tprPct ?? pt.tprPct,
    baseline: pt.fprPct
  }));

  return {
    threshold,
    total: LABELED_DATASET.length,
    ...ensMetrics,
    auc: ensRoc.auc,
    modelComparison,
    rocComparison,
    results
  };
}

export function computeThresholdCurve(policy, ensembleBundle = null, ensembleWeights = DEFAULT_ENSEMBLE_WEIGHTS) {
  const bundle = ensembleBundle || fitEnsembleModels(LABELED_DATASET, policy);
  const thresholds = [25, 35, 42, 50, 55, 62, 70, 78, 85];
  return thresholds.map((t) => {
    const m = evaluateAtThreshold(t, policy, bundle, ensembleWeights);
    return {
      threshold: t,
      precision: m.precision,
      recall: m.recall,
      f1: m.f1,
      accuracy: m.accuracy
    };
  });
}

// Stratified 4-Fold Out-of-Sample Cross-Validation so evaluators see authentic generalization metrics
export function evaluateCrossValidation(
  threshold = 55,
  policy = { allowlist: [], blocklist: [] },
  ensembleWeights = DEFAULT_ENSEMBLE_WEIGHTS,
  folds = 4
) {
  const positives = LABELED_DATASET.filter((s) => s.label === 1);
  const negatives = LABELED_DATASET.filter((s) => s.label === 0);
  const buckets = Array.from({ length: folds }, () => []);
  positives.forEach((s, i) => buckets[i % folds].push(s));
  negatives.forEach((s, i) => buckets[i % folds].push(s));

  const oofScored = [];
  for (let f = 0; f < folds; f++) {
    const valSet = buckets[f];
    const trainSet = buckets.flatMap((b, idx) => (idx === f ? [] : b));
    const foldBundle = fitEnsembleModels(trainSet, policy, { epochs: 50, learningRate: 0.9, l2: 0.04 });

    for (const sample of valSet) {
      const analysis = sample.kind === "Email"
        ? analyzeEmail(sample.input, policy)
        : analyzeUrl(sample.input, policy);
      const ens = scoreWithEnsemble(sample.kind, sample.input, analysis, foldBundle, ensembleWeights);
      oofScored.push({
        id: sample.id,
        fold: f + 1,
        actual: sample.label,
        score: ens.ensembleScore,
        heuristicScore: ens.models.heuristic.score,
        logisticScore: ens.models.logistic.score,
        nbScore: ens.models.naiveBayes.score
      });
    }
  }

  return {
    folds,
    ensemble: { ...computeBinaryMetrics(oofScored, threshold), auc: computeRocAndAuc(oofScored).auc },
    heuristic: {
      ...computeBinaryMetrics(oofScored.map((r) => ({ actual: r.actual, score: r.heuristicScore })), threshold),
      auc: computeRocAndAuc(oofScored.map((r) => ({ actual: r.actual, score: r.heuristicScore }))).auc
    },
    logistic: {
      ...computeBinaryMetrics(oofScored.map((r) => ({ actual: r.actual, score: r.logisticScore })), threshold),
      auc: computeRocAndAuc(oofScored.map((r) => ({ actual: r.actual, score: r.logisticScore }))).auc
    },
    naiveBayes: {
      ...computeBinaryMetrics(oofScored.map((r) => ({ actual: r.actual, score: r.nbScore })), threshold),
      auc: computeRocAndAuc(oofScored.map((r) => ({ actual: r.actual, score: r.nbScore }))).auc
    }
  };
}
