import { analyzeUrl, levenshtein } from "./urlEngine.js";

const FREE_WEBMAIL_DOMAINS = new Set([
  "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "protonmail.com", "aol.com", "mail.com", "yandex.com"
]);

const BRAND_SENDERS = [
  { name: "paypal", official: ["paypal.com"] },
  { name: "microsoft", official: ["microsoft.com", "office.com", "microsoftonline.com"] },
  { name: "google", official: ["google.com", "accounts.google.com"] },
  { name: "apple", official: ["apple.com", "icloud.com"] },
  { name: "amazon", official: ["amazon.com", "amazon.in"] },
  { name: "hdfc", official: ["hdfcbank.com"] },
  { name: "sbi", official: ["sbi.co.in", "onlinesbi.sbi"] },
  { name: "hr", official: [] },
  { name: "payroll", official: [] },
  { name: "helpdesk", official: [] },
  { name: "support", official: [] },
  { name: "ceo", official: [] },
  { name: "cfo", official: [] },
  { name: "director", official: [] },
  { name: "executive", official: [] },
  { name: "finance", official: [] }
];

const URGENCY_PATTERNS = [
  /within\s+\d+\s*(hours?|hrs?|minutes?|days?)/gi,
  /\b(urgent|immediately|act now|final notice|last warning|action required|time[- ]sensitive)\b/gi,
  /\b(account\s+(?:will be\s+)?(?:suspended|locked|terminated|deactivated|closed|restricted))\b/gi,
  /\b(unusual\s+(?:sign-?in|activity|login)|unauthorized\s+access)\b/gi
];

const CREDENTIAL_PATTERNS = [
  /\b(verify|confirm|validate|update|re-?authenticate|unlock)\s+(?:your\s+)?(?:account|identity|password|credentials|kyc|pan|ssn|login)\b/gi,
  /\b(enter\s+your\s+(?:password|otp|pin|passcode)|reset\s+your\s+password|click\s+(?:here|below)\s+to\s+(?:verify|login|sign\s*in))\b/gi,
  /\b(mfa|2fa|one[- ]time\s+password|security\s+code)\b/gi
];

const FINANCIAL_BEC_PATTERNS = [
  /\b(wire\s+transfer|bank\s+details|routing\s+number|iban|swift\s+code|updated\s+payment)\b/gi,
  /\b(overdue\s+invoice|remittance|gift\s+cards?|payroll\s+(?:update|change|direct\s+deposit))\b/gi,
  /\b(ceo|cfo|executive\s+request|confidential\s+transfer|discreet)\b/gi
];

const ATTACHMENT_REGEX = /\b[\w.-]+\.(exe|scr|bat|cmd|js|vbs|ps1|iso|img|html|htm|docm|xlsm|pptm|zip|rar|7z)\b/gi;

export function parseRawHeaders(rawHeaders = "") {
  const text = (rawHeaders || "").trim();
  if (!text) return null;

  const getHeader = (name) => {
    const match = text.match(new RegExp(`^${name}:\\s*(.+)$`, "im"));
    return match ? match[1].trim() : "";
  };

  const fromHeader = getHeader("From");
  const replyTo = getHeader("Reply-To");
  const returnPath = getHeader("Return-Path");
  const authResults = getHeader("Authentication-Results") || text;

  const extractEmail = (val) => {
    const m = val.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
    return m ? m[0].toLowerCase() : "";
  };

  const spfMatch = authResults.match(/spf=(pass|fail|softfail|neutral|none)/i);
  const dkimMatch = authResults.match(/dkim=(pass|fail|none)/i);
  const dmarcMatch = authResults.match(/dmarc=(pass|fail|none)/i);

  return {
    fromHeader,
    fromEmail: extractEmail(fromHeader),
    replyTo,
    replyToEmail: extractEmail(replyTo),
    returnPath,
    returnPathEmail: extractEmail(returnPath),
    spf: spfMatch ? spfMatch[1].toLowerCase() : "not present",
    dkim: dkimMatch ? dkimMatch[1].toLowerCase() : "not present",
    dmarc: dmarcMatch ? dmarcMatch[1].toLowerCase() : "not present"
  };
}

function extractUrlsFromText(text) {
  const found = new Set();
  const urlRegex = /https?:\/\/[^\s<>"')\]]+/gi;
  const matches = text.match(urlRegex) || [];
  for (const m of matches) {
    found.add(m.replace(/[.,;!?]+$/, ""));
  }
  // Check HTML anchor mismatches: <a href="http://evil.com">https://paypal.com</a>
  const anchorMismatches = [];
  const htmlAnchorRegex = /<a\s+[^>]*href=["']([^"']+)["'][^>]*>(.*?)<\/a>/gi;
  let m;
  while ((m = htmlAnchorRegex.exec(text)) !== null) {
    const href = m[1].trim();
    const label = m[2].replace(/<[^>]+>/g, "").trim();
    found.add(href);
    if (/https?:\/\/|[a-z0-9.-]+\.(com|org|net|in|co)/i.test(label)) {
      try {
        const hrefHost = new URL(href).hostname.toLowerCase();
        const labelHostMatch = label.match(/([a-z0-9.-]+\.[a-z]{2,})/i);
        if (labelHostMatch && !hrefHost.endsWith(labelHostMatch[1].toLowerCase())) {
          anchorMismatches.push({ displayed: labelHostMatch[1], actual: hrefHost });
        }
      } catch {
        // ignore invalid anchor url
      }
    }
  }
  return { urls: Array.from(found), anchorMismatches };
}

function collectPatternMatches(text, patterns) {
  const hits = new Set();
  for (const rx of patterns) {
    const cloned = new RegExp(rx.source, rx.flags);
    let m;
    while ((m = cloned.exec(text)) !== null) {
      hits.add(m[0].trim());
    }
  }
  return Array.from(hits);
}

export function analyzeEmail(input, policy = { allowlist: [], blocklist: [] }) {
  const senderRaw = (input.sender || "").trim();
  const subject = (input.subject || "").trim();
  const body = (input.body || "").trim();
  const rawHeaders = (input.rawHeaders || "").trim();

  const headerInfo = parseRawHeaders(rawHeaders);
  const effectiveSender = (
    senderRaw.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/)?.[0] ||
    headerInfo?.fromEmail ||
    senderRaw
  ).toLowerCase();
  const senderDomain = effectiveSender.includes("@") ? effectiveSender.split("@")[1] : "";
  const senderLocal = effectiveSender.includes("@") ? effectiveSender.split("@")[0] : effectiveSender;
  const displayName = senderRaw.includes("<")
    ? senderRaw.split("<")[0].replace(/["']/g, "").trim()
    : headerInfo?.fromHeader?.includes("<")
      ? headerInfo.fromHeader.split("<")[0].replace(/["']/g, "").trim()
      : "";

  const allowlist = (policy?.allowlist || []).map((d) => d.toLowerCase().trim()).filter(Boolean);
  const blocklist = (policy?.blocklist || []).map((d) => d.toLowerCase().trim()).filter(Boolean);
  const senderAllowlisted = senderDomain && allowlist.some((d) => senderDomain === d || senderDomain.endsWith(`.${d}`));
  const senderBlocklisted = senderDomain && blocklist.some((d) => senderDomain === d || senderDomain.endsWith(`.${d}`));

  const combinedText = `${subject}\n${body}`;
  const features = [];

  // 1. Header authentication & Reply-To mismatch
  let authPoints = 0;
  const authEvidence = [];
  if (headerInfo) {
    if (["fail", "softfail"].includes(headerInfo.spf)) {
      authPoints += 16;
      authEvidence.push(`SPF=${headerInfo.spf}`);
    }
    if (headerInfo.dkim === "fail") {
      authPoints += 16;
      authEvidence.push("DKIM=fail");
    }
    if (headerInfo.dmarc === "fail") {
      authPoints += 18;
      authEvidence.push("DMARC=fail");
    }
    if (headerInfo.replyToEmail && senderDomain) {
      const replyDomain = headerInfo.replyToEmail.split("@")[1];
      if (replyDomain && replyDomain !== senderDomain) {
        authPoints += 20;
        authEvidence.push(`Reply-To mismatch (${replyDomain} != ${senderDomain})`);
      }
    }
    if (headerInfo.returnPathEmail && senderDomain) {
      const rpDomain = headerInfo.returnPathEmail.split("@")[1];
      if (rpDomain && rpDomain !== senderDomain && !rpDomain.endsWith(`.${senderDomain}`)) {
        authPoints += 10;
        authEvidence.push(`Return-Path domain differs (${rpDomain})`);
      }
    }
  }
  features.push({
    id: "headers",
    name: "Header Auth & Routing Integrity",
    category: "Authentication",
    weight: 30,
    points: Math.min(30, authPoints),
    triggered: authPoints > 0,
    evidence: authEvidence.join(" · ") || (headerInfo ? "SPF/DKIM/DMARC checked — no failures" : "No raw headers supplied"),
    detail: "Inspects SPF, DKIM, DMARC verdicts and Reply-To / Return-Path domain alignment."
  });

  // 2. Sender spoofing, display name impersonation & lookalike domain
  let spoofPoints = 0;
  const spoofEvidence = [];
  const lowerIdentity = `${displayName} ${senderLocal} ${subject}`.toLowerCase();

  for (const b of BRAND_SENDERS) {
    const mentionsBrand = lowerIdentity.includes(b.name);
    const isOfficial = b.official.some((d) => senderDomain === d || senderDomain.endsWith(`.${d}`));
    if (mentionsBrand && senderDomain && !isOfficial) {
      if (b.official.length > 0) {
        spoofPoints += 24;
        spoofEvidence.push(`Impersonates '${b.name}' from '${senderDomain}'`);
        break;
      } else if (FREE_WEBMAIL_DOMAINS.has(senderDomain)) {
        spoofPoints += 18;
        spoofEvidence.push(`Claims corporate role ('${b.name}') via free webmail (${senderDomain})`);
        break;
      }
    }
  }

  if (senderDomain && !spoofEvidence.length) {
    const sld = senderDomain.split(".")[0];
    for (const b of BRAND_SENDERS.filter((x) => x.official.length > 0)) {
      const isOfficial = b.official.some((d) => senderDomain === d || senderDomain.endsWith(`.${d}`));
      if (!isOfficial && sld.length >= 4 && b.name.length >= 4) {
        const dist = levenshtein(sld, b.name);
        if (dist > 0 && dist <= 1) {
          spoofPoints += 24;
          spoofEvidence.push(`Lookalike sender domain '${senderDomain}' (1 edit from ${b.name})`);
          break;
        }
      }
    }
  }

  if (/support|admin|security|billing|verify|noreply-secure/i.test(senderLocal) && FREE_WEBMAIL_DOMAINS.has(senderDomain)) {
    spoofPoints += 14;
    spoofEvidence.push(`Service alias '${senderLocal}@' hosted on consumer webmail`);
  }

  features.push({
    id: "sender_spoof",
    name: "Sender & Brand Impersonation",
    category: "Identity",
    weight: 28,
    points: Math.min(28, spoofPoints),
    triggered: spoofPoints > 0,
    evidence: spoofEvidence.join(" · ") || `Sender domain '${senderDomain || "unknown"}' aligned`,
    detail: "Detects display-name spoofing, lookalike domains via edit distance, and corporate roles sent from free webmail."
  });

  // 3. Urgency & Coercion NLP
  const urgencyHits = collectPatternMatches(combinedText, URGENCY_PATTERNS);
  const urgencyPts = Math.min(22, urgencyHits.length * 9);
  features.push({
    id: "urgency",
    name: "Urgency & Fear Coercion Triggers",
    category: "NLP / Social Eng.",
    weight: 22,
    points: urgencyPts,
    triggered: urgencyPts > 0,
    evidence: urgencyHits.length ? urgencyHits.slice(0, 4).join(", ") : "No coercive urgency phrases",
    detail: "Identifies artificial deadlines, suspension threats, and panic-inducing phrasing."
  });

  // 4. Credential / KYC Harvesting
  const credHits = collectPatternMatches(combinedText, CREDENTIAL_PATTERNS);
  const credPts = Math.min(24, credHits.length * 10);
  features.push({
    id: "credential_lure",
    name: "Credential & MFA Harvesting Intent",
    category: "NLP / Intent",
    weight: 24,
    points: credPts,
    triggered: credPts > 0,
    evidence: credHits.length ? credHits.slice(0, 4).join(", ") : "No credential solicitation detected",
    detail: "Detects requests to verify passwords, OTPs, KYC details, or re-authenticate accounts."
  });

  // 5. Financial / BEC Fraud Lures
  const becHits = collectPatternMatches(combinedText, FINANCIAL_BEC_PATTERNS);
  const becPts = Math.min(24, becHits.length * 10);
  features.push({
    id: "bec_financial",
    name: "Business Email Compromise (BEC) Lures",
    category: "Financial Fraud",
    weight: 24,
    points: becPts,
    triggered: becPts > 0,
    evidence: becHits.length ? becHits.slice(0, 4).join(", ") : "No wire/invoice manipulation cues",
    detail: "Catches linkless social engineering such as CEO gift-card scams, payroll redirects, and invoice fraud."
  });

  // 6. Embedded URLs & Anchor Spoofing
  const { urls, anchorMismatches } = extractUrlsFromText(body);
  const urlAnalyses = urls.slice(0, 8).map((u) => analyzeUrl(u, policy));
  const maxUrlScore = urlAnalyses.length ? Math.max(...urlAnalyses.map((u) => u.score)) : 0;
  const urlPts = Math.min(
    28,
    (maxUrlScore >= 70 ? 22 : maxUrlScore >= 42 ? 12 : 0) + (anchorMismatches.length > 0 ? 18 : 0)
  );
  features.push({
    id: "embedded_urls",
    name: "Embedded Links & Anchor Mismatches",
    category: "Payload",
    weight: 28,
    points: urlPts,
    triggered: urlPts > 0,
    evidence: [
      urls.length ? `${urls.length} URL(s) extracted (max risk ${maxUrlScore}/100)` : "No URLs found",
      anchorMismatches.length ? `Deceptive anchor text (${anchorMismatches[0].displayed} -> ${anchorMismatches[0].actual})` : null
    ].filter(Boolean).join(" · "),
    detail: "Extracts embedded URLs, delegates them to the URL Lexical Engine, and detects mismatched HTML anchor labels."
  });

  // 7. Attachments & Text Obfuscation
  const attachmentMatches = Array.from(new Set((combinedText.match(ATTACHMENT_REGEX) || []).map((x) => x.toLowerCase())));
  const hasZeroWidth = /[\u200B-\u200D\uFEFF]/.test(combinedText);
  const hasCyrillicMix = /[аеорсухАЕОРСУХ]/.test(combinedText) && /[a-zA-Z]/.test(combinedText);
  const capsWords = (subject.match(/\b[A-Z]{4,}\b/g) || []).length;
  const evasionPts = Math.min(
    20,
    (attachmentMatches.length ? 16 : 0) + (hasZeroWidth ? 12 : 0) + (hasCyrillicMix ? 14 : 0) + (capsWords >= 2 ? 6 : 0)
  );
  features.push({
    id: "evasion_attachments",
    name: "Risky Attachments & Text Obfuscation",
    category: "Evasion",
    weight: 20,
    points: evasionPts,
    triggered: evasionPts > 0,
    evidence: [
      attachmentMatches.length && `Risky file reference: ${attachmentMatches.join(", ")}`,
      hasZeroWidth && "Zero-width obfuscation characters",
      hasCyrillicMix && "Mixed Latin/Cyrillic homoglyphs",
      capsWords >= 2 && "Excessive uppercase emphasis"
    ].filter(Boolean).join(" · ") || "No obfuscation or dangerous file extensions",
    detail: "Flags executable/macro/HTML attachments and filter-evasion tricks such as zero-width characters or homoglyphs."
  });

  let rawScore = features.reduce((sum, f) => sum + f.points, 0);
  if (senderBlocklisted) {
    rawScore = Math.max(rawScore, 96);
    features.push({
      id: "policy_block",
      name: "Workspace Blocklist Rule",
      category: "Policy",
      weight: 96,
      points: 96,
      triggered: true,
      evidence: `Sender domain ${senderDomain} is on workspace blocklist`,
      detail: "Blocked by SOC policy."
    });
  } else if (senderAllowlisted && maxUrlScore < 70 && authPoints === 0) {
    rawScore = Math.min(rawScore, 14);
    features.push({
      id: "policy_allow",
      name: "Workspace Allowlist Rule",
      category: "Policy",
      weight: 0,
      points: 0,
      triggered: true,
      evidence: `Sender domain ${senderDomain} is allowlisted`,
      detail: "Trusted vendor/internal domain."
    });
  }

  const score = Math.max(3, Math.min(99, Math.round(rawScore)));
  const classification = score >= 70 ? "Phishing" : score >= 42 ? "Suspicious" : "Likely Safe";
  const severity = score >= 85 ? "Critical" : score >= 70 ? "High" : score >= 42 ? "Medium" : "Low";
  const triggeredFeatures = features.filter((f) => f.triggered && f.points > 0);
  const confidence = Math.min(98, 66 + triggeredFeatures.length * 6);

  // Determine primary threat category & MITRE ATT&CK technique
  let threatCategory = "Benign Communication";
  let mitre = { id: "None", name: "No Attack Pattern Observed" };
  if (score >= 42) {
    if (attachmentMatches.length) {
      threatCategory = "Malicious Attachment";
      mitre = { id: "T1566.001", name: "Phishing: Spearphishing Attachment" };
    } else if (becPts >= credPts && becPts > 0) {
      threatCategory = "BEC / Invoice Fraud";
      mitre = { id: "T1656", name: "Impersonation / Financial Pretext" };
    } else if (spoofPoints >= 20 && urlPts < 15) {
      threatCategory = "Brand Spoofing";
      mitre = { id: "T1656", name: "Impersonation" };
    } else if (urls.length > 0) {
      threatCategory = "Credential Theft";
      mitre = { id: "T1566.002", name: "Phishing: Spearphishing Link" };
    } else {
      threatCategory = "Social Engineering";
      mitre = { id: "T1598", name: "Phishing for Information" };
    }
  }

  const highlightedTerms = Array.from(new Set([...urgencyHits, ...credHits, ...becHits, ...attachmentMatches]));

  const playbook = score >= 70
    ? [
        "Quarantine message across all recipient mailboxes and purge similar Message-IDs.",
        "Block sender domain and any extracted high-risk URLs at the email gateway.",
        "Reset credentials and revoke active OAuth/SSO sessions if any user interacted.",
        "Preserve raw EML headers and IOCs in the investigation audit log."
      ]
    : score >= 42
      ? [
          "Hold message in analyst review queue and inspect full SMTP Received chain.",
          "Verify payment or credential request via known phone/directory contact.",
          "Avoid clicking embedded links outside an isolated browser sandbox."
        ]
      : [
          "Message exhibits low risk under static linguistic and structural checks.",
          "Close case if sender identity aligns with expected business workflow."
        ];

  return {
    sender: effectiveSender || senderRaw,
    displayName,
    senderDomain,
    subject: subject || "(No subject)",
    body,
    score,
    confidence,
    classification,
    severity,
    threatCategory,
    mitre,
    headerInfo,
    features,
    indicators: triggeredFeatures.length
      ? triggeredFeatures.map((f) => `${f.name}: ${f.evidence}`)
      : ["No significant phishing indicators observed"],
    highlightedTerms,
    extractedUrls: urlAnalyses,
    anchorMismatches,
    attachments: attachmentMatches,
    playbook
  };
}
