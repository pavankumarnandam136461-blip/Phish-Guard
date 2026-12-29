// Multi-feature Lexical & Structural URL Phishing Detection Engine

const PROTECTED_BRANDS = [
  { brand: "paypal", domains: ["paypal.com", "paypal.me"] },
  { brand: "microsoft", domains: ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"] },
  { brand: "google", domains: ["google.com", "accounts.google.com", "gmail.com", "drive.google.com"] },
  { brand: "apple", domains: ["apple.com", "icloud.com"] },
  { brand: "icloud", domains: ["icloud.com", "apple.com"] },
  { brand: "amazon", domains: ["amazon.com", "amazon.in", "aws.amazon.com"] },
  { brand: "netflix", domains: ["netflix.com"] },
  { brand: "github", domains: ["github.com"] },
  { brand: "linkedin", domains: ["linkedin.com"] },
  { brand: "dropbox", domains: ["dropbox.com"] },
  { brand: "adobe", domains: ["adobe.com"] },
  { brand: "hdfcbank", domains: ["hdfcbank.com"] },
  { brand: "sbi", domains: ["onlinesbi.sbi", "sbi.co.in"] },
  { brand: "icicibank", domains: ["icicibank.com"] },
  { brand: "chase", domains: ["chase.com"] },
  { brand: "zoom", domains: ["zoom.us"] },
  { brand: "dhl", domains: ["dhl.com"] },
  { brand: "fedex", domains: ["fedex.com"] },
  { brand: "stripe", domains: ["stripe.com"] }
];

const HIGH_RISK_TLDS = new Set([
  "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "zip", "mov",
  "work", "support", "rest", "cam", "icu", "buzz", "surf", "monster", "loan"
]);

const URL_SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
  "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc"
]);

const SENSITIVE_KEYWORDS = [
  "login", "signin", "sign-in", "verify", "verification", "secure", "security",
  "account", "update", "confirm", "password", "passwd", "credential", "wallet",
  "banking", "kyc", "otp", "suspend", "unlock", "billing", "invoice", "sso", "oauth"
];

export function computeShannonEntropy(input) {
  if (!input || input.length === 0) return 0;
  const freq = new Map();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

export function levenshtein(a, b) {
  const s = a.toLowerCase();
  const t = b.toLowerCase();
  const m = s.length;
  const n = t.length;
  if (m === 0) return n;
  if (n === 0) return m;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[m][n];
}

function getRegistrableDomain(hostname) {
  const clean = hostname.toLowerCase().replace(/\.$/, "");
  const labels = clean.split(".").filter(Boolean);
  if (labels.length <= 2) return { subdomain: "", registrable: clean, sld: labels[0] || "", tld: labels[1] || "" };
  const secondLevelCountry = new Set(["co", "com", "org", "net", "edu", "gov", "ac"]);
  const last = labels[labels.length - 1];
  const secondLast = labels[labels.length - 2];
  if (last.length === 2 && secondLevelCountry.has(secondLast) && labels.length >= 3) {
    const registrable = labels.slice(-3).join(".");
    return {
      subdomain: labels.slice(0, -3).join("."),
      registrable,
      sld: labels[labels.length - 3],
      tld: `${secondLast}.${last}`
    };
  }
  return {
    subdomain: labels.slice(0, -2).join("."),
    registrable: labels.slice(-2).join("."),
    sld: secondLast,
    tld: last
  };
}

function isIpAddress(host) {
  const ipv4 = /^(\d{1,3}\.){3}\d{1,3}$/;
  const hexIp = /^0x[0-9a-f]+$/i;
  const intIp = /^\d{8,10}$/;
  return ipv4.test(host) || hexIp.test(host) || intIp.test(host) || host.includes(":");
}

export function normalizeTargetUrl(raw) {
  const trimmed = (raw || "").trim();
  if (!trimmed) return "";
  if (/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(trimmed)) return trimmed;
  return `http://${trimmed}`;
}

export function analyzeUrl(rawInput, policy = { allowlist: [], blocklist: [] }) {
  const raw = (rawInput || "").trim();
  const normalizedUrl = normalizeTargetUrl(raw);
  let parsed;
  let parseValid = true;
  try {
    parsed = new URL(normalizedUrl);
  } catch {
    parseValid = false;
  }

  const hasExplicitScheme = /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(raw);
  const protocol = parseValid ? parsed.protocol.replace(":", "") : "unknown";
  const host = parseValid ? parsed.hostname.toLowerCase() : raw.toLowerCase().split("/")[0];
  const port = parseValid ? parsed.port : "";
  const pathname = parseValid ? parsed.pathname : "";
  const search = parseValid ? parsed.search : "";
  const hasAtSymbol = raw.includes("@");
  const hasDoubleSlashRedirect = /https?:\/\/.+(\/\/)/i.test(normalizedUrl.replace("://", "__"));

  const domainParts = isIpAddress(host)
    ? { subdomain: "", registrable: host, sld: host, tld: "" }
    : getRegistrableDomain(host);

  const allowlist = (policy?.allowlist || []).map((d) => d.toLowerCase().trim()).filter(Boolean);
  const blocklist = (policy?.blocklist || []).map((d) => d.toLowerCase().trim()).filter(Boolean);

  const isAllowlisted = allowlist.some((d) => host === d || domainParts.registrable === d || host.endsWith(`.${d}`));
  const isBlocklisted = blocklist.some((d) => host === d || domainParts.registrable === d || host.endsWith(`.${d}`));

  const hostEntropy = computeShannonEntropy(domainParts.sld || host);
  const fullEntropy = computeShannonEntropy(`${host}${pathname}${search}`);

  const features = [];

  // 1. Transport scheme
  const insecureHttp = hasExplicitScheme && protocol === "http";
  features.push({
    id: "scheme",
    name: "Insecure Transport (HTTP)",
    category: "Transport",
    weight: 10,
    points: insecureHttp ? 10 : 0,
    triggered: insecureHttp,
    evidence: insecureHttp ? "Cleartext http:// scheme" : hasExplicitScheme ? `${protocol.toUpperCase()} scheme` : "No explicit scheme",
    detail: "Phishing kits frequently serve credential forms over unencrypted HTTP or temporary IP endpoints."
  });

  // 2. IP literal, @ credential obfuscation, or non-standard port
  const ipHost = isIpAddress(host);
  const oddPort = Boolean(port && port !== "80" && port !== "443");
  const obfuscationPts = (ipHost ? 26 : 0) + (hasAtSymbol ? 22 : 0) + (oddPort ? 10 : 0) + (hasDoubleSlashRedirect ? 12 : 0);
  features.push({
    id: "obfuscation",
    name: "Host Obfuscation / IP Literal",
    category: "Structural",
    weight: 30,
    points: Math.min(30, obfuscationPts),
    triggered: obfuscationPts > 0,
    evidence: [
      ipHost && "Raw IP / numeric host",
      hasAtSymbol && "'@' userinfo credential trick",
      oddPort && `Non-standard port :${port}`,
      hasDoubleSlashRedirect && "Embedded '//' redirect path"
    ].filter(Boolean).join(", ") || "Clean hostname syntax",
    detail: "Attackers mask true destinations using raw IP addresses, userinfo '@' redirects, or non-standard ports."
  });

  // 3. Punycode / IDN Homograph & Brand Typosquatting
  const isPunycode = host.includes("xn--") || /[^\x00-\x7F]/.test(raw);
  let spoofMatch = null;
  const fullHostAndPath = `${host}${pathname}`.toLowerCase();

  for (const entry of PROTECTED_BRANDS) {
    const isOfficial = entry.domains.some(
      (official) => host === official || host.endsWith(`.${official}`)
    );
    if (isOfficial) continue;

    // Brand name embedded in subdomain, registrable SLD, or path of unrelated domain
    if (domainParts.subdomain.includes(entry.brand) || (domainParts.sld.includes(entry.brand) && domainParts.sld !== entry.brand)) {
      spoofMatch = { brand: entry.brand, type: "Brand-in-domain impersonation", dist: 0 };
      break;
    }

    // Check full SLD and individual hyphen-delimited tokens for typosquatting (e.g. paypa1-security-check)
    const sldTokens = [domainParts.sld, ...domainParts.sld.split("-")].filter((tok) => tok.length >= 4);
    for (const tok of sldTokens) {
      if (entry.brand.length >= 4) {
        const dist = levenshtein(tok, entry.brand);
        if (dist > 0 && dist <= (entry.brand.length >= 7 ? 2 : 1)) {
          spoofMatch = { brand: entry.brand, type: `Typosquatting token '${tok}' (edit distance ${dist})`, dist };
          break;
        }
      }
    }
    if (spoofMatch) break;

    if (pathname.toLowerCase().includes(entry.brand) && /login|signin|sign-in|verify|secure|account|password|sso|oauth|kyc|unlock/.test(fullHostAndPath)) {
      spoofMatch = { brand: entry.brand, type: "Brand keyword in credential path", dist: 0 };
    }
  }

  const brandPts = Math.min(36, (isPunycode ? 32 : 0) + (spoofMatch ? (spoofMatch.dist > 0 ? 30 : 24) : 0));
  features.push({
    id: "brand_spoof",
    name: "Brand Spoofing & IDN Homograph",
    category: "Deception",
    weight: 36,
    points: brandPts,
    triggered: brandPts > 0,
    evidence: [
      isPunycode && "Punycode/non-ASCII IDN detected",
      spoofMatch && `${spoofMatch.type}: '${spoofMatch.brand}'`
    ].filter(Boolean).join(" · ") || "No brand impersonation detected",
    detail: "Detects Punycode (xn--) homograph tricks, Levenshtein lookalike domains, and brand names placed in third-party subdomains."
  });

  // 4. Subdomain depth, hyphens & length complexity
  const subdomainDepth = domainParts.subdomain ? domainParts.subdomain.split(".").length : 0;
  const hyphenCount = (host.match(/-/g) || []).length;
  const urlLength = raw.length;
  const complexityPts = Math.min(
    18,
    (subdomainDepth >= 3 ? 10 : subdomainDepth === 2 ? 6 : 0) +
    (hyphenCount >= 3 ? 8 : hyphenCount === 2 ? 4 : 0) +
    (urlLength > 85 ? 6 : urlLength > 60 ? 3 : 0)
  );
  features.push({
    id: "complexity",
    name: "Subdomain & Lexical Complexity",
    category: "Lexical",
    weight: 18,
    points: complexityPts,
    triggered: complexityPts > 0,
    evidence: `${subdomainDepth} subdomain level(s), ${hyphenCount} hyphen(s), ${urlLength} chars`,
    detail: "Deeply nested subdomains and multi-hyphenated domains (e.g., secure-login-update-portal) strongly correlate with phishing infrastructure."
  });

  // 5. High-Risk TLD or URL Shortener
  const tldLower = domainParts.tld.split(".").pop();
  const riskyTld = HIGH_RISK_TLDS.has(tldLower);
  const isShortener = URL_SHORTENERS.has(host) || URL_SHORTENERS.has(domainParts.registrable);
  const tldPts = (riskyTld ? 14 : 0) + (isShortener ? 18 : 0);
  features.push({
    id: "tld_shortener",
    name: "TLD Reputation & Link Shorteners",
    category: "Infrastructure",
    weight: 20,
    points: Math.min(20, tldPts),
    triggered: tldPts > 0,
    evidence: [
      riskyTld && `High-abuse TLD '.${tldLower}'`,
      isShortener && `URL shortener (${domainParts.registrable})`
    ].filter(Boolean).join(" · ") || `Standard TLD '.${tldLower || "n/a"}'`,
    detail: "Free or low-cost TLDs and link shorteners hide the final landing destination from static mail filters."
  });

  // 6. Shannon Entropy Anomaly
  const highSldEntropy = hostEntropy >= 3.65 && domainParts.sld.length >= 10;
  const highFullEntropy = fullEntropy >= 4.4 && raw.length >= 45;
  const entropyPts = (highSldEntropy ? 12 : 0) + (highFullEntropy ? 6 : 0);
  features.push({
    id: "entropy",
    name: "Shannon Entropy (DGA / Randomness)",
    category: "Statistical",
    weight: 18,
    points: Math.min(18, entropyPts),
    triggered: entropyPts > 0,
    evidence: `SLD H=${hostEntropy} bits/char · Full H=${fullEntropy} bits/char`,
    detail: "Measures information entropy H(X) = -Σ p(x)log₂p(x) to detect algorithmically generated subdomains and randomized tracking tokens."
  });

  // 7. Sensitive Credential / Action Keywords
  const lowerTarget = `${domainParts.subdomain} ${domainParts.sld} ${pathname} ${search}`.toLowerCase();
  const matchedKeywords = SENSITIVE_KEYWORDS.filter((kw) => lowerTarget.includes(kw));
  const kwPts = Math.min(24, matchedKeywords.length * 7 + (isShortener && matchedKeywords.length > 0 ? 10 : 0));
  features.push({
    id: "keywords",
    name: "Credential & Action Lure Keywords",
    category: "Lexical",
    weight: 24,
    points: kwPts,
    triggered: kwPts > 0,
    evidence: matchedKeywords.length ? `Matched: ${matchedKeywords.slice(0, 5).join(", ")}` : "No sensitive lure tokens",
    detail: "Flags high-intent credential, verification, or account-recovery terms in non-official domains."
  });

  // 8. Policy Override
  let rawScore = features.reduce((sum, f) => sum + f.points, 0);
  if (isBlocklisted) {
    rawScore = Math.max(rawScore, 95);
    features.push({
      id: "policy_block",
      name: "Enterprise Blocklist Match",
      category: "Policy",
      weight: 95,
      points: 95,
      triggered: true,
      evidence: `Matched workspace blocklist rule for ${domainParts.registrable}`,
      detail: "Explicitly blocked by analyst policy."
    });
  } else if (isAllowlisted) {
    rawScore = Math.min(rawScore, 8);
    features.push({
      id: "policy_allow",
      name: "Enterprise Allowlist Match",
      category: "Policy",
      weight: 0,
      points: 0,
      triggered: true,
      evidence: `Trusted domain on workspace allowlist (${domainParts.registrable})`,
      detail: "Verified organization or vendor domain."
    });
  }

  const score = Math.max(2, Math.min(99, Math.round(rawScore)));
  const classification = score >= 70 ? "Malicious / Phishing" : score >= 42 ? "Suspicious" : "Likely Safe";
  const severity = score >= 85 ? "Critical" : score >= 70 ? "High" : score >= 42 ? "Medium" : "Low";
  const triggeredCount = features.filter((f) => f.triggered && f.points > 0).length;
  const confidence = Math.min(97, 68 + triggeredCount * 6 + (isBlocklisted || isAllowlisted ? 12 : 0));

  const checks = [
    ["URL lexical parser", parseValid ? "Parsed successfully" : "Malformed syntax", parseValid ? "Complete" : "Warning"],
    ["Transport protocol", protocol.toUpperCase(), insecureHttp ? "Insecure" : "Checked"],
    ["Shannon entropy (SLD)", `${hostEntropy} bits/char`, highSldEntropy ? "Elevated" : "Normal"],
    ["Brand & IDN check", spoofMatch ? spoofMatch.brand : isPunycode ? "Punycode" : "Clean", brandPts > 0 ? "Flagged" : "Passed"],
    ["DNS / TLS live probe", "Offline static sandbox (no outbound fetch)", "Simulated"]
  ];

  const recommendations = [];
  if (score >= 70) {
    recommendations.push("Block domain/URL at secure web gateway and email proxy.");
    recommendations.push("Search SIEM/mail logs for other recipients who clicked this indicator.");
    recommendations.push("Detonate URL only inside an isolated sandboxing VM with no corporate credentials.");
  } else if (score >= 42) {
    recommendations.push("Verify domain WHOIS registration age and TLS certificate issuer in an isolated tool.");
    recommendations.push("Confirm legitimacy with the purported sender via an out-of-band channel.");
  } else {
    recommendations.push("No high-risk lexical anomalies detected; validate context before final disposition.");
  }

  return {
    raw,
    normalizedUrl,
    host,
    parseValid,
    parts: {
      protocol,
      subdomain: domainParts.subdomain,
      registrable: domainParts.registrable,
      tld: domainParts.tld,
      port,
      pathname: pathname || "/",
      search
    },
    entropy: { host: hostEntropy, full: fullEntropy },
    score,
    confidence,
    classification,
    severity,
    isAllowlisted,
    isBlocklisted,
    features,
    matchedKeywords,
    checks,
    recommendations
  };
}

export function analyzeUrlBatch(multilineText, policy) {
  const lines = (multilineText || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(0, 25);
  return lines.map((line) => analyzeUrl(line, policy));
}

export function defangUrl(raw) {
  return (raw || "")
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/\./g, "[.]");
}

export function getCharFrequencyDistribution(input) {
  const target = (input || "").toLowerCase();
  if (!target.length) return [];
  const freq = new Map();
  for (const ch of target) {
    const label = ch === " " ? "SPC" : ch;
    freq.set(label, (freq.get(label) || 0) + 1);
  }
  const len = target.length;
  return Array.from(freq.entries())
    .map(([char, count]) => ({
      char,
      count,
      prob: Number((count / len).toFixed(3)),
      bits: Number((-(count / len) * Math.log2(count / len)).toFixed(3))
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 14);
}

export function getBrandSimilarityList(hostnameOrSld) {
  const raw = (hostnameOrSld || "").toLowerCase().replace(/^www\./, "");
  const cleanSld = raw.includes(".") ? getRegistrableDomain(raw).sld : raw;
  if (!cleanSld) return [];
  const tokens = [cleanSld, ...cleanSld.split("-")].filter((t) => t.length >= 3);
  return PROTECTED_BRANDS.map((entry) => {
    const isOfficial = entry.domains.some((d) => raw === d || raw.endsWith(`.${d}`));
    let bestDist = Infinity;
    let matchedToken = cleanSld;
    for (const tok of tokens) {
      const d = levenshtein(tok, entry.brand);
      if (d < bestDist) {
        bestDist = d;
        matchedToken = tok;
      }
    }
    const maxLen = Math.max(matchedToken.length, entry.brand.length, 1);
    const similarity = isOfficial ? 100 : Math.max(0, Math.round((1 - bestDist / maxLen) * 100));
    return {
      brand: entry.brand,
      officialDomain: entry.domains[0],
      matchedToken,
      distance: isOfficial ? 0 : bestDist,
      similarity,
      isOfficial,
      suspicious: !isOfficial && (bestDist <= 2 || cleanSld.includes(entry.brand))
    };
  })
    .sort((a, b) => (b.suspicious ? 1 : 0) - (a.suspicious ? 1 : 0) || b.similarity - a.similarity || a.distance - b.distance)
    .slice(0, 6);
}
