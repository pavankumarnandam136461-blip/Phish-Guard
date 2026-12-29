// Hybrid In-Browser Machine Learning Ensemble Engine
// Combines:
//   1. Weighted Heuristic & Rule Expert (emailEngine / urlEngine)
//   2. Logistic Regression (L2-regularized Gradient Descent) on 10 normalized features
//   3. Multinomial Naive Bayes (Laplace-smoothed unigram + bigram token classifier)

import { analyzeEmail } from "./emailEngine.js";
import { analyzeUrl } from "./urlEngine.js";

export const FEATURE_SCHEMA = [
  { id: "auth_risk", label: "Header / Transport Risk", short: "Auth/TLS" },
  { id: "brand_spoof", label: "Brand / IDN Deception", short: "Spoofing" },
  { id: "urgency", label: "Urgency & Coercion", short: "Urgency" },
  { id: "credential_intent", label: "Credential / OTP Lure", short: "Creds" },
  { id: "bec_financial", label: "Financial / BEC Signals", short: "BEC/Wire" },
  { id: "link_payload", label: "URL / Anchor Payload", short: "Payload" },
  { id: "evasion", label: "Obfuscation / Attachment", short: "Evasion" },
  { id: "entropy", label: "Lexical Entropy", short: "Entropy" },
  { id: "complexity", label: "Structural Complexity", short: "Syntax" },
  { id: "tld_reputation", label: "TLD / Shortener Risk", short: "TLD Risk" }
];

export const DEFAULT_ENSEMBLE_WEIGHTS = {
  heuristic: 0.45,
  logistic: 0.35,
  naiveBayes: 0.20
};

// Sigmoid activation with numerical clamp
function sigmoid(z) {
  const x = Math.max(-20, Math.min(20, z));
  return 1 / (1 + Math.exp(-x));
}

// Tokenizer for Naive Bayes (unigrams + security bigrams)
export function tokenizeText(text = "") {
  const normalized = text
    .toLowerCase()
    .replace(/https?:\/\//g, " scheme_http ")
    .replace(/xn--/g, " punycode_idn ")
    .replace(/@/g, " at_symbol ")
    .replace(/[^a-z0-9._-]+/g, " ")
    .trim();

  const rawTokens = normalized
    .split(/\s+/)
    .map((t) => t.replace(/^[._-]+|[._-]+$/g, ""))
    .filter((t) => t.length >= 2 && !STOP_WORDS.has(t));

  const out = [];
  for (let i = 0; i < rawTokens.length; i++) {
    out.push(rawTokens[i]);
    if (i < rawTokens.length - 1) {
      out.push(`${rawTokens[i]}_${rawTokens[i + 1]}`);
    }
  }
  return out;
}

const STOP_WORDS = new Set([
  "the", "and", "for", "that", "this", "with", "you", "your", "from", "are",
  "was", "were", "will", "have", "has", "not", "but", "can", "all", "our",
  "out", "into", "about", "please", "dear", "hello", "hi", "thanks", "team"
]);

function getFeatureById(features, id) {
  return features.find((f) => f.id === id);
}

// Extracts unified 10-dimensional normalized [0..1] vector from either an Email or URL analysis
export function extractFeatureVector(kind, analysis) {
  const feats = analysis.features || [];
  if (kind === "Email") {
    const authPts = getFeatureById(feats, "headers")?.points || 0;
    const spoofPts = getFeatureById(feats, "sender_spoof")?.points || 0;
    const urgPts = getFeatureById(feats, "urgency")?.points || 0;
    const credPts = getFeatureById(feats, "credential_lure")?.points || 0;
    const becPts = getFeatureById(feats, "bec_financial")?.points || 0;
    const urlPts = getFeatureById(feats, "embedded_urls")?.points || 0;
    const evPts = getFeatureById(feats, "evasion_attachments")?.points || 0;

    const extracted = analysis.extractedUrls || [];
    const maxEntropy = extracted.length ? Math.max(...extracted.map((u) => u.entropy?.host || 0)) : 2.1;
    const maxComplexity = extracted.length
      ? Math.max(...extracted.map((u) => (getFeatureById(u.features || [], "complexity")?.points || 0) / 18))
      : 0;
    const maxTld = extracted.length
      ? Math.max(...extracted.map((u) => (getFeatureById(u.features || [], "tld_shortener")?.points || 0) / 20))
      : (/\.(xyz|top|tk|ml|ga|cf|gq|icu|click|zip|work|cam)$/i.test(analysis.senderDomain || "") ? 0.85 : 0);

    return [
      Math.min(1, authPts / 30),
      Math.min(1, spoofPts / 28),
      Math.min(1, urgPts / 22),
      Math.min(1, credPts / 24),
      Math.min(1, becPts / 24),
      Math.min(1, urlPts / 28),
      Math.min(1, evPts / 20),
      Math.min(1, Math.max(0, (maxEntropy - 2.2) / 2.2)),
      Math.min(1, maxComplexity),
      Math.min(1, maxTld)
    ];
  }

  // URL vector
  const schemePts = getFeatureById(feats, "scheme")?.points || 0;
  const obfPts = getFeatureById(feats, "obfuscation")?.points || 0;
  const brandPts = getFeatureById(feats, "brand_spoof")?.points || 0;
  const compPts = getFeatureById(feats, "complexity")?.points || 0;
  const tldPts = getFeatureById(feats, "tld_shortener")?.points || 0;
  const entPts = getFeatureById(feats, "entropy")?.points || 0;
  const kwPts = getFeatureById(feats, "keywords")?.points || 0;
  const hostEntropy = analysis.entropy?.host || 0;

  return [
    Math.min(1, schemePts / 10),
    Math.min(1, brandPts / 36),
    Math.min(1, (kwPts > 0 && /suspend|urgent|unlock|expire|alert/.test((analysis.raw || "").toLowerCase())) ? 0.65 : 0),
    Math.min(1, kwPts / 24),
    Math.min(1, /invoice|billing|payroll|bank|wire/.test((analysis.raw || "").toLowerCase()) ? 0.6 : 0),
    Math.min(1, (obfPts + brandPts) / 50),
    Math.min(1, obfPts / 30),
    Math.min(1, Math.max(0, (hostEntropy - 2.2) / 2.2) * 0.7 + (entPts / 18) * 0.3),
    Math.min(1, compPts / 18),
    Math.min(1, tldPts / 20)
  ];
}

export function buildRawText(kind, input) {
  if (kind === "Email") {
    return `${input.sender || ""} ${input.subject || ""} ${input.rawHeaders || ""} ${input.body || ""}`;
  }
  return typeof input === "string" ? input : "";
}

// Train L2-regularized Logistic Regression via batch gradient descent
export function trainLogisticRegression(samples, options = {}) {
  const learningRate = options.learningRate ?? 0.9;
  const epochs = options.epochs ?? 60;
  const lambda = options.l2 ?? 0.03;
  const numFeatures = FEATURE_SCHEMA.length;

  const weights = new Array(numFeatures).fill(0);
  let bias = -0.2;
  const lossHistory = [];
  const n = Math.max(1, samples.length);

  for (let epoch = 1; epoch <= epochs; epoch++) {
    const gradW = new Array(numFeatures).fill(0);
    let gradB = 0;
    let loss = 0;
    let correct = 0;

    for (const s of samples) {
      let z = bias;
      for (let j = 0; j < numFeatures; j++) {
        z += weights[j] * s.vector[j];
      }
      const p = sigmoid(z);
      const y = s.label;
      const clampedP = Math.max(1e-6, Math.min(1 - 1e-6, p));
      loss += -(y * Math.log(clampedP) + (1 - y) * Math.log(1 - clampedP));
      if ((p >= 0.5 ? 1 : 0) === y) correct++;

      const err = p - y;
      for (let j = 0; j < numFeatures; j++) {
        gradW[j] += err * s.vector[j];
      }
      gradB += err;
    }

    // L2 penalty
    let regSum = 0;
    for (let j = 0; j < numFeatures; j++) {
      regSum += weights[j] * weights[j];
      weights[j] -= learningRate * (gradW[j] / n + (lambda / n) * weights[j]);
    }
    bias -= learningRate * (gradB / n);

    const avgLoss = loss / n + (lambda / (2 * n)) * regSum;
    lossHistory.push({
      epoch,
      loss: Number(avgLoss.toFixed(4)),
      accuracy: Number(((correct / n) * 100).toFixed(1))
    });
  }

  return {
    weights: weights.map((w) => Number(w.toFixed(4))),
    bias: Number(bias.toFixed(4)),
    lossHistory,
    featureWeights: FEATURE_SCHEMA.map((f, idx) => ({
      ...f,
      weight: Number(weights[idx].toFixed(3))
    }))
  };
}

// Train Laplace-smoothed Multinomial Naive Bayes token model
export function trainNaiveBayes(samples) {
  const phishCounts = new Map();
  const benignCounts = new Map();
  let totalPhishTokens = 0;
  let totalBenignTokens = 0;
  let phishDocs = 0;
  let benignDocs = 0;
  const vocab = new Set();

  for (const s of samples) {
    const tokens = tokenizeText(s.text);
    if (s.label === 1) {
      phishDocs++;
      for (const t of tokens) {
        vocab.add(t);
        phishCounts.set(t, (phishCounts.get(t) || 0) + 1);
        totalPhishTokens++;
      }
    } else {
      benignDocs++;
      for (const t of tokens) {
        vocab.add(t);
        benignCounts.set(t, (benignCounts.get(t) || 0) + 1);
        totalBenignTokens++;
      }
    }
  }

  const vocabSize = Math.max(1, vocab.size);
  const priorPhish = (phishDocs + 1) / (phishDocs + benignDocs + 2);
  const priorBenign = (benignDocs + 1) / (phishDocs + benignDocs + 2);

  // Extract top discriminative tokens
  const tokenStats = [];
  for (const tok of vocab) {
    const pPhish = ((phishCounts.get(tok) || 0) + 1) / (totalPhishTokens + vocabSize);
    const pBenign = ((benignCounts.get(tok) || 0) + 1) / (totalBenignTokens + vocabSize);
    const logOdds = Math.log(pPhish / pBenign);
    tokenStats.push({ token: tok, logOdds: Number(logOdds.toFixed(3)), phishCount: phishCounts.get(tok) || 0, benignCount: benignCounts.get(tok) || 0 });
  }

  const topPhishTokens = [...tokenStats].sort((a, b) => b.logOdds - a.logOdds).slice(0, 10);
  const topBenignTokens = [...tokenStats].sort((a, b) => a.logOdds - b.logOdds).slice(0, 10);

  return {
    phishCounts,
    benignCounts,
    totalPhishTokens,
    totalBenignTokens,
    vocabSize,
    logPriorPhish: Math.log(priorPhish),
    logPriorBenign: Math.log(priorBenign),
    topPhishTokens,
    topBenignTokens,
    totalVocab: vocabSize
  };
}

export function predictLogistic(model, vector) {
  let z = model.bias;
  const contributions = [];
  for (let i = 0; i < FEATURE_SCHEMA.length; i++) {
    const contrib = model.weights[i] * vector[i];
    z += contrib;
    contributions.push({
      id: FEATURE_SCHEMA[i].id,
      label: FEATURE_SCHEMA[i].label,
      short: FEATURE_SCHEMA[i].short,
      value: Number(vector[i].toFixed(2)),
      weight: model.weights[i],
      contribution: Number(contrib.toFixed(3))
    });
  }
  const prob = sigmoid(z);
  return {
    probability: prob,
    score: Math.round(prob * 100),
    logit: Number(z.toFixed(3)),
    contributions: contributions.sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution))
  };
}

export function predictNaiveBayes(model, text) {
  const tokens = tokenizeText(text);
  let logPhish = model.logPriorPhish;
  let logBenign = model.logPriorBenign;
  const tokenContributions = new Map();

  for (const tok of tokens) {
    const pPhish = ((model.phishCounts.get(tok) || 0) + 1) / (model.totalPhishTokens + model.vocabSize);
    const pBenign = ((model.benignCounts.get(tok) || 0) + 1) / (model.totalBenignTokens + model.vocabSize);
    const lp = Math.log(pPhish);
    const lb = Math.log(pBenign);
    logPhish += lp;
    logBenign += lb;
    const diff = lp - lb;
    if (Math.abs(diff) > 0.25) {
      tokenContributions.set(tok, (tokenContributions.get(tok) || 0) + diff);
    }
  }

  // Softmax normalization
  const maxLog = Math.max(logPhish, logBenign);
  const expPhish = Math.exp(logPhish - maxLog);
  const expBenign = Math.exp(logBenign - maxLog);
  const prob = expPhish / (expPhish + expBenign);

  const topDrivers = Array.from(tokenContributions.entries())
    .map(([token, logOdds]) => ({
      token: token.replace(/_/g, " "),
      logOdds: Number(logOdds.toFixed(3)),
      direction: logOdds >= 0 ? "phishing" : "safe"
    }))
    .sort((a, b) => Math.abs(b.logOdds) - Math.abs(a.logOdds))
    .slice(0, 8);

  return {
    probability: prob,
    score: Math.round(prob * 100),
    tokenCount: tokens.length,
    topDrivers
  };
}

// Computes full training bundle & centroids from labeled dataset
export function fitEnsembleModels(dataset, policy = { allowlist: [], blocklist: [] }, options = {}) {
  const prepared = dataset.map((sample) => {
    const analysis = sample.kind === "Email"
      ? analyzeEmail(sample.input, policy)
      : analyzeUrl(sample.input, policy);
    return {
      ...sample,
      analysis,
      heuristicScore: analysis.score,
      vector: extractFeatureVector(sample.kind, analysis),
      text: buildRawText(sample.kind, sample.input)
    };
  });

  const logistic = trainLogisticRegression(prepared, options);
  const naiveBayes = trainNaiveBayes(prepared);

  // Compute class centroids for RadarChart baseline comparisons
  const avgVector = (label) => {
    const group = prepared.filter((s) => s.label === label);
    const n = Math.max(1, group.length);
    return FEATURE_SCHEMA.map((_, j) =>
      Number((group.reduce((acc, s) => acc + s.vector[j], 0) / n).toFixed(3))
    );
  };

  return {
    prepared,
    logistic,
    naiveBayes,
    centroids: {
      phishing: avgVector(1),
      benign: avgVector(0)
    },
    trainedAt: new Date().toISOString()
  };
}

// Scores a single Email or URL through all 3 models + weighted ensemble blender
export function scoreWithEnsemble(kind, input, analysis, bundle, ensembleWeights = DEFAULT_ENSEMBLE_WEIGHTS) {
  const vector = extractFeatureVector(kind, analysis);
  const rawText = buildRawText(kind, input);

  const wH = Math.max(0, ensembleWeights.heuristic ?? 0.45);
  const wL = Math.max(0, ensembleWeights.logistic ?? 0.35);
  const wN = Math.max(0, ensembleWeights.naiveBayes ?? 0.20);
  const wSum = wH + wL + wN || 1;

  const heuristicScore = analysis.score;
  const logisticPred = predictLogistic(bundle.logistic, vector);
  const nbPred = predictNaiveBayes(bundle.naiveBayes, rawText);

  const blendedScore = Math.max(
    2,
    Math.min(
      99,
      Math.round(
        (heuristicScore * wH + logisticPred.score * wL + nbPred.score * wN) / wSum
      )
    )
  );

  // Radar comparison data
  const radarData = FEATURE_SCHEMA.map((f, idx) => ({
    feature: f.short,
    fullLabel: f.label,
    sample: Math.round(vector[idx] * 100),
    phishingAvg: Math.round(bundle.centroids.phishing[idx] * 100),
    benignAvg: Math.round(bundle.centroids.benign[idx] * 100)
  }));

  // Consensus agreement among 3 models at threshold 55
  const votes = [
    heuristicScore >= 55 ? 1 : 0,
    logisticPred.score >= 55 ? 1 : 0,
    nbPred.score >= 55 ? 1 : 0
  ];
  const phishVotes = votes.reduce((a, b) => a + b, 0);
  const consensus =
    phishVotes === 3 ? "Unanimous Threat (3/3)" :
    phishVotes === 0 ? "Unanimous Safe (3/3)" :
    phishVotes === 2 ? "Majority Threat (2/3)" : "Majority Safe (2/3)";

  return {
    ensembleScore: blendedScore,
    consensus,
    phishVotes,
    vector,
    radarData,
    models: {
      heuristic: { name: "Rule Expert (XAI)", score: heuristicScore, weight: Number((wH / wSum).toFixed(2)) },
      logistic: { name: "Logistic Regression", score: logisticPred.score, probability: logisticPred.probability, logit: logisticPred.logit, weight: Number((wL / wSum).toFixed(2)), contributions: logisticPred.contributions },
      naiveBayes: { name: "Naive Bayes NLP", score: nbPred.score, probability: nbPred.probability, tokenCount: nbPred.tokenCount, weight: Number((wN / wSum).toFixed(2)), topDrivers: nbPred.topDrivers }
    }
  };
}

// Computes ROC curve and AUC via trapezoidal integration for a given array of { actual, score }
export function computeRocAndAuc(scoredItems) {
  const positives = scoredItems.filter((x) => x.actual === 1).length;
  const negatives = scoredItems.filter((x) => x.actual === 0).length;
  if (!positives || !negatives) {
    return { roc: [{ fpr: 0, tpr: 0, threshold: 100 }, { fpr: 1, tpr: 1, threshold: 0 }], auc: 0.5 };
  }

  const points = [];
  for (let t = 100; t >= 0; t -= 5) {
    let tp = 0, fp = 0;
    for (const s of scoredItems) {
      if (s.score >= t) {
        if (s.actual === 1) tp++;
        else fp++;
      }
    }
    points.push({
      threshold: t,
      fpr: Number((fp / negatives).toFixed(3)),
      tpr: Number((tp / positives).toFixed(3))
    });
  }

  // Sort by FPR asc, TPR asc
  points.sort((a, b) => a.fpr - b.fpr || a.tpr - b.tpr);
  let auc = 0;
  for (let i = 1; i < points.length; i++) {
    const dx = points[i].fpr - points[i - 1].fpr;
    const avgY = (points[i].tpr + points[i - 1].tpr) / 2;
    auc += dx * avgY;
  }

  return {
    roc: points.map((p) => ({
      ...p,
      fprPct: Number((p.fpr * 100).toFixed(1)),
      tprPct: Number((p.tpr * 100).toFixed(1))
    })),
    auc: Number(Math.max(0, Math.min(1, auc)).toFixed(3))
  };
}
