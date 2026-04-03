// src/core/scorer.ts
// Implements the risk scoring algorithm.
//
// Score formula:
//   score = (vulnerabilityScore * 0.5) + (maintainerRisk * 0.2)
//         + (activityRisk * 0.2) + (anomalyRisk * 0.1)
//
// All sub-scores are on a 0–10 scale.
// Final score interpretation:
//   >= 7.0 → 🔴 High Risk
//   4.0–6.9 → 🟡 Medium Risk
//   < 4.0  → 🟢 Safe

import type { AnalysisResult, RiskScoreBreakdown } from '../types/index.js';

// ─── Weights ──────────────────────────────────────────────────────────────────

const WEIGHTS = {
  vulnerability: 0.5,
  maintainer: 0.2,
  activity: 0.2,
  anomaly: 0.1,
} as const;

// ─── Sub-scorers ──────────────────────────────────────────────────────────────

/**
 * Vulnerability sub-score (0–10).
 * Uses severity of the worst found vulnerability.
 */
function computeVulnerabilityScore(result: AnalysisResult): number {
  if (result.vulnerabilities.length === 0) return 0;

  const severityWeights: Record<string, number> = {
    critical: 10,
    high: 8,
    moderate: 5,
    low: 2,
  };

  // Take the max severity score
  const maxScore = result.vulnerabilities.reduce((max, vuln) => {
    const score = severityWeights[vuln.severity] ?? 3;
    return Math.max(max, score);
  }, 0);

  // Bonus if multiple vulns exist
  const multiVulnBonus = result.vulnerabilities.length > 1 ? 1 : 0;

  return Math.min(10, maxScore + multiVulnBonus);
}

/**
 * Maintainer risk sub-score (0–10).
 * Fewer maintainers = higher risk (bus-factor).
 *
 *  1  maintainer → 9
 *  2  maintainers → 6
 *  3–4 → 3
 *  5+  → 0
 */
function computeMaintainerRisk(result: AnalysisResult): number {
  if (!result.metadata) return 5; // Unknown → medium risk
  const count = result.metadata.maintainerCount;
  if (count <= 0) return 8;
  if (count === 1) return 9;
  if (count === 2) return 6;
  if (count <= 4) return 3;
  return 0;
}

/**
 * Activity risk sub-score (0–10).
 * Based on how long ago the latest version was published.
 *
 *  > 3 years → 10
 *  > 2 years → 8
 *  > 1 year  → 6 (abandoned threshold)
 *  > 6 months → 2
 *  ≤ 6 months → 0
 */
function computeActivityRisk(result: AnalysisResult): number {
  const published = result.metadata?.latestPublishedAt ?? result.metadata?.publishedAt;
  if (!published) return 7; // Unknown publish date → high risk

  const now = new Date();
  const ageMs = now.getTime() - published.getTime();
  const ageYears = ageMs / (1000 * 60 * 60 * 24 * 365);

  if (ageYears > 3) return 10;
  if (ageYears > 2) return 8;
  if (ageYears > 1) return 6;
  if (ageYears > 0.5) return 2;
  return 0;
}

/**
 * Anomaly risk sub-score (0–10).
 * Detects typo-squatting and suspicious install scripts.
 *
 *  Typo-squat detected    → +6
 *  Has install script     → +4
 *  Both                   → capped at 10
 */
function computeAnomalyRisk(result: AnalysisResult): number {
  let score = 0;
  if (result.isTyposquat) score += 6;
  if (result.hasInstallScript) score += 4;
  return Math.min(10, score);
}

// ─── Risk Level ───────────────────────────────────────────────────────────────

function classifyRisk(total: number): 'high' | 'medium' | 'safe' {
  if (total >= 7.0) return 'high';
  if (total >= 4.0) return 'medium';
  return 'safe';
}

// ─── Public API ───────────────────────────────────────────────────────────────

export function scorePackage(result: AnalysisResult): RiskScoreBreakdown {
  const vulnerabilityScore = computeVulnerabilityScore(result);
  const maintainerRisk = computeMaintainerRisk(result);
  const activityRisk = computeActivityRisk(result);
  const anomalyRisk = computeAnomalyRisk(result);

  const totalScore =
    vulnerabilityScore * WEIGHTS.vulnerability +
    maintainerRisk * WEIGHTS.maintainer +
    activityRisk * WEIGHTS.activity +
    anomalyRisk * WEIGHTS.anomaly;

  const rounded = Math.round(totalScore * 10) / 10;

  return {
    vulnerabilityScore,
    maintainerRisk,
    activityRisk,
    anomalyRisk,
    totalScore: rounded,
    riskLevel: classifyRisk(rounded),
  };
}

/**
 * Computes the overall project-level risk score as a weighted average
 * of all individual package scores, with higher-risk packages weighted more.
 */
export function computeOverallScore(scores: RiskScoreBreakdown[]): {
  score: number;
  riskLevel: 'high' | 'medium' | 'safe';
} {
  if (scores.length === 0) return { score: 0, riskLevel: 'safe' };

  // Weight high-risk packages more heavily in the overall score
  const weightedSum = scores.reduce((sum, s) => {
    const weight = s.riskLevel === 'high' ? 3 : s.riskLevel === 'medium' ? 2 : 1;
    return sum + s.totalScore * weight;
  }, 0);

  const weightTotal = scores.reduce((sum, s) => {
    const weight = s.riskLevel === 'high' ? 3 : s.riskLevel === 'medium' ? 2 : 1;
    return sum + weight;
  }, 0);

  const overall = Math.round((weightedSum / weightTotal) * 10) / 10;

  return { score: overall, riskLevel: classifyRisk(overall) };
}
