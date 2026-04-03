// src/types/index.ts
// Shared type definitions across the entire CLI tool

export interface Dependency {
  name: string;
  version: string;      // Installed version (from lockfile or package.json)
  requestedRange: string; // e.g. "^4.17.20"
  isDev: boolean;
}

export interface PackageMetadata {
  name: string;
  installedVersion: string;
  latestVersion: string;
  publishedAt: Date | null;       // Date of the installed version's publish
  latestPublishedAt: Date | null; // Date of latest version publish
  maintainerCount: number;
  weeklyDownloads: number;
  hasInstallScript: boolean;
  description: string;
  repositoryUrl: string | null;
  homepage: string | null;
}

export interface Vulnerability {
  id: string;           // CVE ID or advisory ID
  title: string;
  severity: 'critical' | 'high' | 'moderate' | 'low';
  affectedVersionRange: string;
  fixedInVersion: string | null;
  url: string;
}

export interface AnalysisResult {
  dependency: Dependency;
  metadata: PackageMetadata | null;
  vulnerabilities: Vulnerability[];
  isAbandoned: boolean;          // Not updated in >12 months
  hasInstallScript: boolean;
  isTyposquat: boolean;
  typosquatTarget: string | null; // Which popular package it resembles
  fetchError: string | null;
}

export interface RiskScoreBreakdown {
  vulnerabilityScore: number;   // 0-10
  maintainerRisk: number;       // 0-10
  activityRisk: number;         // 0-10
  anomalyRisk: number;          // 0-10
  totalScore: number;           // 0-10 (weighted)
  riskLevel: 'high' | 'medium' | 'safe';
}

export interface ScoredPackage {
  analysis: AnalysisResult;
  score: RiskScoreBreakdown;
}

export interface Recommendation {
  packageName: string;
  type: 'update' | 'remove' | 'replace' | 'review';
  message: string;
  command: string | null;
}

export interface ScanReport {
  scannedAt: Date;
  projectPath: string;
  totalDependencies: number;
  scoredPackages: ScoredPackage[];
  recommendations: Recommendation[];
  overallScore: number;
  riskLevel: 'high' | 'medium' | 'safe';
}
