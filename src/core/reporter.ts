// src/core/reporter.ts
// Formats CLI output using chalk for a clean, developer-friendly experience.

import chalk from 'chalk';
import semver from 'semver';
import type { ScanReport, ScoredPackage, Recommendation, RiskScoreBreakdown } from '../types/index.js';

// ─── Palette helpers ──────────────────────────────────────────────────────────

const c = {
  dim: chalk.dim,
  bold: chalk.bold,
  red: chalk.red,
  yellow: chalk.yellow,
  green: chalk.green,
  cyan: chalk.cyan,
  white: chalk.white,
  gray: chalk.gray,
  redBold: chalk.red.bold,
  yellowBold: chalk.yellow.bold,
  greenBold: chalk.green.bold,
  cyanBold: chalk.cyan.bold,
  bgRed: chalk.bgRed.white.bold,
  bgYellow: chalk.bgYellow.black.bold,
  bgGreen: chalk.bgGreen.black.bold,
};

const DIVIDER = c.dim('─'.repeat(50));

// ─── Score badge ─────────────────────────────────────────────────────────────

function scoreBadge(score: RiskScoreBreakdown): string {
  const formatted = score.totalScore.toFixed(1);
  switch (score.riskLevel) {
    case 'high':
      return `🔴 ${c.redBold(`${formatted} / 10`)} ${c.red('(High Risk)')}`;
    case 'medium':
      return `🟡 ${c.yellowBold(`${formatted} / 10`)} ${c.yellow('(Medium Risk)')}`;
    case 'safe':
      return `🟢 ${c.greenBold(`${formatted} / 10`)} ${c.green('(Safe)')}`;
  }
}

function overallBadge(score: number, level: 'high' | 'medium' | 'safe'): string {
  const formatted = score.toFixed(1);
  switch (level) {
    case 'high':
      return `${c.bgRed(` HIGH RISK `)} ${c.redBold(`${formatted} / 10`)}`;
    case 'medium':
      return `${c.bgYellow(` MEDIUM RISK `)} ${c.yellowBold(`${formatted} / 10`)}`;
    case 'safe':
      return `${c.bgGreen(` SAFE `)} ${c.greenBold(`${formatted} / 10`)}`;
  }
}

// ─── Score breakdown bar ─────────────────────────────────────────────────────

function miniBar(value: number): string {
  const filled = Math.round(value / 10 * 8);
  const empty = 8 - filled;
  const color = value >= 7 ? c.red : value >= 4 ? c.yellow : c.green;
  return color('█'.repeat(filled)) + c.dim('░'.repeat(empty));
}

// ─── Per-package block ────────────────────────────────────────────────────────

function formatPackageBlock(pkg: ScoredPackage, recommendations: Recommendation[]): string {
  const { analysis, score } = pkg;
  const { dependency, metadata, vulnerabilities, isAbandoned, hasInstallScript, isTyposquat, typosquatTarget, fetchError } = analysis;

  const lines: string[] = [];

  // Header: package name + version
  const installedVer = c.dim(`@${dependency.version}`);
  const latestVer = metadata?.latestVersion;
  const isOutdated = latestVer && semver.valid(dependency.version) && semver.valid(latestVer)
    ? semver.lt(dependency.version, latestVer)
    : false;

  const latestTag = isOutdated
    ? c.yellow(` → ${latestVer}`)
    : latestVer ? c.green(' ✓ latest') : '';

  lines.push(`\n📦 ${c.cyanBold(dependency.name)}${installedVer}${latestTag}`);

  // Dev dependency label
  if (dependency.isDev) {
    lines.push(`   ${c.dim('[devDependency]')}`);
  }

  // Description
  if (metadata?.description) {
    lines.push(`   ${c.dim(metadata.description.slice(0, 80))}`)
  }

  // ── Signals ────────────────────────────────────────────────────────────────

  if (fetchError) {
    lines.push(`   ${c.red('⚠')}  ${c.red('Failed to fetch metadata:')} ${c.dim(fetchError)}`);
  }

  // Vulnerabilities
  for (const vuln of vulnerabilities) {
    const sev = vuln.severity;
    const sevColor = sev === 'critical' || sev === 'high' ? c.red : c.yellow;
    const icon = sev === 'critical' || sev === 'high' ? '🔴' : '🟡';
    lines.push(`   ${icon} ${sevColor(`[${sev.toUpperCase()}]`)} ${vuln.title} — ${c.dim(vuln.id)}`);
    if (vuln.fixedInVersion) {
      lines.push(`      ${c.dim('Fix:')} ${c.green(`upgrade to ${vuln.fixedInVersion}`)}`);
    }
  }

  // Outdated
  if (isOutdated) {
    lines.push(`   ⚠️  ${c.yellow('Outdated')} (latest: ${latestVer})`);
  }

  // Abandoned
  if (isAbandoned) {
    const lastDate = metadata?.latestPublishedAt
      ? metadata.latestPublishedAt.toLocaleDateString('en-US', { year: 'numeric', month: 'short' })
      : 'unknown date';
    lines.push(`   🚩 ${c.yellow('Abandoned')} — last published ${lastDate}`);
  }

  // Maintainer count + download stats
  if (metadata && metadata.maintainerCount === 1) {
    lines.push(`   👤 ${c.yellow('Single maintainer')} — high bus-factor risk`);
  } else if (metadata && metadata.maintainerCount > 0) {
    lines.push(`   👥 ${c.dim(`${metadata.maintainerCount} maintainers`)}`);
  }
  if (metadata && metadata.weeklyDownloads > 0) {
    const dlFormatted = metadata.weeklyDownloads >= 1_000_000
      ? `${(metadata.weeklyDownloads / 1_000_000).toFixed(1)}M`
      : metadata.weeklyDownloads >= 1_000
      ? `${(metadata.weeklyDownloads / 1_000).toFixed(0)}k`
      : String(metadata.weeklyDownloads);
    lines.push(`   📥 ${c.dim(`${dlFormatted} weekly downloads`)}`);
  }

  // Install script
  if (hasInstallScript) {
    lines.push(`   🚨 ${c.red('Contains install script')} — potential malware vector`);
  }

  // Typo-squat
  if (isTyposquat && typosquatTarget) {
    lines.push(`   🎭 ${c.red('Possible typo-squat')} — similar to ${c.bold(typosquatTarget)}`);
  }

  // No issues
  const hasIssues = vulnerabilities.length > 0 || isAbandoned || hasInstallScript || isTyposquat || isOutdated || fetchError;
  if (!hasIssues) {
    lines.push(`   ${c.green('✓')}  ${c.dim('No issues detected')}`);
  }

  // ── Risk score ─────────────────────────────────────────────────────────────
  lines.push(`   ${c.dim('Risk:')} ${scoreBadge(score)}`);

  // ── Score breakdown (compact) ──────────────────────────────────────────────
  if (score.riskLevel !== 'safe') {
    lines.push(
      `   ${c.dim('Breakdown:')}` +
      ` Vuln ${miniBar(score.vulnerabilityScore)}` +
      ` Maint ${miniBar(score.maintainerRisk)}` +
      ` Age ${miniBar(score.activityRisk)}` +
      ` Anomaly ${miniBar(score.anomalyRisk)}`
    );
  }

  // ── Package recommendations ────────────────────────────────────────────────
  const pkgRecs = recommendations.filter(r => r.packageName === dependency.name);
  if (pkgRecs.length > 0) {
    lines.push(`   ${c.cyan('💡 Fix:')}`);
    for (const rec of pkgRecs) {
      lines.push(`      ${c.white('•')} ${rec.message}`);
      if (rec.command) {
        lines.push(`        ${c.dim('$')} ${c.green(rec.command)}`);
      }
    }
  }

  return lines.join('\n');
}

// ─── Summary table ────────────────────────────────────────────────────────────

function formatSummaryTable(report: ScanReport): string {
  const lines: string[] = [];
  const { scoredPackages } = report;

  const high = scoredPackages.filter(p => p.score.riskLevel === 'high').length;
  const medium = scoredPackages.filter(p => p.score.riskLevel === 'medium').length;
  const safe = scoredPackages.filter(p => p.score.riskLevel === 'safe').length;

  lines.push('\n' + DIVIDER);
  lines.push(c.bold('📊 Summary'));
  lines.push(DIVIDER);
  lines.push(`  Total scanned:   ${c.bold(report.totalDependencies.toString())} packages`);
  lines.push(`  🔴 High risk:    ${c.redBold(high.toString())}`);
  lines.push(`  🟡 Medium risk:  ${c.yellowBold(medium.toString())}`);
  lines.push(`  🟢 Safe:         ${c.greenBold(safe.toString())}`);

  return lines.join('\n');
}

// ─── Recommendations section ──────────────────────────────────────────────────

function formatRecommendations(recommendations: Recommendation[]): string {
  if (recommendations.length === 0) return '';

  const lines: string[] = [];
  lines.push('\n' + DIVIDER);
  lines.push(c.bold('💡 Recommendations'));
  lines.push(DIVIDER);

  // Group by type
  const updates = recommendations.filter(r => r.type === 'update');
  const removals = recommendations.filter(r => r.type === 'remove');
  const replacements = recommendations.filter(r => r.type === 'replace');
  const reviews = recommendations.filter(r => r.type === 'review');

  const groups: Array<[string, Recommendation[]]> = [
    ['Updates', updates],
    ['Replacements', replacements],
    ['Removals', removals],
    ['Manual Review', reviews],
  ];

  for (const [label, recs] of groups) {
    if (recs.length === 0) continue;
    lines.push(`\n  ${c.bold(label)}:`);
    for (const rec of recs) {
      lines.push(`    ${c.white('→')} ${c.bold(rec.packageName)}: ${rec.message}`);
      if (rec.command) {
        lines.push(`      ${c.dim('$')} ${c.green(rec.command)}`);
      }
    }
  }

  return lines.join('\n');
}

// ─── Public API ───────────────────────────────────────────────────────────────

/**
 * Formats and prints the full scan report to stdout.
 */
export function printReport(report: ScanReport): void {
  console.log('\n' + DIVIDER);
  console.log(c.bold(`🔍 Scan Report — ${report.projectPath}`));
  console.log(c.dim(`   Scanned at: ${report.scannedAt.toLocaleString()}`));
  console.log(DIVIDER);

  // Per-package blocks — sort by risk score descending
  const sorted = [...report.scoredPackages].sort((a, b) => b.score.totalScore - a.score.totalScore);
  for (const pkg of sorted) {
    console.log(formatPackageBlock(pkg, report.recommendations));
  }

  // Summary
  console.log(formatSummaryTable(report));

  // Overall score
  console.log('\n' + DIVIDER);
  console.log(`🧠 ${c.bold('Overall Risk Score:')} ${overallBadge(report.overallScore, report.riskLevel)}`);
  console.log(DIVIDER);

  // Recommendations
  if (report.recommendations.length > 0) {
    console.log(formatRecommendations(report.recommendations));
  }

  console.log('');
}

/**
 * Formats and prints a compact CI-friendly JSON report.
 */
export function printCiReport(report: ScanReport): void {
  const output = {
    scannedAt: report.scannedAt.toISOString(),
    projectPath: report.projectPath,
    overallScore: report.overallScore,
    riskLevel: report.riskLevel,
    passed: report.overallScore <= 5.0,
    totalDependencies: report.totalDependencies,
    packages: report.scoredPackages.map(pkg => ({
      name: pkg.analysis.dependency.name,
      version: pkg.analysis.dependency.version,
      riskScore: pkg.score.totalScore,
      riskLevel: pkg.score.riskLevel,
      vulnerabilities: pkg.analysis.vulnerabilities.map(v => ({
        id: v.id,
        severity: v.severity,
        title: v.title,
        fixedIn: v.fixedInVersion,
      })),
      isAbandoned: pkg.analysis.isAbandoned,
      hasInstallScript: pkg.analysis.hasInstallScript,
      isTyposquat: pkg.analysis.isTyposquat,
    })),
    recommendations: report.recommendations.map(r => ({
      package: r.packageName,
      type: r.type,
      message: r.message,
      command: r.command,
    })),
  };

  console.log(JSON.stringify(output, null, 2));
}

/**
 * Prints the fix plan to stdout.
 */
export function printFixPlan(report: ScanReport): void {
  const recs = report.recommendations.filter(r => r.command !== null);

  if (recs.length === 0) {
    console.log(c.green('\n✅ No automated fixes required! Your dependencies look healthy.\n'));
    return;
  }

  console.log('\n' + DIVIDER);
  console.log(c.bold('🔧 Fix Plan'));
  console.log(c.dim('   Run these commands to remediate identified issues:'));
  console.log(DIVIDER + '\n');

  for (const rec of recs) {
    console.log(`  📦 ${c.bold(rec.packageName)}`);
    console.log(`     ${rec.message}`);
    console.log(`     ${c.dim('$')} ${c.green(rec.command!)}\n`);
  }

  const manualReviews = report.recommendations.filter(r => r.command === null);
  if (manualReviews.length > 0) {
    console.log(DIVIDER);
    console.log(c.bold('  ⚠️  Manual review required:'));
    for (const rec of manualReviews) {
      console.log(`  • ${c.bold(rec.packageName)}: ${rec.message}`);
    }
    console.log('');
  }
}
