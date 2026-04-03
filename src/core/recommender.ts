// src/core/recommender.ts
// Generates actionable recommendations based on analysis results.

import semver from 'semver';
import type { ScoredPackage, Recommendation } from '../types/index.js';

// ─── Known alternatives (curated) ────────────────────────────────────────────

const ALTERNATIVES: Record<string, { name: string; reason: string }> = {
  moment: { name: 'date-fns', reason: 'smaller bundle, tree-shakeable, actively maintained' },
  'left-pad': { name: 'String.prototype.padStart()', reason: 'native JS method — no dependency needed' },
  request: { name: 'got or node-fetch', reason: 'request is deprecated' },
  'node-uuid': { name: 'uuid', reason: 'node-uuid is deprecated, use uuid instead' },
  'object-assign': { name: 'Object.assign()', reason: 'native JS method — no dependency needed' },
  mkdirp: { name: 'fs.mkdirSync with recursive: true', reason: 'native since Node.js 10' },
  rimraf: { name: 'fs.rmSync with recursive: true', reason: 'native since Node.js 14' },
  'is-odd': { name: 'n % 2 !== 0', reason: 'one-liner — no dependency needed' },
  'is-even': { name: 'n % 2 === 0', reason: 'one-liner — no dependency needed' },
  underscore: { name: 'lodash or native JS', reason: 'lodash is more feature-rich; consider native array/object methods' },
};

// ─── Generators ──────────────────────────────────────────────────────────────

function recommendForVulnerabilities(pkg: ScoredPackage): Recommendation[] {
  const recs: Recommendation[] = [];
  const { analysis } = pkg;
  const { metadata, vulnerabilities } = analysis;

  if (vulnerabilities.length === 0) return recs;

  const fixable = vulnerabilities.filter(v => v.fixedInVersion !== null);
  const unfixable = vulnerabilities.filter(v => v.fixedInVersion === null);

  if (fixable.length > 0) {
    // Find the highest fixed version across all fixable vulns
    const fixVersions = fixable
      .map(v => v.fixedInVersion!)
      .filter(v => semver.valid(v));

    const highestFix = fixVersions.reduce(
      (max, v) => (semver.gt(v, max) ? v : max),
      fixVersions[0] ?? '0.0.0',
    );

    const targetVersion = metadata?.latestVersion ?? highestFix;

    recs.push({
      packageName: analysis.dependency.name,
      type: 'update',
      message: `Update to ${targetVersion} to patch ${fixable.length} known ${fixable.length > 1 ? 'vulnerabilities' : 'vulnerability'} (${fixable.map(v => v.id).join(', ')})`,
      command: `npm install ${analysis.dependency.name}@${targetVersion}`,
    });
  }

  if (unfixable.length > 0) {
    const alt = ALTERNATIVES[analysis.dependency.name];
    if (alt) {
      recs.push({
        packageName: analysis.dependency.name,
        type: 'replace',
        message: `Replace with ${alt.name}: ${alt.reason}. (${unfixable.map(v => v.id).join(', ')} has no fix yet)`,
        command: `npm uninstall ${analysis.dependency.name} && npm install ${alt.name}`,
      });
    } else {
      recs.push({
        packageName: analysis.dependency.name,
        type: 'review',
        message: `${unfixable.map(v => v.id).join(', ')} has no available fix. Review usage and consider alternatives.`,
        command: null,
      });
    }
  }

  return recs;
}

function recommendForAbandonment(pkg: ScoredPackage): Recommendation[] {
  const { analysis } = pkg;
  if (!analysis.isAbandoned) return [];

  const alt = ALTERNATIVES[analysis.dependency.name];
  const lastUpdated = analysis.metadata?.latestPublishedAt;
  const age = lastUpdated
    ? `last updated ${Math.floor((Date.now() - lastUpdated.getTime()) / (1000 * 60 * 60 * 24 * 30))} months ago`
    : 'last update date unknown';

  if (alt) {
    return [
      {
        packageName: analysis.dependency.name,
        type: 'replace',
        message: `Package is abandoned (${age}). Replace with ${alt.name}: ${alt.reason}`,
        command: `npm uninstall ${analysis.dependency.name} && npm install ${alt.name}`,
      },
    ];
  }

  return [
    {
      packageName: analysis.dependency.name,
      type: 'review',
      message: `Package is abandoned (${age}). Evaluate whether it's still needed or find an alternative.`,
      command: `npm uninstall ${analysis.dependency.name}`,
    },
  ];
}

function recommendForInstallScript(pkg: ScoredPackage): Recommendation[] {
  const { analysis } = pkg;
  if (!analysis.hasInstallScript) return [];

  return [
    {
      packageName: analysis.dependency.name,
      type: 'review',
      message: `Contains a postinstall/preinstall script. Review the script before trusting this package in production.`,
      command: `npm show ${analysis.dependency.name} scripts`,
    },
  ];
}

function recommendForTypoSquat(pkg: ScoredPackage): Recommendation[] {
  const { analysis } = pkg;
  if (!analysis.isTyposquat || !analysis.typosquatTarget) return [];

  return [
    {
      packageName: analysis.dependency.name,
      type: 'review',
      message: `Possible typo-squat: "${analysis.dependency.name}" looks very similar to popular package "${analysis.typosquatTarget}". Verify this is intentional.`,
      command: null,
    },
  ];
}

function recommendUpdate(pkg: ScoredPackage): Recommendation[] {
  const { analysis } = pkg;
  const { metadata } = analysis;
  if (!metadata) return [];

  const installed = semver.clean(analysis.dependency.version);
  const latest = semver.clean(metadata.latestVersion);

  if (!installed || !latest) return [];
  if (semver.gte(installed, latest)) return [];
  if (analysis.vulnerabilities.length > 0) return []; // Already handled above

  // Only suggest updates for major/minor gaps — skip patch-only suggestions to reduce noise
  if (semver.major(latest) > semver.major(installed)) {
    return [
      {
        packageName: analysis.dependency.name,
        type: 'update',
        message: `Major update available: ${installed} → ${latest}. Review breaking changes before updating.`,
        command: `npm install ${analysis.dependency.name}@${latest}`,
      },
    ];
  }

  if (semver.minor(latest) > semver.minor(installed)) {
    return [
      {
        packageName: analysis.dependency.name,
        type: 'update',
        message: `Minor update available: ${installed} → ${latest}`,
        command: `npm install ${analysis.dependency.name}@latest`,
      },
    ];
  }

  return [];
}

// ─── Public API ───────────────────────────────────────────────────────────────

/**
 * Generates a deduplicated list of recommendations for a scored package.
 * Priorities: vulnerabilities > typo-squat > abandonment > install scripts > outdated.
 */
export function generateRecommendations(pkg: ScoredPackage): Recommendation[] {
  const all: Recommendation[] = [
    ...recommendForVulnerabilities(pkg),
    ...recommendForTypoSquat(pkg),
    ...recommendForAbandonment(pkg),
    ...recommendForInstallScript(pkg),
    ...recommendUpdate(pkg),
  ];

  // Deduplicate by type+package to avoid duplicate messages
  const seen = new Set<string>();
  return all.filter(r => {
    const key = `${r.packageName}:${r.type}:${r.message.slice(0, 40)}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export function generateAllRecommendations(packages: ScoredPackage[]): Recommendation[] {
  return packages.flatMap(generateRecommendations);
}
