// src/core/analyzer.ts
// Fetches npm metadata and runs all detection signals.
//
// Real data sources (no mocks):
//   • Vulnerabilities  → npm advisory bulk API  (registry.npmjs.org)
//   • Weekly downloads → npm registry search API (registry.npmjs.org)
//   • Popular packages → npm registry search API, disk-cached 24 h

import fs from 'fs';
import os from 'os';
import path from 'path';
import pacote from 'pacote';
import regFetch from 'npm-registry-fetch';
import semver from 'semver';
import levenshtein from 'fast-levenshtein';
import type { Dependency, PackageMetadata, Vulnerability, AnalysisResult } from '../types/index.js';

// ─── npm Advisory API types ───────────────────────────────────────────────────

interface NpmAdvisory {
  id: number;
  url: string;
  title: string;
  severity: 'critical' | 'high' | 'moderate' | 'low';
  vulnerable_versions: string;    // semver range, e.g. ">=1.0.0 <1.2.6"
  cwe: string[];
  cvss: { score: number; vectorString: string };
}

// ─── Module-level caches (populated once per CLI run) ─────────────────────────

/** Keyed by package name → advisories that affect the installed version */
let advisoryCache: Map<string, NpmAdvisory[]> = new Map();

/** Set of popular package names for typo-squat detection */
let popularPackagesCache: Set<string> | null = null;

// ─── Disk cache helpers ───────────────────────────────────────────────────────

const DISK_CACHE_PATH = path.join(os.tmpdir(), 'secure-deps-check-popular.json');
const CACHE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours

function readDiskCache(): { packages: string[]; ts: number } | null {
  try {
    const raw = fs.readFileSync(DISK_CACHE_PATH, 'utf-8');
    const data = JSON.parse(raw) as { packages: string[]; ts: number };
    if (Date.now() - data.ts < CACHE_TTL_MS) return data;
  } catch {
    // cache miss or corrupt — return null
  }
  return null;
}

function writeDiskCache(packages: string[]): void {
  try {
    fs.writeFileSync(DISK_CACHE_PATH, JSON.stringify({ packages, ts: Date.now() }), 'utf-8');
  } catch {
    // non-fatal: disk cache is best-effort
  }
}

// ─── npm Advisory Bulk API ────────────────────────────────────────────────────

/**
 * Calls the npm registry advisory bulk endpoint ONCE for ALL dependencies.
 * Populates the module-level advisoryCache so individual analyzeDependency()
 * calls can do a simple O(1) lookup.
 *
 * Endpoint: POST https://registry.npmjs.org/-/npm/v1/security/advisories/bulk
 * Body:     { "pkg-name": ["installed-version"], ... }
 * Response: { "pkg-name": [NpmAdvisory, ...], ... }
 *           — server returns only advisories that affect the submitted version.
 */
export async function prefetchAdvisories(deps: Dependency[]): Promise<void> {
  advisoryCache = new Map();

  // Build request body: { name: [cleanVersion] }
  const body: Record<string, string[]> = {};
  for (const dep of deps) {
    const clean = semver.clean(dep.version) ?? dep.version;
    body[dep.name] = [clean];
  }

  try {
    // npm-registry-fetch inherits proxy/auth from npm_config_* env vars (same as pacote).
    // Passing body as a plain object triggers automatic JSON serialisation.
    const data = await regFetch.json('/-/npm/v1/security/advisories/bulk', {
      method: 'POST',
      body,
    }) as Record<string, NpmAdvisory[]>;

    for (const [name, advisories] of Object.entries(data)) {
      if (Array.isArray(advisories) && advisories.length > 0) {
        advisoryCache.set(name, advisories);
      }
    }
  } catch (err) {
    // Network error or registry down — degrade gracefully
    console.warn(`[analyzer] Advisory API unreachable: ${err instanceof Error ? err.message : err}`);
  }
}

// ─── Popular Packages (for typo-squat detection) ─────────────────────────────

/**
 * Returns a Set of popular npm package names.
 *
 * Strategy: page through npm registry search for common keywords and collect
 * all packages with >= 10k weekly downloads. Results are disk-cached for 24 h
 * so the network call only happens once per day.
 *
 * Falls back to SEED_POPULAR_PACKAGES if the network is unavailable.
 */
async function getPopularPackages(): Promise<Set<string>> {
  if (popularPackagesCache) return popularPackagesCache;

  // Try disk cache first
  const cached = readDiskCache();
  if (cached) {
    popularPackagesCache = new Set(cached.packages);
    return popularPackagesCache;
  }

  const names = new Set<string>();

  // Fetch several pages across different high-volume keyword buckets
  // Each page returns up to 250 packages sorted by download count
  const queries = [
    'keywords:javascript',
    'keywords:node',
    'keywords:utility',
    'keywords:framework',
    'keywords:cli',
  ];

  try {
    const pages = queries.map(q => fetchSearchPage(q, 250));
    const results = await Promise.all(pages);
    for (const page of results) {
      for (const name of page) names.add(name);
    }
  } catch {
    // Network unavailable — seed list handles this below
  }

  // Always seed with a known-stable baseline so typosquat detection
  // works even when the network call fails completely
  for (const name of SEED_POPULAR_PACKAGES) names.add(name);

  writeDiskCache([...names]);
  popularPackagesCache = names;
  return popularPackagesCache;
}

async function fetchSearchPage(query: string, size: number): Promise<string[]> {
  const endpoint = `/-/v1/search?text=${encodeURIComponent(query)}&size=${size}&from=0`;
  try {
    const data = await regFetch.json(endpoint) as {
      objects: Array<{
        package: { name: string };
        downloads?: { weekly: number };
      }>;
    };
    return data.objects
      .filter(o => (o.downloads?.weekly ?? 0) >= 10_000)
      .map(o => o.package.name);
  } catch {
    return [];
  }
}

/** Fallback seed — top npm packages by download count (stable, rarely changes) */
const SEED_POPULAR_PACKAGES: readonly string[] = [
  // Utilities
  'lodash', 'underscore', 'ramda', 'async', 'bluebird', 'rxjs', 'immutable', 'immer',
  'uuid', 'nanoid', 'semver', 'debug', 'ms',
  // CLI / terminal
  'chalk', 'commander', 'yargs', 'minimist', 'ora', 'inquirer', 'boxen', 'cli-progress',
  'glob', 'fast-glob', 'micromatch', 'rimraf', 'mkdirp', 'chokidar',
  // HTTP / networking
  'axios', 'node-fetch', 'got', 'superagent', 'request', 'needle', 'follow-redirects',
  'form-data', 'qs', 'mime', 'mime-types', 'cors', 'body-parser', 'compression',
  // Web frameworks
  'express', 'fastify', 'koa', 'hapi', 'next', 'nuxt', 'nest',
  'socket.io', 'ws', 'morgan', 'helmet',
  // Auth / security
  'passport', 'jsonwebtoken', 'bcrypt', 'argon2', 'crypto-js',
  // Frontend
  'react', 'react-dom', 'vue', 'angular', 'svelte',
  'tailwindcss', 'postcss', 'autoprefixer', 'sass', 'less',
  'classnames', 'clsx', 'styled-components',
  // Build tools
  'webpack', 'vite', 'rollup', 'esbuild', 'babel', 'swc',
  'typescript', 'eslint', 'prettier', 'ts-node',
  // Testing
  'jest', 'mocha', 'vitest', 'cypress', 'playwright', 'puppeteer',
  'chai', 'sinon', 'supertest',
  // Databases / ORMs
  'mongoose', 'sequelize', 'prisma', 'typeorm', 'knex',
  'redis', 'ioredis',
  // Data / files
  'moment', 'date-fns', 'luxon', 'dayjs',
  'csv-parse', 'xlsx', 'pdf-parse', 'xml2js',
  'sharp', 'jimp', 'multer',
  'tar', 'archiver', 'adm-zip', 'jszip',
  'cheerio', 'jsdom',
  // Logging
  'winston', 'pino', 'morgan', 'log4js', 'bunyan',
  // Validation
  'zod', 'joi', 'yup', 'ajv',
  // Process management
  'nodemon', 'pm2', 'forever', 'concurrently', 'cross-env',
  // Notoriously typo-squatted targets
  'left-pad', 'pad-left', 'is-odd', 'is-even', 'is-number',
  'event-stream', 'flatmap-stream',
  // lodash sub-packages
  'lodash.merge', 'lodash.get', 'lodash.set', 'lodash.clonedeep',
  'lodash.debounce', 'lodash.throttle',
  // Email
  'nodemailer',
  // Parsing
  'minimatch', 'picomatch', 'anymatch', 'readable-stream', 'through2',
  'dotenv', 'p-limit', 'p-queue', 'p-map',
];

// ─── Weekly Downloads ─────────────────────────────────────────────────────────

/**
 * Returns the real weekly download count for a package from the npm search API.
 * Returns 0 on failure (treated as "unknown / low" for typosquat scoring).
 */
async function fetchWeeklyDownloads(name: string): Promise<number> {
  try {
    const encoded = encodeURIComponent(name);
    const data = await regFetch.json(`/-/v1/search?text=${encoded}&size=3`) as {
      objects: Array<{
        package: { name: string };
        downloads?: { weekly: number };
      }>;
    };
    const match = data.objects.find(o => o.package.name === name);
    return match?.downloads?.weekly ?? 0;
  } catch {
    return 0;
  }
}

// ─── Vulnerability helpers ────────────────────────────────────────────────────

/**
 * Derives the first fixed version from an npm advisory's `vulnerable_versions`.
 *
 * Pattern matching:
 *   "<4.17.21"                   → "4.17.21"
 *   ">=1.0.0 <1.2.6"             → "1.2.6"
 *   "<2.6.7 || >=3.0.0 <3.1.1"  → "2.6.7"
 *   "<=4.17.23"                  → null  (no exclusive upper bound = no fix)
 */
function extractFixedVersion(vulnerableVersions: string): string | null {
  const match = vulnerableVersions.match(/<\s*(\d+\.\d+[\d.]*(?:-[\w.]+)?)/);
  return match ? match[1] : null;
}

/**
 * Extracts a clean advisory ID from the advisory URL.
 * "https://github.com/advisories/GHSA-xxxx" → "GHSA-xxxx"
 * Fallback: "NPM-12345"
 */
function extractAdvisoryId(url: string, id: number): string {
  const ghsaMatch = url.match(/(GHSA-[a-z0-9-]+)/i);
  return ghsaMatch ? ghsaMatch[1] : `NPM-${id}`;
}

/** Converts cached NpmAdvisory records into our internal Vulnerability type. */
function buildVulnerabilities(name: string): Vulnerability[] {
  const advisories = advisoryCache.get(name) ?? [];
  return advisories.map(adv => ({
    id: extractAdvisoryId(adv.url, adv.id),
    title: adv.title,
    severity: adv.severity,
    affectedVersionRange: adv.vulnerable_versions,
    fixedInVersion: extractFixedVersion(adv.vulnerable_versions),
    url: adv.url,
  }));
}

// ─── Abandonment ─────────────────────────────────────────────────────────────

function isAbandoned(lastPublished: Date | null): boolean {
  if (!lastPublished) return true;
  const twelveMonthsAgo = new Date();
  twelveMonthsAgo.setFullYear(twelveMonthsAgo.getFullYear() - 1);
  return lastPublished < twelveMonthsAgo;
}

// ─── Typo-squat detection ─────────────────────────────────────────────────────

async function checkTypoSquat(
  name: string,
  weeklyDownloads: number,
): Promise<{ isTyposquat: boolean; target: string | null }> {
  const popular = await getPopularPackages();

  // Exact match in popular set → legitimate
  if (popular.has(name)) return { isTyposquat: false, target: null };

  // High-traffic packages are not typo-squats
  if (weeklyDownloads >= 50_000) return { isTyposquat: false, target: null };

  // Very short names produce too many false positives
  if (name.length < 4) return { isTyposquat: false, target: null };

  // Strip npm scope prefix: "@org/pkg" → "pkg" for comparison
  const compareName = name.startsWith('@') ? (name.split('/')[1] ?? name) : name;

  for (const pop of popular) {
    // Skip if length difference alone rules out a typo
    if (Math.abs(compareName.length - pop.length) > 3) continue;

    const distance = levenshtein.get(compareName, pop);
    if (distance > 0 && distance <= 2) {
      return { isTyposquat: true, target: pop };
    }
  }

  return { isTyposquat: false, target: null };
}

// ─── Main Analyzer ────────────────────────────────────────────────────────────

export async function analyzeDependency(dep: Dependency): Promise<AnalysisResult> {
  try {
    // Fetch full package manifest from npm registry
    const manifest = await pacote.packument(dep.name, { fullMetadata: true });

    const latestVersion = manifest['dist-tags']?.latest ?? dep.version;
    const installedVersionData = manifest.versions?.[dep.version];
    const latestVersionData = manifest.versions?.[latestVersion];

    // Publish dates
    const publishTimes = (manifest as any).time ?? {};
    const installedPublishedAt = publishTimes[dep.version]
      ? new Date(publishTimes[dep.version])
      : null;
    const latestPublishedAt = publishTimes[latestVersion]
      ? new Date(publishTimes[latestVersion])
      : null;

    // Maintainers
    const maintainerCount = (manifest.maintainers ?? []).length;

    // Real weekly downloads from npm search API
    const weeklyDownloads = await fetchWeeklyDownloads(dep.name);

    // Install-script detection
    const scripts = installedVersionData?.scripts ?? {};
    const hasInstallScript =
      'install' in scripts ||
      'preinstall' in scripts ||
      'postinstall' in scripts;

    // Repository / homepage
    const repo = installedVersionData?.repository ?? latestVersionData?.repository;
    const repositoryUrl =
      typeof repo === 'string' ? repo
      : typeof repo === 'object' ? (repo as any).url ?? null
      : null;

    const metadata: PackageMetadata = {
      name: dep.name,
      installedVersion: dep.version,
      latestVersion,
      publishedAt: installedPublishedAt,
      latestPublishedAt,
      maintainerCount,
      weeklyDownloads,
      hasInstallScript,
      description: (installedVersionData?.description ?? (manifest as any).description ?? '') as string,
      repositoryUrl,
      homepage: (installedVersionData?.homepage ?? null) as string | null,
    };

    // Real vulnerabilities from the pre-fetched advisory cache
    const vulnerabilities = buildVulnerabilities(dep.name);

    const abandoned = isAbandoned(latestPublishedAt);
    const { isTyposquat, target } = await checkTypoSquat(dep.name, weeklyDownloads);

    return {
      dependency: dep,
      metadata,
      vulnerabilities,
      isAbandoned: abandoned,
      hasInstallScript,
      isTyposquat,
      typosquatTarget: target,
      fetchError: null,
    };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      dependency: dep,
      metadata: null,
      // Still surface pre-fetched vulnerabilities even if packument fails
      vulnerabilities: buildVulnerabilities(dep.name),
      isAbandoned: false,
      hasInstallScript: false,
      isTyposquat: false,
      typosquatTarget: null,
      fetchError: message,
    };
  }
}

/**
 * Orchestrates the full analysis pipeline:
 *  1. One batch POST to the advisory API for ALL packages (fills advisoryCache)
 *  2. Warms the popular packages cache (fills popularPackagesCache)
 *  3. Analyzes each package with bounded concurrency (5 at a time)
 */
export async function analyzeAll(
  dependencies: Dependency[],
  onProgress?: (name: string, index: number, total: number) => void,
): Promise<AnalysisResult[]> {
  const total = dependencies.length;

  // Step 1: single batch advisory fetch for all packages
  await prefetchAdvisories(dependencies);

  // Step 2: warm the popular-packages cache (network call once, then disk)
  await getPopularPackages();

  // Step 3: analyze with bounded concurrency — avoids overwhelming the registry
  const CONCURRENCY = 5;
  const results: AnalysisResult[] = new Array(total);

  for (let i = 0; i < total; i += CONCURRENCY) {
    const batch = dependencies.slice(i, i + CONCURRENCY);
    const settled = await Promise.all(
      batch.map(async (dep, batchIdx) => {
        const globalIdx = i + batchIdx;
        onProgress?.(dep.name, globalIdx, total);
        const result = await analyzeDependency(dep);
        return { idx: globalIdx, result };
      }),
    );
    for (const { idx, result } of settled) {
      results[idx] = result;
    }
  }

  return results;
}
