// src/core/parser.ts
// Reads package.json and lockfiles to resolve the dependency tree.

import fs from 'fs';
import path from 'path';
import { z } from 'zod';
import type { Dependency } from '../types/index.js';

// ─── Zod Schemas ────────────────────────────────────────────────────────────

const PackageJsonSchema = z.object({
  name: z.string().optional(),
  version: z.string().optional(),
  dependencies: z.record(z.string()).optional().default({}),
  devDependencies: z.record(z.string()).optional().default({}),
  peerDependencies: z.record(z.string()).optional().default({}),
});

const LockfilePackageSchema = z.object({
  version: z.string(),
  resolved: z.string().optional(),
  integrity: z.string().optional(),
  dev: z.boolean().optional(),
  dependencies: z.record(z.string()).optional(),
  engines: z.record(z.string()).optional(),
  scripts: z.record(z.string()).optional(),
});

const PackageLockSchema = z.object({
  lockfileVersion: z.number().optional(),
  packages: z.record(LockfilePackageSchema).optional(),
  dependencies: z.record(LockfilePackageSchema).optional(),
});

// ─── Types ───────────────────────────────────────────────────────────────────

type PackageJson = z.infer<typeof PackageJsonSchema>;
type PackageLock = z.infer<typeof PackageLockSchema>;

export interface ParseResult {
  projectName: string;
  projectVersion: string;
  projectPath: string;
  dependencies: Dependency[];
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

function readJsonFile<T>(filePath: string, schema: z.ZodType<T>): T | null {
  try {
    const raw = fs.readFileSync(filePath, 'utf-8');
    const parsed = JSON.parse(raw);
    const result = schema.safeParse(parsed);
    if (result.success) {
      return result.data;
    }
    console.warn(`[parser] Warning: ${filePath} failed schema validation. Using partial data.`);
    return parsed as T;
  } catch {
    return null;
  }
}

/**
 * Resolves installed versions from package-lock.json (v2/v3 preferred, v1 fallback).
 */
function resolveFromPackageLock(
  lock: PackageLock,
  deps: Record<string, string>,
  devDeps: Record<string, string>,
): Dependency[] {
  const resolved: Dependency[] = [];
  const allDeps: Array<[string, string, boolean]> = [
    ...Object.entries(deps).map<[string, string, boolean]>(([n, v]) => [n, v, false]),
    ...Object.entries(devDeps).map<[string, string, boolean]>(([n, v]) => [n, v, true]),
  ];

  for (const [name, range, isDev] of allDeps) {
    let installedVersion = range.replace(/^[\^~>=<]/, '').split(' ')[0];

    // Try lockfile v2/v3: `packages` field uses "node_modules/pkg" keys
    if (lock.packages) {
      const key = `node_modules/${name}`;
      const entry = lock.packages[key];
      if (entry?.version) {
        installedVersion = entry.version;
      }
    }

    // Fallback to lockfile v1: `dependencies` field
    if (lock.dependencies) {
      const entry = lock.dependencies[name];
      if (entry?.version) {
        installedVersion = entry.version;
      }
    }

    resolved.push({
      name,
      version: installedVersion,
      requestedRange: range,
      isDev,
    });
  }

  return resolved;
}

/**
 * Resolves installed versions from pnpm-lock.yaml (basic support).
 */
function resolveFromPnpmLock(
  lockContent: string,
  deps: Record<string, string>,
  devDeps: Record<string, string>,
): Dependency[] {
  const resolved: Dependency[] = [];
  const allDeps: Array<[string, string, boolean]> = [
    ...Object.entries(deps).map<[string, string, boolean]>(([n, v]) => [n, v, false]),
    ...Object.entries(devDeps).map<[string, string, boolean]>(([n, v]) => [n, v, true]),
  ];

  // Parse pnpm lockfile: look for "/{name}/{version}" or "/{name}@{version}" entries
  for (const [name, range, isDev] of allDeps) {
    let installedVersion = range.replace(/^[\^~>=<]/, '').split(' ')[0];

    // pnpm v6+ format: "/lodash/4.17.21:" or "/lodash@4.17.21:"
    const escapedName = name.replace(/\//g, '\\/').replace(/\./g, '\\.');
    const patterns = [
      new RegExp(`^\\/${escapedName}\\/(\\d[^:]+):`, 'm'),
      new RegExp(`^\\/${escapedName}@(\\d[^:]+):`, 'm'),
    ];

    for (const pattern of patterns) {
      const match = lockContent.match(pattern);
      if (match?.[1]) {
        installedVersion = match[1].trim();
        break;
      }
    }

    resolved.push({ name, version: installedVersion, requestedRange: range, isDev });
  }

  return resolved;
}

// ─── Public API ──────────────────────────────────────────────────────────────

/**
 * Parses the project's package.json and lockfile(s) from the given directory.
 * Resolves top-level direct dependencies (both prod and dev).
 */
export async function parseDependencies(projectDir: string): Promise<ParseResult> {
  const pkgPath = path.join(projectDir, 'package.json');

  if (!fs.existsSync(pkgPath)) {
    throw new Error(`No package.json found at: ${pkgPath}`);
  }

  const pkg = readJsonFile(pkgPath, PackageJsonSchema);
  if (!pkg) {
    throw new Error(`Failed to parse package.json at: ${pkgPath}`);
  }

  const deps = pkg.dependencies ?? {};
  const devDeps = pkg.devDependencies ?? {};

  let dependencies: Dependency[] = [];

  // ── Try package-lock.json ───────────────────────────────────────────────
  const pkgLockPath = path.join(projectDir, 'package-lock.json');
  if (fs.existsSync(pkgLockPath)) {
    const lock = readJsonFile(pkgLockPath, PackageLockSchema);
    if (lock) {
      dependencies = resolveFromPackageLock(lock, deps, devDeps);
    }
  }

  // ── Try pnpm-lock.yaml ──────────────────────────────────────────────────
  if (dependencies.length === 0) {
    const pnpmLockPath = path.join(projectDir, 'pnpm-lock.yaml');
    if (fs.existsSync(pnpmLockPath)) {
      const content = fs.readFileSync(pnpmLockPath, 'utf-8');
      dependencies = resolveFromPnpmLock(content, deps, devDeps);
    }
  }

  // ── Fallback: use ranges directly from package.json ─────────────────────
  if (dependencies.length === 0) {
    const allDeps: Array<[string, string, boolean]> = [
      ...Object.entries(deps).map<[string, string, boolean]>(([n, v]) => [n, v, false]),
      ...Object.entries(devDeps).map<[string, string, boolean]>(([n, v]) => [n, v, true]),
    ];
    dependencies = allDeps.map(([name, range, isDev]) => ({
      name,
      version: range.replace(/^[\^~>=<*]/, '').split(' ')[0] || '0.0.0',
      requestedRange: range,
      isDev,
    }));
  }

  return {
    projectName: pkg.name ?? path.basename(projectDir),
    projectVersion: pkg.version ?? '0.0.0',
    projectPath: projectDir,
    dependencies,
  };
}
