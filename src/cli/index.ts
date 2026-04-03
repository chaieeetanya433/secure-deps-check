#!/usr/bin/env node
// src/cli/index.ts
// CLI entry point using Commander.

import { Command } from 'commander';
import chalk from 'chalk';
import ora from 'ora';
import path from 'path';
import { parseDependencies } from '../core/parser.js';
import { analyzeAll } from '../core/analyzer.js';
import { scorePackage, computeOverallScore } from '../core/scorer.js';
import { generateAllRecommendations } from '../core/recommender.js';
import { printReport, printCiReport, printFixPlan } from '../core/reporter.js';
import type { ScanReport, ScoredPackage } from '../types/index.js';

// ─── Shared scan logic ────────────────────────────────────────────────────────

async function runScan(targetDir: string, options: { silent?: boolean } = {}): Promise<ScanReport> {
  const spinner = options.silent ? null : ora({ text: chalk.cyan('📦 Parsing dependencies...'), spinner: 'dots' }).start();

  // 1. Parse
  const parseResult = await parseDependencies(targetDir);

  if (!options.silent) {
    spinner?.succeed(chalk.green(`Found ${parseResult.dependencies.length} dependencies in ${parseResult.projectName}`));
  }

  const fetchSpinner = options.silent ? null : ora({ text: chalk.cyan('🔍 Fetching metadata from npm registry...'), spinner: 'dots' }).start();

  let completed = 0;
  const total = parseResult.dependencies.length;

  // 2. Analyze
  const analysisResults = await analyzeAll(
    parseResult.dependencies,
    (name, index) => {
      completed = index + 1;
      if (fetchSpinner && !options.silent) {
        fetchSpinner.text = chalk.cyan(`🔍 Analyzing ${chalk.bold(name)} (${completed}/${total})...`);
      }
    },
  );

  if (!options.silent) {
    fetchSpinner?.succeed(chalk.green(`Metadata fetched for ${total} packages`));
  }

  // 3. Score
  const scoredPackages: ScoredPackage[] = analysisResults.map(analysis => ({
    analysis,
    score: scorePackage(analysis),
  }));

  // 4. Overall score
  const { score: overallScore, riskLevel } = computeOverallScore(scoredPackages.map(p => p.score));

  // 5. Recommendations
  const recommendations = generateAllRecommendations(scoredPackages);

  return {
    scannedAt: new Date(),
    projectPath: targetDir,
    totalDependencies: total,
    scoredPackages,
    recommendations,
    overallScore,
    riskLevel,
  };
}

// ─── CLI setup ────────────────────────────────────────────────────────────────

const program = new Command();

program
  .name('secure-deps-check')
  .description(chalk.cyan('🛡️  Actionable security insights for your Node.js dependencies'))
  .version('1.0.0', '-v, --version', 'Output the current version')
  .option('-d, --dir <path>', 'Path to project directory', process.cwd());

// ── scan command ─────────────────────────────────────────────────────────────

program
  .command('scan')
  .alias('s')
  .description('Run a full security scan of your dependencies (default)')
  .option('--dev', 'Include devDependencies in analysis', false)
  .option('--no-dev', 'Exclude devDependencies from analysis')
  .action(async (_options, cmd) => {
    const targetDir = path.resolve(cmd.parent?.opts().dir ?? process.cwd());

    console.log(chalk.bold.cyan('\n🛡️  secure-deps-check — Security Scan'));
    console.log(chalk.dim(`   Project: ${targetDir}\n`));

    try {
      const report = await runScan(targetDir);
      printReport(report);
    } catch (err) {
      console.error(chalk.red(`\n❌ Scan failed: ${err instanceof Error ? err.message : String(err)}\n`));
      process.exit(1);
    }
  });

// ── fix command ──────────────────────────────────────────────────────────────

program
  .command('fix')
  .alias('f')
  .description('Show remediation commands for all identified issues')
  .action(async (_options, cmd) => {
    const targetDir = path.resolve(cmd.parent?.opts().dir ?? process.cwd());

    console.log(chalk.bold.cyan('\n🛠️  secure-deps-check — Fix Mode'));
    console.log(chalk.dim(`   Project: ${targetDir}`));
    console.log(chalk.dim('   Scanning first to identify issues...\n'));

    try {
      const report = await runScan(targetDir);

      if (report.recommendations.length === 0) {
        console.log(chalk.green('\n✅ Nothing to fix! All dependencies look healthy.\n'));
        return;
      }

      printFixPlan(report);

      // Show overall risk after recommendations
      const levelColor = report.riskLevel === 'high' ? chalk.red : report.riskLevel === 'medium' ? chalk.yellow : chalk.green;
      console.log(chalk.dim('─'.repeat(50)));
      console.log(`Overall Risk Score: ${levelColor.bold(`${report.overallScore.toFixed(1)} / 10`)}\n`);
    } catch (err) {
      console.error(chalk.red(`\n❌ Fix failed: ${err instanceof Error ? err.message : String(err)}\n`));
      process.exit(1);
    }
  });

// ── ci command ───────────────────────────────────────────────────────────────

program
  .command('ci')
  .description('CI mode: outputs JSON, exits with code 1 if overall risk > 5.0')
  .option('--threshold <score>', 'Risk score threshold for failure (default: 5.0)', '5.0')
  .action(async (options, cmd) => {
    const targetDir = path.resolve(cmd.parent?.opts().dir ?? process.cwd());
    const threshold = parseFloat(options.threshold);

    try {
      const report = await runScan(targetDir, { silent: true });
      printCiReport(report);

      if (report.overallScore > threshold) {
        process.exit(1);
      }
      process.exit(0);
    } catch (err) {
      const errorOutput = {
        error: true,
        message: err instanceof Error ? err.message : String(err),
        scannedAt: new Date().toISOString(),
      };
      console.log(JSON.stringify(errorOutput, null, 2));
      process.exit(1);
    }
  });

// ─── Default command (no subcommand = scan) ───────────────────────────────────

program.action(async (_options, cmd) => {
  const targetDir = path.resolve(cmd.opts().dir ?? process.cwd());

  console.log(chalk.bold.cyan('\n🛡️  secure-deps-check — Security Scan'));
  console.log(chalk.dim(`   Project: ${targetDir}\n`));

  try {
    const report = await runScan(targetDir);
    printReport(report);
  } catch (err) {
    console.error(chalk.red(`\n❌ Scan failed: ${err instanceof Error ? err.message : String(err)}\n`));
    process.exit(1);
  }
});

program.parse(process.argv);
