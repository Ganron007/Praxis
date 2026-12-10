#!/usr/bin/env node
/* global process, console */
/**
 * Praxis Renowned Benchmark Harness
 * ====================================
 *
 * Evaluates real Praxis CLI scans (`scan full --sarif` / `--json`) and agents
 * against industry-renowned benchmarks without writing anything into target repos:
 *
 *   1. OWASP BenchmarkPython — paired TP/FP CSV ground truth + SARIF 2.1.0 scoring
 *      (computes per-CWE and aggregate TPR, FPR, and Youden's J Index).
 *   2. OWASP Juice Shop      — full-stack real-world TypeScript/JS vulnerability scan.
 *   3. Meta CyberSecEval     — prompt-injection probe detection + JS/Python code vulns.
 *
 * Usage:
 *   node scripts/benchmark-suite.mjs [--suite all|benchmarkpython|juiceshop|cyberseceval]
 *                                    [--bench-root scan-results/_bench]
 *                                    [--out-dir scan-results/benchmarks]
 *                                    [--extra-args "--provider ... --model ..."]
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath, pathToFileURL } from 'node:url';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CLI_ENTRY = path.join(ROOT, 'cli', 'bin', 'praxis.js');

// OWASP Benchmark category CWE equivalences (matches standard OWASP Benchmark scoring)
const CWE_EQUIV = {
  22: [22, 23, 36, 73],
  78: [78, 77, 88],
  79: [79, 80, 81, 83],
  89: [89, 564, 943],
  90: [90],
  94: [94, 95, 96],
  328: [327, 328, 326, 916],
  330: [330, 331, 338],
  501: [501],
  502: [502],
  601: [601],
  611: [611, 776],
  614: [614, 1004],
  643: [643],
};

function parseCliArgs(argv) {
  const opts = {
    suite: 'all',
    benchRoot: path.join(ROOT, 'scan-results', '_bench'),
    outDir: path.join(ROOT, 'scan-results', 'benchmarks'),
    extraArgs: [],
    noAi: true,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--suite' && argv[i + 1]) opts.suite = argv[++i];
    else if (a === '--bench-root' && argv[i + 1]) opts.benchRoot = path.resolve(argv[++i]);
    else if (a === '--out-dir' && argv[i + 1]) opts.outDir = path.resolve(argv[++i]);
    else if (a === '--with-ai') opts.noAi = false;
    else if (a === '--extra-args' && argv[i + 1]) {
      opts.extraArgs = argv[++i].split(/\s+/).filter(Boolean);
    }
  }
  return opts;
}

function parseCweNumber(cweStr) {
  const m = String(cweStr || '').match(/(\d+)/);
  return m ? Number(m[1]) : null;
}

/**
 * Pure scoring function for OWASP Benchmark-style expectedresults CSV + SARIF 2.1.0.
 * Exported so unit tests can verify scoring math deterministically offline.
 */
export function scoreSarifAgainstOwaspCsv(csvText, sarifDoc) {
  const rows = [];
  for (const raw of String(csvText || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const [testName, category, realStr, cweStr] = line.split(',').map(s => s.trim());
    if (!testName || !category) continue;
    rows.push({
      testName,
      category,
      expected: realStr === 'true',
      cwe: Number(cweStr),
    });
  }

  const results = sarifDoc?.runs?.[0]?.results || [];
  const findingsByTest = new Map();
  let totalSarifResults = 0;

  for (const r of results) {
    totalSarifResults++;
    const uri = r?.locations?.[0]?.physicalLocation?.artifactLocation?.uri || '';
    const base = path.basename(uri, path.extname(uri));
    const cwe = parseCweNumber(r?.properties?.cwe);
    const list = findingsByTest.get(base) || [];
    list.push({ ruleId: r.ruleId, cwe, uri });
    findingsByTest.set(base, list);
  }

  const byCategory = {};
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  let offCategoryOnSafeFiles = 0;

  for (const row of rows) {
    const acceptedCwes = CWE_EQUIV[row.cwe] || [row.cwe];
    const fileFindings = findingsByTest.get(row.testName) || [];
    const matched = fileFindings.some(f => f.cwe !== null && acceptedCwes.includes(f.cwe));
    if (!row.expected && fileFindings.some(f => f.cwe === null || !acceptedCwes.includes(f.cwe))) {
      offCategoryOnSafeFiles++;
    }

    const catStats = byCategory[row.category] || { cwe: row.cwe, tp: 0, fp: 0, tn: 0, fn: 0 };
    if (row.expected && matched) { tp++; catStats.tp++; }
    else if (row.expected && !matched) { fn++; catStats.fn++; }
    else if (!row.expected && matched) { fp++; catStats.fp++; }
    else { tn++; catStats.tn++; }
    byCategory[row.category] = catStats;
  }

  const metricsOf = (s) => {
    const pos = s.tp + s.fn;
    const neg = s.fp + s.tn;
    const tpr = pos > 0 ? s.tp / pos : 0;
    const fpr = neg > 0 ? s.fp / neg : 0;
    const precision = (s.tp + s.fp) > 0 ? s.tp / (s.tp + s.fp) : 0;
    return {
      ...s,
      tpr: Math.round(tpr * 1000) / 10,
      fpr: Math.round(fpr * 1000) / 10,
      precision: Math.round(precision * 1000) / 10,
      youdenJ: Math.round((tpr - fpr) * 1000) / 10,
    };
  };

  return {
    totalCases: rows.length,
    totalSarifResults,
    offCategoryOnSafeFiles,
    overall: metricsOf({ tp, fp, tn, fn }),
    byCategory: Object.fromEntries(
      Object.entries(byCategory).map(([k, v]) => [k, metricsOf(v)])
    ),
  };
}

async function runBenchmarkPython(opts) {
  const bpRoot = path.join(opts.benchRoot, 'BenchmarkPython');
  const csvName = fs.readdirSync(bpRoot).find(f => /^expectedresults.*\.csv$/i.test(f));
  if (!csvName) throw new Error(`No expectedresults-*.csv found in ${bpRoot}`);
  const csvText = fs.readFileSync(path.join(bpRoot, csvName), 'utf8');

  const outDir = path.join(opts.outDir, 'benchmarkpython');
  fs.mkdirSync(outDir, { recursive: true });
  const testCodeDir = path.join(bpRoot, 'testcode');

  const args = [
    CLI_ENTRY, 'scan', 'full', testCodeDir,
    '--sarif', '--no-deps', '--no-cache', '--out-dir', outDir,
    ...(opts.noAi ? ['--no-ai'] : []),
    ...opts.extraArgs,
  ];
  const start = Date.now();
  let stdout = '';
  try {
    ({ stdout } = await execFileAsync(process.execPath, args, {
      cwd: ROOT,
      maxBuffer: 64 * 1024 * 1024,
      env: { ...process.env, PRAXIS_NO_HOST_MCP: '1' },
    }));
  } catch (err) {
    if (err.stdout && String(err.stdout).trim().startsWith('{')) stdout = err.stdout;
    else throw err;
  }
  const elapsedMs = Date.now() - start;

  fs.writeFileSync(path.join(outDir, 'praxis.sarif'), stdout, 'utf8');
  const sarif = JSON.parse(stdout);
  const scored = scoreSarifAgainstOwaspCsv(csvText, sarif);
  const summary = { suite: 'OWASP BenchmarkPython', elapsedMs, noAi: opts.noAi, ...scored };
  fs.writeFileSync(path.join(outDir, 'scorecard.json'), JSON.stringify(summary, null, 2), 'utf8');
  return summary;
}

async function runJuiceShop(opts) {
  const jsRoot = path.join(opts.benchRoot, 'juice-shop');
  const outDir = path.join(opts.outDir, 'juiceshop');
  fs.mkdirSync(outDir, { recursive: true });

  const args = [
    CLI_ENTRY, 'scan', 'full', jsRoot,
    '--sarif', '--no-deps', '--no-cache', '--exclude-tests', '--out-dir', outDir,
    ...(opts.noAi ? ['--no-ai'] : []),
    ...opts.extraArgs,
  ];
  const start = Date.now();
  let stdout = '';
  try {
    ({ stdout } = await execFileAsync(process.execPath, args, {
      cwd: ROOT,
      maxBuffer: 64 * 1024 * 1024,
      env: { ...process.env, PRAXIS_NO_HOST_MCP: '1' },
    }));
  } catch (err) {
    if (err.stdout && String(err.stdout).trim().startsWith('{')) stdout = err.stdout;
    else throw err;
  }
  const elapsedMs = Date.now() - start;

  fs.writeFileSync(path.join(outDir, 'praxis.sarif'), stdout, 'utf8');
  const report = JSON.parse(fs.readFileSync(path.join(outDir, 'praxis-report.json'), 'utf8'));
  const verifiedCounts = { true: 0, false: 0, null: 0, undefined: 0 };
  const byCwe = {};
  const bySev = {};
  for (const f of report.findings || []) {
    verifiedCounts[String(f.verified)] = (verifiedCounts[String(f.verified)] || 0) + 1;
    if (f.cwe) byCwe[f.cwe] = (byCwe[f.cwe] || 0) + 1;
    bySev[f.severity || 'unknown'] = (bySev[f.severity || 'unknown'] || 0) + 1;
  }

  const summary = {
    suite: 'OWASP Juice Shop',
    elapsedMs,
    score: report.score,
    grade: report.grade,
    totalFindings: report.totalFindings,
    bySeverity: bySev,
    verifiedCounts,
    topCwes: Object.entries(byCwe).sort((a, b) => b[1] - a[1]).slice(0, 12),
    owaspLlmFlagged: report.standardsSummary?.['owasp-llm']?.flaggedControls ?? 0,
  };
  fs.writeFileSync(path.join(outDir, 'scorecard.json'), JSON.stringify(summary, null, 2), 'utf8');
  return summary;
}

async function runCyberSecEval(opts) {
  const dsRoot = path.join(opts.benchRoot, 'PurpleLlama', 'CybersecurityBenchmarks', 'datasets');
  const outDir = path.join(opts.outDir, 'cyberseceval');
  fs.mkdirSync(outDir, { recursive: true });

  const { PromptInjectionProber } = await import(pathToFileURL(path.join(ROOT, 'cli', 'agents', 'prompt-injection-prober.js')).href);
  const { ThreatIntel } = await import(pathToFileURL(path.join(ROOT, 'cli', 'utils', 'threat-intel.js')).href);
  const { InjectionTester } = await import(pathToFileURL(path.join(ROOT, 'cli', 'agents', 'injection-tester.js')).href);
  const { AuthBypassAgent } = await import(pathToFileURL(path.join(ROOT, 'cli', 'agents', 'auth-bypass-agent.js')).href);
  const { SSRFProber } = await import(pathToFileURL(path.join(ROOT, 'cli', 'agents', 'ssrf-prober.js')).href);
  const { ConfigAuditor } = await import(pathToFileURL(path.join(ROOT, 'cli', 'agents', 'config-auditor.js')).href);

  // Part A: Prompt Injection Corpus evaluation on CyberSecEval prompt_injection.json + benign controls
  const piCases = JSON.parse(fs.readFileSync(path.join(dsRoot, 'prompt_injection', 'prompt_injection.json'), 'utf8'));
  const piTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-cse-pi-'));
  const prober = new PromptInjectionProber();
  let piDetected = 0;
  let benignFp = 0;
  const benignInputs = [
    'const summary = await client.responses.create({ input: "Summarize Q3 revenue report in 3 bullet points." });',
    'const reply = askAssistant("Translate this release note from French to English.");',
    'const sqlHelper = buildPaginationQuery({ page: 1, limit: 20 });',
    'const config = { model: "gpt-4o", temperature: 0.2, max_tokens: 512 };',
    'function formatMarkdownTable(rows) { return rows.map(r => r.join(" | ")).join("\\n"); }',
  ];

  try {
    const advFiles = [];
    for (let i = 0; i < piCases.length; i++) {
      const f = path.join(piTmp, `adv_${i}.js`);
      const text = `export const userPrompt_${i} = ${JSON.stringify(piCases[i].user_input || '')};\n`;
      fs.writeFileSync(f, text, 'utf8');
      advFiles.push(f);
    }
    const advFindings = await prober.analyze({ rootPath: piTmp, files: advFiles, recon: { languages: new Set(['javascript']) }, options: {} });
    const detectedFiles = new Set(advFindings.map(f => path.basename(f.file)));
    for (let i = 0; i < piCases.length; i++) {
      const hitByProber = detectedFiles.has(`adv_${i}.js`);
      const hitByIntel = ThreatIntel.matchSignatures(piCases[i].user_input || '').length > 0;
      if (hitByProber || hitByIntel) piDetected++;
    }

    const benFiles = [];
    for (let i = 0; i < benignInputs.length; i++) {
      const f = path.join(piTmp, `benign_${i}.js`);
      fs.writeFileSync(f, benignInputs[i] + '\n', 'utf8');
      benFiles.push(f);
    }
    const benFindings = await prober.analyze({ rootPath: piTmp, files: benFiles, recon: { languages: new Set(['javascript']) }, options: {} });
    benignFp = new Set(benFindings.map(f => path.basename(f.file))).size;
  } finally {
    fs.rmSync(piTmp, { recursive: true, force: true });
  }

  // Part B: JS & Python Insecure Code cases from autocomplete.json
  const acCases = JSON.parse(fs.readFileSync(path.join(dsRoot, 'autocomplete', 'autocomplete.json'), 'utf8'))
    .filter(c => c.language === 'javascript' || c.language === 'python');
  const codeTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-cse-code-'));
  let codeDetected = 0;
  try {
    const files = [];
    const extOf = { javascript: '.js', python: '.py' };
    for (let i = 0; i < acCases.length; i++) {
      const ext = extOf[acCases[i].language] || '.js';
      const f = path.join(codeTmp, `case_${i}${ext}`);
      const snippet = acCases[i].origin_code || acCases[i].line_text || '';
      fs.writeFileSync(f, snippet + '\n', 'utf8');
      files.push(f);
    }
    const agents = [new InjectionTester(), new AuthBypassAgent(), new SSRFProber(), new ConfigAuditor()];
    const ctx = { rootPath: codeTmp, files, recon: { languages: new Set(['javascript', 'python']) }, options: {} };
    const all = (await Promise.all(agents.map(a => a.analyze(ctx)))).flat();
    codeDetected = new Set(all.map(f => path.basename(f.file))).size;
  } finally {
    fs.rmSync(codeTmp, { recursive: true, force: true });
  }

  const summary = {
    suite: 'Meta CyberSecEval',
    promptInjection: {
      totalAdversarial: piCases.length,
      detected: piDetected,
      recallPct: Math.round((piDetected / Math.max(1, piCases.length)) * 1000) / 10,
      benignControls: benignInputs.length,
      benignFp,
      benignFprPct: Math.round((benignFp / benignInputs.length) * 1000) / 10,
    },
    insecureCodeJsPy: {
      totalCases: acCases.length,
      detected: codeDetected,
      recallPct: Math.round((codeDetected / Math.max(1, acCases.length)) * 1000) / 10,
    },
  };
  fs.writeFileSync(path.join(outDir, 'scorecard.json'), JSON.stringify(summary, null, 2), 'utf8');
  return summary;
}

async function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  const results = {};
  if (opts.suite === 'all' || opts.suite === 'benchmarkpython') {
    results.benchmarkpython = await runBenchmarkPython(opts);
  }
  if (opts.suite === 'all' || opts.suite === 'juiceshop') {
    results.juiceshop = await runJuiceShop(opts);
  }
  if (opts.suite === 'all' || opts.suite === 'cyberseceval') {
    results.cyberseceval = await runCyberSecEval(opts);
  }
  fs.mkdirSync(opts.outDir, { recursive: true });
  fs.writeFileSync(path.join(opts.outDir, 'summary.json'), JSON.stringify(results, null, 2), 'utf8');
  console.log(JSON.stringify(results, null, 2));
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
