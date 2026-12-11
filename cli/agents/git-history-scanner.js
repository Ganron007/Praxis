/**
 * GitHistoryScanner Agent
 * ========================
 *
 * Scans git commit history for secrets that were committed
 * and later removed but remain in repository history.
 * These are the most dangerous secrets — developers think
 * they're deleted but they're still accessible.
 */

import { execSync, execFileSync, spawn } from 'child_process';
import path from 'path';
import { createHash } from 'crypto';
import { BaseAgent, createFinding } from './base-agent.js';
import { SECRET_PATTERNS, TEST_FILE_PATTERNS } from '../utils/patterns.js';
import { isPraxisIgnored } from '../core/scanner.js';
import { isDocumentedSecretExample } from '../utils/entropy.js';

// Compile a fast combined regex from all secret patterns
const FAST_SECRET_PATTERNS = SECRET_PATTERNS.map(p => ({
  rule: p.rule,
  title: p.title,
  regex: p.regex,
  severity: p.severity,
}));

export class GitHistoryScanner extends BaseAgent {
  constructor() {
    super('GitHistoryScanner', 'Scan git history for leaked secrets', 'history');
  }

  async analyze(context) {
    const { rootPath, options } = context;
    const findings = [];
    const seen = new Set();

    // Check if this is a git repository
    if (!this.isGitRepo(rootPath)) return [];

    // DES-08 follow-up: honor .praxisignore for diff paths, same as the
    // current-tree scanner — ignored trees (e.g. test fixtures with fake
    // secrets) must not resurface as history findings.
    const ignorePatterns = this._loadIgnorePatterns(rootPath);

    try {
      // Get recent commits (default: last 50, configurable)
      const maxCommits = options?.maxCommits || 50;
      const since = options?.since || null;

      const gitArgs = [
        '-C', rootPath, 'log', '--all',
        '--no-ext-diff', '--no-textconv',
        '--diff-filter=A', '--diff-filter=M',
        '-p', '--no-color',
        `--max-count=${parseInt(maxCommits, 10)}`,
      ];
      if (since) {
        gitArgs.push(`--since=${since}`);
      }

      // Stream git log line-by-line so multi-megabyte commit diffs (e.g. ML datasets)
      // never fail with spawnSync ENOBUFS.
      let currentFile = '';
      let currentCommit = '';
      let currentDate = '';

      const processLine = (line) => {
        if (line.startsWith('commit ')) {
          currentCommit = line.slice(7, 17);
        }
        if (line.startsWith('Date:')) {
          currentDate = line.slice(5).trim();
        }
        if (line.startsWith('diff --git ')) {
          const match = line.match(/diff --git a\/(.+) b\//);
          if (match) currentFile = match[1];
        }

        if (!line.startsWith('+') || line.startsWith('+++')) return;
        if (line.length > 8192) return;
        if (currentFile && ignorePatterns.length && isPraxisIgnored(path.join(rootPath, currentFile), rootPath, ignorePatterns)) return;
        if (options?.excludeTests && currentFile && TEST_FILE_PATTERNS.some(p => p.test(currentFile))) return;

        const addedLine = line.slice(1);
        for (const p of FAST_SECRET_PATTERNS) {
          p.regex.lastIndex = 0;
          let match;
          while ((match = p.regex.exec(addedLine)) !== null) {
            if (isDocumentedSecretExample(p.rule, match[0])) continue;
            const key = `${p.rule}:${createHash('sha256').update(match[0]).digest('hex')}`;
            if (seen.has(key)) continue;
            seen.add(key);
            const stillExists = this.existsInWorkingTree(rootPath, match[0]);

            findings.push(createFinding({
              file: path.join(rootPath, currentFile),
              line: 0,
              severity: stillExists ? p.severity : this.elevateSeverity(p.severity),
              category: 'history',
              rule: 'GIT_HISTORY_SECRET',
              title: `Historical Secret: ${p.title}`, // praxis-ignore AGENT_LOG_SECRET_KV — title template of a finding this scanner emits, not an agent definition
              description: stillExists
                ? `Secret found in current code AND in git history (commit ${currentCommit}).`
                : `Secret was removed from code but still exists in git history (commit ${currentCommit}, ${currentDate}). Anyone with repo access can retrieve it.`,
              matched: this.maskSecret(match[0]),
              cwe: 'CWE-798',
              owasp: 'A04:2025',
              confidence: 'high',
              fix: stillExists
                ? 'Remove from code, rotate the credential, then clean git history with BFG or git filter-repo'
                : 'Rotate this credential immediately, then clean history: npx bfg --replace-text passwords.txt',
            }));
          }
        }
      };

      await new Promise((resolve, reject) => {
        const child = spawn('git', gitArgs, {
          cwd: rootPath,
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let remainder = '';
        let stderr = '';
        let timedOut = false;
        const timer = setTimeout(() => {
          timedOut = true;
          try { child.kill(); } catch { /* ignore */ }
        }, 60000);

        child.stdout.setEncoding('utf8');
        child.stdout.on('data', (chunk) => {
          const combined = remainder + chunk;
          const parts = combined.split('\n');
          remainder = parts.pop() ?? '';
          for (const line of parts) processLine(line);
        });
        child.stderr.setEncoding('utf8');
        child.stderr.on('data', (chunk) => {
          if (stderr.length < 4096) stderr += chunk;
        });
        child.on('error', (err) => {
          clearTimeout(timer);
          reject(new Error(`Git history scan failed: ${err.message}`));
        });
        child.on('close', (code) => {
          clearTimeout(timer);
          if (remainder) processLine(remainder);
          if (timedOut) {
            reject(new Error('Git history scan failed: timed out after 60s'));
          } else if (code !== 0) {
            reject(new Error(`Git history scan failed: git exited ${code}${stderr ? `: ${stderr.trim().slice(0, 200)}` : ''}`));
          } else {
            resolve();
          }
        });
      });

      return findings;

    } catch (err) {
      // Let the orchestrator mark this scanner incomplete instead of clean.
      throw new Error(`GitHistoryScanner incomplete: ${err.message}`, { cause: err });
    }
  }

  isGitRepo(dir) {
    try {
      execSync('git rev-parse --is-inside-work-tree', { cwd: dir, stdio: 'pipe' });
      return true;
    } catch {
      return false;
    }
  }

  existsInWorkingTree(rootPath, secret) {
    try {
      const result = execFileSync('git', [
        '-C', rootPath, 'grep', '-F', '-l', secret
      ], {
        cwd: rootPath,
        encoding: 'utf-8',
        timeout: 5000,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      return result.trim().length > 0;
    } catch {
      return false;
    }
  }

  elevateSeverity(sev) {
    // Secrets in history-only are MORE dangerous (developer thinks they're gone)
    if (sev === 'medium') return 'high';
    if (sev === 'high') return 'critical';
    return sev;
  }

  maskSecret(secret) {
    return `${String(secret || '').slice(0, 3)}***`;
  }
}

export default GitHistoryScanner;
