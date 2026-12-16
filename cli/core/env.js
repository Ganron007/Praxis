/**
 * User environment loading (CFG-01)
 * =================================
 *
 * Precedence (highest first):
 *   1. Real `process.env` (CI secrets, `op run`, direnv, shell exports)
 *   2. `<cwd>/.env` — the operator's own working directory
 *   3. `~/.praxis/.env` — global user config (for `npm install -g` users)
 *
 * Existing real env vars are never overridden. The non-secret source of
 * each loaded variable is tracked in memory (`env`, `cwd:.env`,
 * `global:~/.praxis/.env`) so `describeLlmConfig` can show exactly where
 * configuration came from without ever exposing values.
 *
 * A scanned target repo's `.env` is deliberately NOT loaded here or by
 * provider detection: keys must never be silently consumed from an
 * untrusted target directory (see llm-provider.js rootPath guards).
 */

import fs from 'fs';
import os from 'os';
import path from 'path';

const varSources = new Map();

export function getGlobalEnvPath() {
  const home = process.env.PRAXIS_HOME || os.homedir();
  return path.join(home, '.praxis', '.env');
}

/** Non-secret provenance of an env var: 'env' | 'cwd:.env' | 'global:~/.praxis/.env' | 'none'. */
export function getEnvSource(key) {
  const tracked = varSources.get(key);
  // Tracked provenance only applies while the value is exactly the loaded
  // one; externally-set/changed values fall back to 'env'.
  if (tracked && tracked.val === process.env[key]) return tracked.source;
  return process.env[key] !== undefined ? 'env' : 'none';
}

function parseEnvEntries(content) {
  const entries = [];
  for (const line of String(content || '').split('\n')) {
    const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
    if (!m) continue;
    const key = m[1];
    let val = m[2].trim();
    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      val = val.slice(1, -1);
    }
    entries.push({ key, val });
  }
  return entries;
}

function applyEnvFile(envPath, sourceLabel) {
  try {
    if (!fs.existsSync(envPath)) return false;
    const entries = parseEnvEntries(fs.readFileSync(envPath, 'utf-8'));
    for (const { key, val } of entries) {
      if (process.env[key] === undefined || process.env[key] === '') {
        process.env[key] = val;
        varSources.set(key, { source: sourceLabel, val });
      } else if (!varSources.has(key)) {
        varSources.set(key, { source: 'env', val: process.env[key] });
      }
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Load user env with safe precedence: real process.env > cwd/.env >
 * ~/.praxis/.env. Returns true if any file was loaded. Never overrides
 * variables already set in the real environment.
 */
export function loadUserEnv(cwd = process.cwd()) {
  let loaded = false;
  if (cwd) loaded = applyEnvFile(path.join(cwd, '.env'), 'cwd:.env') || loaded;
  loaded = applyEnvFile(getGlobalEnvPath(), 'global:~/.praxis/.env') || loaded;
  return loaded;
}

/** Back-compat single-file loader (legacy callers/tests). */
export function loadDotEnv(rootPath) {
  try {
    return applyEnvFile(path.join(rootPath, '.env'), 'cwd:.env');
  } catch {
    return false;
  }
}

/**
 * Write `~/.praxis/.env` (0600 on POSIX) from a plain entries object.
 * Parent dir is created 0700. Returns the path written. Values are never
 * logged here; callers own the secret material.
 */
export function writeGlobalEnv(entries = {}) {
  const envPath = getGlobalEnvPath();
  const dir = path.dirname(envPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const merged = {};
  try {
    if (fs.existsSync(envPath)) {
      for (const { key, val } of parseEnvEntries(fs.readFileSync(envPath, 'utf-8'))) merged[key] = val;
    }
  } catch { /* start fresh */ }
  for (const [k, v] of Object.entries(entries)) {
    if (v !== undefined && v !== null && v !== '') merged[k] = v;
  }
  const lines = Object.entries(merged).map(([k, v]) => `${k}=${v}`);
  fs.writeFileSync(envPath, lines.length ? `${lines.join('\n')}\n` : '', { mode: 0o600 });
  if (process.platform !== 'win32') {
    try { fs.chmodSync(envPath, 0o600); } catch { /* best effort */ }
  }
  return envPath;
}
