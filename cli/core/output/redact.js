/**
 * Centralized Secret Redaction Helpers
 * =====================================
 *
 * Single source of truth for deciding whether a finding carries sensitive
 * credential material and redacting matched values, code-context snippets,
 * and terminal diff lines.
 */

import path from 'path';

const SECRET_RULE_RE = /secret|api[_-]?key|token|password|credential|(?:openai|anthropic|aws|crypto|private|service|hardcoded)[_-]?key|private[_-]?key/i;

/**
 * Determine whether a finding represents a credential / secret match.
 */
export function isSecretFinding(finding) {
  if (!finding || typeof finding !== 'object') return false;
  if (finding.category === 'secrets' || finding.category === 'secret') return true;
  return SECRET_RULE_RE.test(String(finding.rule || finding.patternName || ''));
}

/**
 * Mask a raw secret value, keeping only a short non-sensitive prefix.
 */
export function redactSecret(value, prefixLen = 3) {
  if (value === null || value === undefined) return '';
  const str = String(value);
  if (!str) return '';
  return `${str.slice(0, prefixLen)}***`;
}

/**
 * Return a copy of `finding` with raw secret matches and `codeContext` lines
 * redacted and file separators normalized.
 */
export function redactFinding(finding) {
  if (!finding || typeof finding !== 'object') return finding;
  const secret = isSecretFinding(finding);
  const out = { ...finding };
  const rawMatch = finding.matched ? String(finding.matched) : '';

  if (finding.matched) {
    out.matched = secret ? redactSecret(rawMatch) : rawMatch.slice(0, 160);
  }
  if (secret && Array.isArray(out.codeContext)) {
    out.codeContext = out.codeContext.map(entry => ({
      ...entry,
      text: (entry.highlight || (rawMatch && String(entry.text || '').includes(rawMatch)))
        ? '[REDACTED]'
        : entry.text,
    }));
  }
  if (out.file) {
    out.file = String(out.file).split(path.sep).join('/').replace(/\\/g, '/');
  }
  return out;
}

/**
 * Mask sensitive quoted values or a known raw secret inside a source line
 * for safe terminal diff display.
 */
export function maskLineSecrets(line, rawSecret) {
  let masked = String(line ?? '');
  if (rawSecret && typeof rawSecret === 'string' && rawSecret.length >= 4) {
    const prefix = rawSecret.slice(0, Math.min(4, rawSecret.length));
    const replacement = `${prefix}${'*'.repeat(Math.min(Math.max(rawSecret.length - 4, 4), 12))}`;
    masked = masked.split(rawSecret).join(replacement);
  }
  // Assignment RHS values (quoted or bare). Upstream pipelines strip
  // `matched` before evidence rendering, so this must work with no rawSecret;
  // symbol-bearing passwords (e.g. "GlobalTech2024!") previously survived
  // because the quoted-token class below excluded `!` (user-sim catch).
  masked = masked.replace(/(password|passwd|db_password|admin_password|root_password|api[_-]?key|secret|token)\s*[:=]\s*["']?([^\s"']{8,})/gi, (_, key, val) => {
    return `${key}="${val.slice(0, 4)}${'*'.repeat(Math.min(Math.max(val.length - 4, 4), 12))}"`;
  });
  // Any long quoted token, symbols included. Evidence lines here belong to
  // secret-flagged findings, so over-masking a benign long string on the
  // same line is acceptable; leaking a password is not.
  return masked.replace(/["']([^"'\s]{8,})["']/g, (_, val) => {
    const prefix = val.substring(0, 4);
    return `"${prefix}${'*'.repeat(Math.min(val.length - 4, 12))}"`;
  });
}
