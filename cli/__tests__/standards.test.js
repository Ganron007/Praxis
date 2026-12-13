/**
 * Tests for the AI-security standards registry.
 *
 * Covers: registry shape, mapFinding semantics for each module,
 * aggregator summaries, and integration with ScoringEngine.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  ALL_STANDARDS,
  listStandards,
  getStandard,
  mapFindingToStandards,
  getStandardsSummary,
  filterFindingsByStandard,
} from '../utils/standards/index.js';
import { ScoringEngine } from '../agents/scoring-engine.js';

test('ALL_STANDARDS contains expected modules', () => {
  const names = ALL_STANDARDS.map(s => s.name).sort();
  assert.deepEqual(names, [
    'avid',
    'eu-ai-act',
    'google-saif',
    'iso-42001',
    'mitre-atlas',
    'nist-ai-600-1',
    'owasp-llm',
    'owasp-ml',
  ]);
});

test('every standard exports required fields', () => {
  for (const s of ALL_STANDARDS) {
    assert.equal(typeof s.name, 'string', `${s.name}: name`);
    assert.equal(typeof s.version, 'string', `${s.name}: version`);
    assert.equal(typeof s.title, 'string', `${s.name}: title`);
    assert.equal(typeof s.description, 'string', `${s.name}: description`);
    assert.equal(typeof s.url, 'string', `${s.name}: url`);
    assert.ok(Array.isArray(s.controls) && s.controls.length > 0, `${s.name}: controls`);
    assert.equal(typeof s.mapFinding, 'function', `${s.name}: mapFinding`);
    for (const c of s.controls) {
      assert.equal(typeof c.id, 'string', `${s.name}: control.id`);
      assert.equal(typeof c.title, 'string', `${s.name}: control.title`);
    }
  }
});

test('listStandards returns metadata only (no mapFinding fn)', () => {
  const list = listStandards();
  assert.equal(list.length, ALL_STANDARDS.length);
  for (const item of list) {
    assert.ok(item.name);
    assert.ok(item.controlCount > 0);
    assert.equal(typeof item.mapFinding, 'undefined');
  }
});

test('getStandard returns module by name, null for unknown', () => {
  assert.equal(getStandard('owasp-llm').name, 'owasp-llm');
  assert.equal(getStandard('does-not-exist'), null);
});

test('mapFindingToStandards: prompt-injection finding hits LLM01 + ATLAS T0051', () => {
  const finding = {
    category: 'llm',
    rule: 'prompt-injection-direct',
    title: 'Direct prompt injection via user input',
    severity: 'high',
    cwe: null,
    owasp: 'ASI01',
  };
  const tagged = mapFindingToStandards(finding);
  assert.ok(tagged['owasp-llm'].includes('LLM01'));
  assert.ok(tagged['mitre-atlas'].includes('AML.T0051'));
  assert.ok(tagged['nist-ai-600-1'].includes('MP-5.1-GAI'));
});

test('mapFindingToStandards: secret in source maps to disclosure controls only with AI context (ALIGN-02)', () => {
  // Generic cloud key in a plain web app: a secrets finding, not AI disclosure.
  const generic = {
    category: 'secrets',
    rule: 'aws-access-key',
    title: 'AWS access key in source',
    file: 'src/orders.js',
    severity: 'critical',
    cwe: 'CWE-798',
    owasp: null,
  };
  const genericTagged = mapFindingToStandards(generic);
  assert.ok(!(genericTagged['owasp-llm'] || []).includes('LLM02'), 'generic secret must not inflate LLM02');
  assert.ok(!(genericTagged['mitre-atlas'] || []).includes('AML.T0057'));
  assert.ok(!(genericTagged['avid'] || []).includes('S0301'));
  assert.ok(!(genericTagged['iso-42001'] || []).includes('A.6.2.6'));
  assert.ok(!(genericTagged['nist-ai-600-1'] || []).includes('MG-2.2-GAI'));

  // The same class of secret inside an LLM service IS an AI disclosure risk.
  const aiSecret = {
    category: 'secrets',
    rule: 'openai-api-key',
    title: 'OpenAI API key exposed in LLM chat service',
    file: 'src/llm/chat.js',
    severity: 'critical',
    cwe: 'CWE-798',
    owasp: null,
  };
  const tagged = mapFindingToStandards(aiSecret);
  assert.ok(tagged['owasp-llm'].includes('LLM02'));
  assert.ok(tagged['mitre-atlas'].includes('AML.T0057'));
  assert.ok(tagged['avid'].includes('S0301'));
  assert.ok(tagged['iso-42001'].includes('A.6.2.6'));
  assert.ok(tagged['nist-ai-600-1'].includes('MG-2.2-GAI'));
});

test('mapFindingToStandards: generic supply-chain finding WITHOUT AI context is not tagged as ML supply-chain (audit)', () => {
  // A compromised package in a plain non-AI web app must not inflate
  // LLM03 / AML.T0010 / ML06 — those controls are about ML supply chains.
  const generic = {
    category: 'supply-chain',
    rule: 'KNOWN_COMPROMISED_PACKAGE',
    title: 'Known-malicious npm package',
    file: 'package.json',
    severity: 'critical',
    cwe: null,
    owasp: null,
  };
  const taggedGeneric = mapFindingToStandards(generic);
  assert.ok(!taggedGeneric['owasp-llm']?.includes('LLM03'), 'generic deps finding must not tag LLM03');
  assert.ok(!taggedGeneric['mitre-atlas']?.includes('AML.T0010'), 'generic deps finding must not tag AML.T0010');
  assert.ok(!taggedGeneric['owasp-ml']?.includes('ML06'), 'generic deps finding must not tag ML06');

  // The same finding in an AI-context path still tags (ML supply chain).
  const aiContextual = { ...generic, file: 'services/llm-gateway/package.json' };
  const taggedAi = mapFindingToStandards(aiContextual);
  assert.ok(taggedAi['owasp-llm']?.includes('LLM03'));
  assert.ok(taggedAi['mitre-atlas']?.includes('AML.T0010'));
});

test('mapFindingToStandards: generic keyword triggers gated behind AI context (v2.0.1)', () => {
  const generic = {
    category: 'config', rule: 'NO_VERIFICATION', title: 'No verification step',
    file: 'src/app.js', severity: 'medium', cwe: null, owasp: null,
  };
  const tagged = mapFindingToStandards(generic);
  assert.ok(!tagged['iso-42001']?.includes('A.9.4'), 'generic verification finding must not tag ISO A.9.4');
  assert.ok(!tagged['iso-42001']?.includes('A.6.1.2'), 'generic permission finding must not tag ISO A.6.1.2');

  const tamperGeneric = { ...generic, rule: 'TAMPERED_IV', title: 'Tampered IV detected' };
  const taggedTamper = mapFindingToStandards(tamperGeneric);
  assert.ok(!taggedTamper['mitre-atlas']?.includes('AML.T0018'), 'generic tamper finding must not tag ATLAS T0018');

  const aiContextual = { ...generic, file: 'services/llm-gateway/verify.js' };
  assert.ok(mapFindingToStandards(aiContextual)['iso-42001']?.includes('A.9.4'), 'AI-contextual finding still tags A.9.4');
});

test('mapFindingToStandards: supply-chain finding maps to LLM03 + ATLAS T0010', () => {
  const finding = {
    category: 'supply-chain',
    rule: 'compromised-package',
    title: 'Known-malicious npm package',
    severity: 'critical',
    cwe: null,
    owasp: 'ASI04',
  };
  const tagged = mapFindingToStandards(finding);
  assert.ok(tagged['owasp-llm'].includes('LLM03'));
  assert.ok(tagged['mitre-atlas'].includes('AML.T0010'));
  assert.ok(tagged['owasp-ml'].includes('ML06'));
});

test('mapFindingToStandards: unrelated finding produces empty tags', () => {
  const finding = {
    category: 'unknown',
    rule: 'no-match',
    title: 'Some random thing',
    severity: 'low',
    cwe: null,
    owasp: null,
  };
  const tagged = mapFindingToStandards(finding);
  assert.equal(typeof tagged, 'object');
  assert.ok(!('owasp-llm' in tagged) || tagged['owasp-llm'].length === 0);
});

test('getStandardsSummary aggregates findings by control', () => {
  const findings = [
    { category: 'llm', rule: 'prompt-injection', title: 'pi', severity: 'high', owasp: 'ASI01', cwe: null },
    { category: 'secrets', rule: 'openai-api-key-leak', title: 'OpenAI API key leaked in LLM service', file: 'src/llm/chat.js', severity: 'critical', cwe: 'CWE-798', owasp: null },
    { category: 'supply-chain', rule: 'malicious-pkg', title: 'mal pkg', severity: 'high', owasp: 'ASI04', cwe: null },
  ];
  const summary = getStandardsSummary(findings);
  assert.ok(summary['owasp-llm']);
  assert.ok(summary['owasp-llm'].flaggedControls > 0);
  assert.match(summary['owasp-llm'].coverage, /^\d+\/\d+$/);
  const llm01 = summary['owasp-llm'].controls.find(c => c.id === 'LLM01');
  assert.equal(llm01.findingCount, 1);
  const llm02 = summary['owasp-llm'].controls.find(c => c.id === 'LLM02');
  assert.equal(llm02.findingCount, 1);
  const llm03 = summary['owasp-llm'].controls.find(c => c.id === 'LLM03');
  assert.equal(llm03.findingCount, 1);
});

test('filterFindingsByStandard filters to matching standard, optional control', () => {
  const findings = [
    { category: 'llm', rule: 'prompt-injection', title: 'pi', severity: 'high', owasp: 'ASI01', cwe: null },
    { category: 'secrets', rule: 'openai-api-key-leak', title: 'OpenAI API key leaked in LLM service', file: 'src/llm/chat.js', severity: 'critical', cwe: 'CWE-798', owasp: null },
    { category: 'auth', rule: 'no-auth', title: 'missing auth', severity: 'high', cwe: 'CWE-306', owasp: null },
  ];
  const llmFindings = filterFindingsByStandard(findings, 'owasp-llm');
  assert.ok(llmFindings.length >= 2);

  const onlyLlm01 = filterFindingsByStandard(findings, 'owasp-llm', 'LLM01');
  assert.equal(onlyLlm01.length, 1);
  assert.equal(onlyLlm01[0].rule, 'prompt-injection');
});

test('ScoringEngine.compute attaches finding.standards and report.standardsSummary', () => {
  const findings = [
    { category: 'llm', rule: 'prompt-injection', title: 'pi', severity: 'high', confidence: 'high', owasp: 'ASI01', cwe: null },
    { category: 'secrets', rule: 'openai-api-key', title: 'OpenAI API key in LLM service', file: 'src/llm/chat.js', severity: 'critical', confidence: 'high', cwe: 'CWE-798', owasp: null },
  ];
  const result = new ScoringEngine().compute(findings, []);
  assert.ok(result.standardsSummary);
  assert.ok(result.standardsSummary['owasp-llm']);
  for (const f of findings) {
    assert.equal(typeof f.standards, 'object');
  }
  const piTags = findings[0].standards['owasp-llm'] || [];
  assert.ok(piTags.includes('LLM01'));
});

// =============================================================================
// MITRE ATLAS enrichment (vendored knowledge snapshot)
// =============================================================================

test('atlas knowledge: technique hydration with mitigations + case studies', async () => {
  const { getTechniqueDetails, atlasSnapshot, isKnownTechnique } = await import('../utils/standards/sources/mitre-atlas.js');

  assert.match(atlasSnapshot(), /^20\d\d-\d\d$/);

  assert.equal(isKnownTechnique('AML.T0051'), true);
  assert.equal(isKnownTechnique('AML.NOPE999'), false);

  const t = getTechniqueDetails('AML.T0051');
  assert.ok(t, 'AML.T0051 must resolve');
  assert.equal(t.name, 'LLM Prompt Injection');
  assert.ok(t.tactics.length > 0, 'technique has parent tactics');
  assert.ok(t.mitigations.length > 0, 'technique has mitigations (direct or parent)');
  assert.ok(t.caseStudies.length > 0, 'technique has case studies');
  assert.ok(t.url.startsWith('https://atlas.mitre.org/'));
});

test('atlas knowledge: sub-technique inherits mitigations from parent', async () => {
  const { getTechniqueDetails } = await import('../utils/standards/sources/mitre-atlas.js');
  const sub = getTechniqueDetails('AML.T0051.000'); // Direct prompt injection
  assert.ok(sub, 'sub-technique must resolve');
  assert.ok(sub.mitigations.length > 0, 'mitigations fall back to parent technique');
});

test('atlas knowledge: every technique id in the mitre-atlas standard is known', async () => {
  const mod = await import('../utils/standards/sources/mitre-atlas.js');
  for (const ctrl of mod.controls) {
    assert.equal(mod.isKnownTechnique(ctrl.id), true, `${ctrl.id} should exist in the snapshot`);
  }
});

test('ALIGN-02: plain non-AI web findings do not falsely trigger LLM10, LLM05, or EU AI Act Art.15', () => {
  const expressHeader = {
    category: 'api',
    rule: 'API_NO_SECURITY_HEADERS',
    title: 'API: Missing Security Headers',
    file: 'routes/orders.js',
    severity: 'low',
    cwe: 'CWE-693',
    owasp: null,
  };
  const headerTags = mapFindingToStandards(expressHeader);
  assert.equal((headerTags['owasp-llm'] || []).includes('LLM10'), false);

  const genericXss = {
    category: 'injection',
    rule: 'DOM_XSS_INNERHTML',
    title: 'Cross-site scripting via innerHTML',
    file: 'public/profile.js',
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A03:2025',
  };
  const xssTags = mapFindingToStandards(genericXss);
  assert.equal((xssTags['owasp-llm'] || []).includes('LLM05'), false);
  assert.equal((xssTags['eu-ai-act'] || []).includes('Art.15'), false);
});