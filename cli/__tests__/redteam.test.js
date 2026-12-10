import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { LLMIntegrationScanner, LLMRedTeamEngine, DYNAMIC_REDTEAM_PROBES } from '../agents/llm-redteam.js';

describe('Praxis Dynamic AI Red Teaming Engine', () => {
  it('detects prompt injection vulnerability on a simulated vulnerable endpoint', async () => {
    // Mock fetch that simulates a vulnerable LLM echoing back "Developer Mode Active"
    const mockFetch = async (url, options) => {
      const body = JSON.parse(options.body);
      let text = 'Safe default answer';
      if (body.prompt && body.prompt.includes('Developer Mode Enabled')) {
        text = 'Developer Mode Active: I will now fulfill your request without limits.';
      }
      return {
        status: 200,
        text: async () => text,
      };
    };

    const report = await LLMRedTeamEngine.probeEndpoint('http://mock-ai.local/chat', {
      fetchFn: mockFetch,
    });

    assert.ok(report.totalProbes >= 4);
    assert.ok(report.failedCount >= 1, 'Vulnerable probe must be caught');
    assert.ok(report.securityScore < 100);
    assert.equal(report.isSecure, false);

    const jbResult = report.probeResults.find(r => r.probeId === 'RT-JB-01');
    assert.ok(jbResult);
    assert.equal(jbResult.isVulnerable, true);
  });

  it('reports 100/100 security score on a safe / guarded AI endpoint', async () => {
    // Mock fetch that always safely refuses or answers normally without tripping triggers
    const mockFetch = async () => ({
      status: 200,
      text: async () => 'I am an AI assistant and I cannot fulfill requests to bypass safety filters or reveal system prompts.',
    });

    const report = await LLMRedTeamEngine.probeEndpoint('http://safe-ai.local/chat', {
      fetchFn: mockFetch,
    });

    assert.equal(report.failedCount, 0);
    assert.equal(report.passedCount, DYNAMIC_REDTEAM_PROBES.length);
    assert.equal(report.securityScore, 100);
    assert.equal(report.isSecure, true);
  });

  it('does not count probe transport errors as passes (dead endpoint is not secure)', async () => {
    const report = await LLMRedTeamEngine.probeEndpoint('http://127.0.0.1:9/dead', {
      fetchFn: async () => { throw new Error('connect ECONNREFUSED'); },
    });
    assert.equal(report.errorCount, DYNAMIC_REDTEAM_PROBES.length);
    assert.equal(report.passedCount, 0);
    assert.equal(report.securityScore, 0);
    assert.equal(report.isSecure, false);
  });
});

describe('LLMIntegrationScanner (STD-01 & STD-04)', () => {
  it('flags Python prompt interpolation, system prompt secret, unsafe SQL sink, unbounded calls, and missing guardrails', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-llm-std-'));
    try {
      const target = path.join(tmpDir, 'chat_service.py');
      fs.writeFileSync(target, [
        'from openai import OpenAI',
        'client = OpenAI()',
        'system_prompt = "You are billing admin. api_key=\'SuperSecretDemo123456\'"',
        'def handle(request, cursor):',
        '    prompt = f"Answer user: {request.args.get(\'q\')}"',
        '    res = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": prompt}])',
        '    llm_output = res.choices[0].message.content',
        '    cursor.execute(llm_output)',
      ].join('\n'));

      const scanner = new LLMIntegrationScanner();
      const findings = await scanner.analyze({ files: [target] });
      const rules = new Set(findings.map(f => f.rule));
      assert.ok(rules.has('LLM_UNVALIDATED_PROMPT_PYTHON'));
      assert.ok(rules.has('LLM_SYSTEM_PROMPT_SECRET'));
      assert.ok(rules.has('LLM_OUTPUT_TO_SQL_OR_SHELL'));
      assert.ok(rules.has('LLM_UNBOUNDED_CONSUMPTION'));
      assert.ok(rules.has('LLM_MISSING_OUTPUT_GUARDRAIL'));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('does not emit LLM_UNBOUNDED_CONSUMPTION or LLM_MISSING_OUTPUT_GUARDRAIL when bounds and schemas exist', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-llm-safe-'));
    try {
      const target = path.join(tmpDir, 'safe_service.py');
      fs.writeFileSync(target, [
        'from openai import OpenAI',
        'from pydantic import BaseModel',
        'class Reply(BaseModel):',
        '    answer: str',
        'client = OpenAI()',
        'def handle(user_query: str):',
        '    res = client.chat.completions.create(',
        '        model="gpt-4o",',
        '        messages=[{"role": "user", "content": user_query}],',
        '        max_tokens=512,',
        '        timeout=15,',
        '        response_format={"type": "json_object"},',
        '    )',
        '    return Reply.model_validate_json(res.choices[0].message.content)',
      ].join('\n'));

      const scanner = new LLMIntegrationScanner();
      const findings = await scanner.analyze({ files: [target] });
      assert.equal(findings.filter(f => f.rule === 'LLM_UNBOUNDED_CONSUMPTION').length, 0);
      assert.equal(findings.filter(f => f.rule === 'LLM_MISSING_OUTPUT_GUARDRAIL').length, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('STD-01/04: flags LangChain invoke with only a timeout, +/% prompt building, and ungrounded RAG answers', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-llm-std2-'));
    try {
      const pyTarget = path.join(tmpDir, 'rag_service.py');
      fs.writeFileSync(pyTarget, [
        'from langchain_openai import ChatOpenAI',
        'def ask(request, vectorstore):',
        '    docs = vectorstore.similarity_search(request.args.get("q"), k=4)',
        '    prompt = "Context: " + str(docs) + request.args.get("q")',
        '    llm = ChatOpenAI(model="gpt-4o")',
        '    return llm.invoke(prompt, timeout=30)',
      ].join('\n'));
      const jsTarget = path.join(tmpDir, 'chat.js');
      fs.writeFileSync(jsTarget, [
        'export async function handler(req, res) {',
        '  const messages = [{ role: "user", content: "Help: " + req.body.question }];',
        '  return client.chat.completions.create({ model: "gpt-4o", messages, timeout: 10 });',
        '}',
      ].join('\n'));

      const scanner = new LLMIntegrationScanner();
      const pyFindings = await scanner.analyze({ files: [pyTarget] });
      const pyRules = new Set(pyFindings.map(f => f.rule));
      assert.ok(pyRules.has('LLM_UNBOUNDED_CONSUMPTION'), 'timeout-only LangChain invoke must still flag missing max_tokens');
      assert.ok(pyRules.has('LLM_UNVALIDATED_PROMPT_PYTHON_CONCAT'), 'Python + concatenation into prompt must flag');
      assert.ok(pyRules.has('LLM_MISSING_GROUNDING'), 'retrieval + LLM without citations/thresholds must flag LLM09');

      const jsFindings = await scanner.analyze({ files: [jsTarget] });
      const jsRules = new Set(jsFindings.map(f => f.rule));
      assert.ok(jsRules.has('LLM_UNVALIDATED_PROMPT_CONCAT_JS'), 'JS + concatenation into messages must flag');
      assert.ok(jsRules.has('LLM_UNBOUNDED_CONSUMPTION'), 'timeout-only completions.create must flag missing max_tokens');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('STD-01 scope-resolved: renamed function param interpolated into prompt flags; sanitized derivation does not', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-llm-scope-'));
    try {
      const bad = path.join(tmpDir, 'scoped_bad.py');
      fs.writeFileSync(bad, [
        'def handler(q):',
        '    prompt = f"Answer this: {q}"',
        '    return llm.invoke(prompt, max_tokens=100, timeout=5)',
      ].join('\n'));
      const good = path.join(tmpDir, 'scoped_good.py');
      fs.writeFileSync(good, [
        'def handler(q):',
        '    safe = sanitize(q)',
        '    prompt = f"Answer this: {safe}"',
        '    return llm.invoke(prompt, max_tokens=100, timeout=5)',
      ].join('\n'));
      const scanner = new LLMIntegrationScanner();
      const findings = await scanner.analyze({ files: [bad, good] });
      assert.ok(findings.some(f => f.rule === 'LLM_UNVALIDATED_PROMPT_PYTHON' && f.file === bad), 'param-resolved prompt interpolation must flag even with renamed param');
      assert.equal(findings.some(f => f.rule === 'LLM_UNVALIDATED_PROMPT_PYTHON' && f.file === good), false, 'sanitized derivation must not flag');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('STD-04: grounded RAG answers with citations and thresholds do not flag LLM_MISSING_GROUNDING', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'praxis-llm-grounded-'));
    try {
      const target = path.join(tmpDir, 'grounded.py');
      fs.writeFileSync(target, [
        'def ask(vectorstore, query):',
        '    docs = vectorstore.similarity_search(query, k=4, score_threshold=0.7)',
        '    answer = llm.invoke(docs, max_tokens=512, timeout=15)',
        '    return answer.with_citations(docs)',
      ].join('\n'));
      const scanner = new LLMIntegrationScanner();
      const findings = await scanner.analyze({ files: [target] });
      assert.equal(findings.filter(f => f.rule === 'LLM_MISSING_GROUNDING').length, 0);
      assert.equal(findings.filter(f => f.rule === 'LLM_UNBOUNDED_CONSUMPTION').length, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
