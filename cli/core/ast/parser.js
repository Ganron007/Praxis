/**
 * Praxis AST & CST Parser
 * =======================
 *
 * Fast, pure ESM, zero-native-dependency code parser for JavaScript, TypeScript,
 * JSX, TSX, and Python.
 *
 * Designed to provide:
 * 1. Concrete Syntax Tokens (CST): accurate tokenization with line/column positions.
 * 2. Abstract Syntax Tree (AST): functions, classes, variables, assignments, calls,
 *    imports, template literals, try/catch, and block scopes.
 * 3. Fault-tolerant (never throws, returns best-effort AST on syntax errors).
 */

// =============================================================================
// TOKEN TYPES & NODE TYPES
// =============================================================================

export const TokenType = {
  KEYWORD: 'KEYWORD',
  IDENTIFIER: 'IDENTIFIER',
  STRING: 'STRING',
  TEMPLATE: 'TEMPLATE',
  NUMBER: 'NUMBER',
  OPERATOR: 'OPERATOR',
  PUNCTUATION: 'PUNCTUATION',
  COMMENT: 'COMMENT',
  WHITESPACE: 'WHITESPACE',
  NEWLINE: 'NEWLINE',
};

export const NodeType = {
  PROGRAM: 'Program',
  FUNCTION_DECLARATION: 'FunctionDeclaration',
  CLASS_DECLARATION: 'ClassDeclaration',
  VARIABLE_DECLARATION: 'VariableDeclaration',
  ASSIGNMENT: 'AssignmentExpression',
  CALL_EXPRESSION: 'CallExpression',
  MEMBER_EXPRESSION: 'MemberExpression',
  TEMPLATE_LITERAL: 'TemplateLiteral',
  IMPORT_DECLARATION: 'ImportDeclaration',
  TRY_STATEMENT: 'TryStatement',
  WITH_STATEMENT: 'WithStatement',
  RETURN_STATEMENT: 'ReturnStatement',
  THROW_STATEMENT: 'ThrowStatement',
  IF_STATEMENT: 'IfStatement',
  BLOCK: 'BlockStatement',
  COMMENT: 'Comment',
};

// =============================================================================
// TOKENIZER
// =============================================================================

const JS_KEYWORDS = new Set([
  'async', 'await', 'break', 'case', 'catch', 'class', 'const', 'continue',
  'debugger', 'default', 'delete', 'do', 'else', 'export', 'extends', 'finally',
  'for', 'function', 'if', 'import', 'in', 'instanceof', 'let', 'new', 'return',
  'super', 'switch', 'this', 'throw', 'try', 'typeof', 'var', 'void', 'while',
  'with', 'yield', 'from', 'as', 'type', 'interface', 'implements',
]);

const PY_KEYWORDS = new Set([
  'and', 'as', 'assert', 'async', 'await', 'break', 'class', 'continue', 'def',
  'del', 'elif', 'else', 'except', 'finally', 'for', 'from', 'global', 'if',
  'import', 'in', 'is', 'lambda', 'nonlocal', 'not', 'or', 'pass', 'raise',
  'return', 'try', 'while', 'with', 'yield',
]);

export class Tokenizer {
  constructor(code, lang = 'javascript') {
    this.code = code;
    this.lang = lang.toLowerCase();
    this.pos = 0;
    this.line = 1;
    this.col = 1;
    this.tokens = [];
  }

  tokenize() {
    const len = this.code.length;
    const isPython = this.lang === 'python' || this.lang === 'py';
    const keywords = isPython ? PY_KEYWORDS : JS_KEYWORDS;

    while (this.pos < len) {
      const char = this.code[this.pos];
      const startLine = this.line;
      const startCol = this.col;

      // ── 1. Newline ──────────────────────────────────────────────────────────
      if (char === '\n') {
        this.tokens.push({
          type: TokenType.NEWLINE,
          value: '\n',
          line: startLine,
          col: startCol,
          start: this.pos,
          end: this.pos + 1,
        });
        this.pos++;
        this.line++;
        this.col = 1;
        continue;
      }

      // ── 2. Whitespace ───────────────────────────────────────────────────────
      if (/[ \t\r\f\v]/.test(char)) {
        let val = '';
        const start = this.pos;
        while (this.pos < len && /[ \t\r\f\v]/.test(this.code[this.pos])) {
          val += this.code[this.pos];
          this.pos++;
          this.col++;
        }
        this.tokens.push({
          type: TokenType.WHITESPACE,
          value: val,
          line: startLine,
          col: startCol,
          start,
          end: this.pos,
        });
        continue;
      }

      // ── 3. Single-line comment ──────────────────────────────────────────────
      if ((!isPython && char === '/' && this.code[this.pos + 1] === '/') ||
          (isPython && char === '#')) {
        let val = '';
        const start = this.pos;
        while (this.pos < len && this.code[this.pos] !== '\n') {
          val += this.code[this.pos];
          this.pos++;
          this.col++;
        }
        this.tokens.push({
          type: TokenType.COMMENT,
          value: val,
          line: startLine,
          col: startCol,
          start,
          end: this.pos,
        });
        continue;
      }

      // ── 4. Multi-line comment (JS/TS /* ... */) ─────────────────────────────
      if (!isPython && char === '/' && this.code[this.pos + 1] === '*') {
        let val = '/*';
        const start = this.pos;
        this.pos += 2;
        this.col += 2;
        while (this.pos < len && !(this.code[this.pos] === '*' && this.code[this.pos + 1] === '/')) {
          if (this.code[this.pos] === '\n') {
            this.line++;
            this.col = 1;
          } else {
            this.col++;
          }
          val += this.code[this.pos];
          this.pos++;
        }
        if (this.pos < len) {
          val += '*/';
          this.pos += 2;
          this.col += 2;
        }
        this.tokens.push({
          type: TokenType.COMMENT,
          value: val,
          line: startLine,
          col: startCol,
          start,
          end: this.pos,
        });
        continue;
      }

      // ── 5. Strings (single, double, or python triple-quotes) ─────────────────
      if (char === '"' || char === "'") {
        const quote = char;
        const isTriple = isPython && (this.code.slice(this.pos, this.pos + 3) === quote.repeat(3));
        const quoteStr = isTriple ? quote.repeat(3) : quote;
        let val = quoteStr;
        const start = this.pos;
        this.pos += quoteStr.length;
        this.col += quoteStr.length;

        while (this.pos < len) {
          if (this.code[this.pos] === '\\') {
            val += this.code[this.pos] + (this.code[this.pos + 1] || '');
            this.pos += 2;
            this.col += 2;
            continue;
          }
          if (isTriple) {
            if (this.code.slice(this.pos, this.pos + 3) === quoteStr) {
              val += quoteStr;
              this.pos += 3;
              this.col += 3;
              break;
            }
          } else if (this.code[this.pos] === quote) {
            val += quote;
            this.pos++;
            this.col++;
            break;
          }
          if (this.code[this.pos] === '\n') {
            this.line++;
            this.col = 1;
          } else {
            this.col++;
          }
          val += this.code[this.pos];
          this.pos++;
        }

        this.tokens.push({
          type: TokenType.STRING,
          value: val,
          quote: quoteStr,
          line: startLine,
          col: startCol,
          start,
          end: this.pos,
        });
        continue;
      }

      // ── 6. JS Template Literal (` ... `) ────────────────────────────────────
      if (!isPython && char === '`') {
        let val = '`';
        const start = this.pos;
        this.pos++;
        this.col++;
        while (this.pos < len && this.code[this.pos] !== '`') {
          if (this.code[this.pos] === '\\') {
            val += this.code[this.pos] + (this.code[this.pos + 1] || '');
            this.pos += 2;
            this.col += 2;
            continue;
          }
          if (this.code[this.pos] === '\n') {
            this.line++;
            this.col = 1;
          } else {
            this.col++;
          }
          val += this.code[this.pos];
          this.pos++;
        }
        if (this.pos < len) {
          val += '`';
          this.pos++;
          this.col++;
        }
        this.tokens.push({
          type: TokenType.TEMPLATE,
          value: val,
          line: startLine,
          col: startCol,
          start,
          end: this.pos,
        });
        continue;
      }

      // ── 7. Numbers ──────────────────────────────────────────────────────────
      if (/[0-9]/.test(char) || (char === '.' && /[0-9]/.test(this.code[this.pos + 1] || ''))) {
        let val = '';
        const start = this.pos;
        while (this.pos < len && /[0-9a-fA-FxXoObB._]/.test(this.code[this.pos])) {
          val += this.code[this.pos];
          this.pos++;
          this.col++;
        }
        this.tokens.push({
          type: TokenType.NUMBER,
          value: val,
          line: startLine,
          col: startCol,
          start,
          end: this.pos,
        });
        continue;
      }

      // ── 8. Identifiers & Keywords ───────────────────────────────────────────
      if (/[a-zA-Z_$]/.test(char)) {
        let val = '';
        const start = this.pos;
        while (this.pos < len && /[a-zA-Z0-9_$]/.test(this.code[this.pos])) {
          val += this.code[this.pos];
          this.pos++;
          this.col++;
        }
        const isKw = keywords.has(val);
        this.tokens.push({
          type: isKw ? TokenType.KEYWORD : TokenType.IDENTIFIER,
          value: val,
          line: startLine,
          col: startCol,
          start,
          end: this.pos,
        });
        continue;
      }

      // ── 9. Operators & Punctuation ───────────────────────────────────────────
      const punct2 = this.code.slice(this.pos, this.pos + 2);
      const punct3 = this.code.slice(this.pos, this.pos + 3);
      if (['===', '!==', '...', '>>>', '<<=', '>>='].includes(punct3)) {
        this.tokens.push({ type: TokenType.OPERATOR, value: punct3, line: startLine, col: startCol, start: this.pos, end: this.pos + 3 });
        this.pos += 3;
        this.col += 3;
        continue;
      }
      if (['==', '!=', '<=', '>=', '=>', '&&', '||', '??', '+=', '-=', '*=', '/=', '%=', '**', '->', '::'].includes(punct2)) {
        this.tokens.push({ type: TokenType.OPERATOR, value: punct2, line: startLine, col: startCol, start: this.pos, end: this.pos + 2 });
        this.pos += 2;
        this.col += 2;
        continue;
      }

      const isOp = /[+\-*/%^&|!~=<>?:@]/.test(char);
      this.tokens.push({
        type: isOp ? TokenType.OPERATOR : TokenType.PUNCTUATION,
        value: char,
        line: startLine,
        col: startCol,
        start: this.pos,
        end: this.pos + 1,
      });
      this.pos++;
      this.col++;
    }

    return this.tokens;
  }
}

// =============================================================================
// AST PARSER
// =============================================================================

export class ASTParser {
  /**
   * Parse source code into an AST and token stream.
   *
   * @param {string} code     — Source code text
   * @param {string} filePath — File path for language inference
   * @returns {object}        — { ast, tokens, lines, comments, lang }
   */
  static parse(code, filePath = '') {
    if (!code || typeof code !== 'string') {
      return { ast: { type: NodeType.PROGRAM, body: [], range: { startLine: 1, endLine: 1 } }, tokens: [], lines: [], comments: [] };
    }

    const ext = (filePath.split('.').pop() || '').toLowerCase();
    const lang = ['py', 'python'].includes(ext) ? 'python' : 'javascript';

    const tokenizer = new Tokenizer(code, lang);
    const allTokens = tokenizer.tokenize();
    const meaningfulTokens = allTokens.filter(t => t.type !== TokenType.WHITESPACE);
    const comments = allTokens.filter(t => t.type === TokenType.COMMENT);
    const lines = code.split('\n');

    const parser = new ASTParserInstance(meaningfulTokens, code, lines, lang);
    const ast = parser.parseProgram();

    return {
      ast,
      tokens: allTokens,
      lines,
      comments,
      lang,
    };
  }
}

class ASTParserInstance {
  constructor(tokens, code, lines, lang) {
    this.tokens = tokens;
    this.code = code;
    this.lines = lines;
    this.lang = lang;
    this.pos = 0;
    // Callback/object-method FUNCTION nodes synthesized from expression spans
    // (arrows, shorthand methods in literals/calls). They are appended to the
    // program body at the end of parseProgram; ScopeTree is range-based, so
    // they scope correctly regardless of nesting depth.
    this._pendingFnNodes = [];
  }

  _getLineIndent(lineNum) {
    const raw = this.lines[lineNum - 1] || '';
    const m = raw.match(/^[ \t]*/);
    if (!m) return 0;
    return m[0].replace(/\t/g, '    ').length;
  }

  _findPythonBlockEnd(startLine, baseIndent) {
    let endLine = startLine;
    for (let ln = startLine + 1; ln <= this.lines.length; ln++) {
      const raw = this.lines[ln - 1] || '';
      const trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith('#')) {
        endLine = ln;
        continue;
      }
      if (this._getLineIndent(ln) <= baseIndent) break;
      endLine = ln;
    }
    return endLine;
  }

  peek(offset = 0) {
    return this.tokens[this.pos + offset] || null;
  }

  next() {
    return this.tokens[this.pos++] || null;
  }

  parseProgram() {
    const body = [];
    while (this.pos < this.tokens.length) {
      const node = this.parseStatement();
      if (node) {
        body.push(node);
      } else {
        this.pos++;
      }
    }
    // Append synthesized callback/method scopes (deduped by exact range).
    const seenFn = new Set();
    for (const fn of this._pendingFnNodes) {
      const key = `${fn.name}:${fn.range.startLine}:${fn.range.endLine}:${(fn.params || []).join(',')}`;
      if (seenFn.has(key)) continue;
      seenFn.add(key);
      body.push(fn);
    }
    return {
      type: NodeType.PROGRAM,
      body,
      range: {
        startLine: 1,
        endLine: this.lines.length,
      },
    };
  }

  parseStatement() {
    const t = this.peek();
    if (!t) return null;

    // ── Function Declarations (JS: function / async function, Py: def) ────────
    if (t.type === TokenType.KEYWORD && (t.value === 'function' || t.value === 'def')) {
      return this.parseFunctionDeclaration();
    }
    if (t.type === TokenType.KEYWORD && t.value === 'async' && this.peek(1)?.value === 'function') {
      this.next(); // consume async
      return this.parseFunctionDeclaration(true);
    }
    if (t.type === TokenType.KEYWORD && t.value === 'async' && this.peek(1)?.value === 'def') {
      this.next(); // consume async
      return this.parseFunctionDeclaration(true);
    }
    if (this.lang !== 'python' && t.type === TokenType.KEYWORD && t.value === 'async' && this._looksLikeMethodShorthand(this.pos + 1)) {
      this.next(); // consume async
      return this.parseShorthandMethod(true);
    }

    // ── Class Declarations (class Foo) ───────────────────────────────────────
    if (t.type === TokenType.KEYWORD && t.value === 'class') {
      return this.parseClassDeclaration();
    }

    // ── Variable Declarations (const / let / var) ───────────────────────────
    if (t.type === TokenType.KEYWORD && ['const', 'let', 'var'].includes(t.value)) {
      return this.parseVariableDeclaration();
    }

    // ── Import Declarations (import ... from ... / from ... import ...) ─────
    if (t.type === TokenType.KEYWORD && (t.value === 'import' || (this.lang === 'python' && t.value === 'from'))) {
      return this.parseImportDeclaration();
    }

    // ── Try Statement ────────────────────────────────────────────────────────
    if (t.type === TokenType.KEYWORD && t.value === 'try') {
      return this.parseTryStatement();
    }

    // ── With Statement (Python) ──────────────────────────────────────────────
    if (this.lang === 'python' && t.type === TokenType.KEYWORD && t.value === 'with') {
      return this.parseWithStatement();
    }

    // ── Return / Throw ───────────────────────────────────────────────────────
    if (t.type === TokenType.KEYWORD && t.value === 'return') {
      return { type: NodeType.RETURN_STATEMENT, line: t.line, col: t.col, token: this.next() };
    }
    if (t.type === TokenType.KEYWORD && (t.value === 'throw' || t.value === 'raise')) {
      return { type: NodeType.THROW_STATEMENT, line: t.line, col: t.col, token: this.next() };
    }

    // ── Expressions (Calls, Assignments, Member access) ─────────────────────
    if (t.type === TokenType.IDENTIFIER) {
      // Member assignment `exports.handler = ...` / `obj.prop = ...` — route
      // to parseAssignment so RHS arrows/initializers are consumed as one
      // statement instead of leaking into the top-level token stream.
      if (this.lang !== 'python') {
        let scan = this._nextSigIdx(this.pos + 1);
        let isMemberAssign = false;
        while (this.tokens[scan]?.value === '.') {
          const propIdx = this._nextSigIdx(scan + 1);
          if (this.tokens[propIdx]?.type !== TokenType.IDENTIFIER) break;
          const afterIdx = this._nextSigIdx(propIdx + 1);
          if (this.tokens[afterIdx]?.value === '=') { isMemberAssign = true; break; }
          scan = afterIdx;
        }
        if (isMemberAssign) return this.parseAssignment();
      }
      // JS/TS method shorthand `foo(...) { ... }` (class/object bodies)
      if (this.lang !== 'python' && this._looksLikeMethodShorthand(this.pos)) {
        return this.parseShorthandMethod(false);
      }
      // Check for Python assignment `x = ...` or JS assignment `x = ...`
      if (this.peek(1)?.value === '=') {
        return this.parseAssignment();
      }
      // Check for function call `foo(...)` or `obj.foo(...)`
      return this.parseExpressionStatement();
    }

    return null;
  }

  parseFunctionDeclaration(isAsync = false) {
    const fnKw = this.next(); // function or def
    const nameToken = this.peek()?.type === TokenType.IDENTIFIER ? this.next() : null;
    const name = nameToken ? nameToken.value : '(anonymous)';
    const params = [];

    // Parse parameter list inside (...)
    if (this.peek()?.value === '(') {
      this.next(); // consume (
      while (this.pos < this.tokens.length && this.peek()?.value !== ')') {
        const paramTok = this.peek();
        if (paramTok?.type === TokenType.IDENTIFIER) {
          params.push(paramTok.value);
        }
        this.next();
      }
      if (this.peek()?.value === ')') this.next(); // consume )
    }

    // Find function body range and parse inner statements
    const startLine = fnKw.line;
    let endLine = startLine;
    let body = [];

    if (this.lang !== 'python') {
      ({ body, endLine } = this._parseJsBraceBody(startLine));
    } else {
      // Advance past Python signature `-> ... :` to the body start, then parse
      // statements bounded by real indentation instead of a fixed line heuristic.
      while (this.pos < this.tokens.length && this.peek()?.value !== '\n') {
        const tok = this.next();
        if (tok?.value === ':') break;
      }
      ({ body, endLine } = this._parsePythonIndentedBody(startLine, this._getLineIndent(startLine)));
    }

    return {
      type: NodeType.FUNCTION_DECLARATION,
      name,
      params,
      isAsync,
      body,
      range: { startLine, endLine },
      line: startLine,
      col: fnKw.col,
    };
  }

  /** Parse a JS/TS `{ ... }` block body into statements (consumes the braces). */
  _parseJsBraceBody(startLine) {
    const body = [];
    let endLine = startLine;
    let depth = 0;
    let started = false;
    while (this.pos < this.tokens.length) {
      const peekTok = this.peek();
      if (!peekTok) break;
      if (peekTok.value === '{') {
        depth++;
        started = true;
        this.next();
        continue;
      }
      if (peekTok.value === '}') {
        depth--;
        const closeTok = this.next();
        if (started && depth <= 0) {
          endLine = closeTok.line;
          break;
        }
        continue;
      }
      if (!started) {
        this.next();
        continue;
      }
      const prevPos = this.pos;
      const stmt = this.parseStatement();
      if (stmt) body.push(stmt);
      if (this.pos === prevPos) this.next();
    }
    return { body, endLine };
  }

  /** Parse Python statements bounded by the indentation of `startLine`. */
  _parsePythonIndentedBody(startLine, baseIndent) {
    const body = [];
    const endLine = this._findPythonBlockEnd(startLine, baseIndent);
    while (this.pos < this.tokens.length) {
      const peekTok = this.peek();
      if (!peekTok || peekTok.line > endLine) break;
      const prevPos = this.pos;
      const stmt = this.parseStatement();
      if (stmt) body.push(stmt);
      if (this.pos === prevPos) this.next();
    }
    return { body, endLine };
  }

  /** JS/TS shorthand method `name(params) { ... }` (class/object bodies). */
  parseShorthandMethod(isAsync = false) {
    const nameTok = this.next(); // identifier
    const params = [];
    if (this.peek()?.value === '(') {
      this.next(); // consume (
      while (this.pos < this.tokens.length && this.peek()?.value !== ')') {
        const paramTok = this.peek();
        if (paramTok?.type === TokenType.IDENTIFIER) params.push(paramTok.value);
        this.next();
      }
      if (this.peek()?.value === ')') this.next(); // consume )
    }
    const { body, endLine } = this._parseJsBraceBody(nameTok.line);
    return {
      type: NodeType.FUNCTION_DECLARATION,
      name: nameTok.value,
      params,
      isAsync,
      body,
      range: { startLine: nameTok.line, endLine },
      line: nameTok.line,
      col: nameTok.col,
    };
  }

  _nextSigIdx(fromIdx) {
    let i = fromIdx;
    while (i < this.tokens.length && (this.tokens[i].type === TokenType.WHITESPACE || this.tokens[i].type === TokenType.NEWLINE)) i++;
    return i;
  }

  _prevSigIdx(fromIdx) {
    let i = fromIdx;
    while (i >= 0 && (this.tokens[i].type === TokenType.WHITESPACE || this.tokens[i].type === TokenType.NEWLINE)) i--;
    return i;
  }

  /** True when the tokens at `pos` look like `ident(...) {` (method shorthand). */
  _looksLikeMethodShorthand(pos) {
    if (this.tokens[pos]?.type !== TokenType.IDENTIFIER) return false;
    const openIdx = this._nextSigIdx(pos + 1);
    if (this.tokens[openIdx]?.value !== '(') return false;
    let depth = 0;
    for (let i = openIdx; i < this.tokens.length; i++) {
      const v = this.tokens[i].value;
      if (v === '(') depth++;
      else if (v === ')') {
        depth--;
        if (depth === 0) return this.tokens[this._nextSigIdx(i + 1)]?.value === '{';
      }
    }
    return false;
  }

  /**
   * Extract arrow-function params from the tokens immediately preceding `=>`.
   * `hist` ends just before the arrow token. Returns {params,line,col} or null.
   */
  _extractArrowParams(rawHist) {
    const hist = rawHist.filter(t => t.type !== TokenType.WHITESPACE && t.type !== TokenType.NEWLINE);
    if (!hist.length) return null;
    const last = hist[hist.length - 1];
    if (last.value === ')') {
      let depth = 0;
      let openIdx = -1;
      for (let j = hist.length - 1; j >= 0; j--) {
        if (hist[j].value === ')') depth++;
        else if (hist[j].value === '(') { depth--; if (depth === 0) { openIdx = j; break; } }
      }
      if (openIdx === -1) return null;
      const params = [];
      for (let j = openIdx + 1; j < hist.length - 1; j++) {
        if (hist[j].type === TokenType.IDENTIFIER) params.push(hist[j].value);
      }
      return { params, line: hist[openIdx].line, col: hist[openIdx].col };
    }
    if (last.type === TokenType.IDENTIFIER) {
      return { params: [last.value], line: last.line, col: last.col };
    }
    return null;
  }

  /**
   * Scan an already-consumed token span for arrow functions and object/class
   * shorthand methods, synthesizing FUNCTION_DECLARATION nodes (with parsed
   * bodies) into _pendingFnNodes. Ranges are exact, so ScopeTree resolves
   * them correctly at any nesting depth. Already-covered spans are skipped.
   */
  _scanSpanForFunctions(startPos, endPos) {
    if (this.lang === 'python') return;
    let i = startPos;
    while (i < endPos) {
      const tok = this.tokens[i];
      if (!tok) break;

      if (tok.value === '=>') {
        const hist = this.tokens.slice(Math.max(startPos, i - 60), i);
        const paramsInfo = this._extractArrowParams(hist);
        if (paramsInfo) {
          const alreadyCovered = this._pendingFnNodes.some(f => f.range.startLine <= paramsInfo.line && paramsInfo.line <= f.range.endLine);
          let body = [];
          let endLine = tok.line;
          let spanEnd = i + 1;
          if (this.tokens[i + 1]?.value === '{') {
            const saved = this.pos;
            this.pos = i + 1;
            const r = this._parseJsBraceBody(tok.line);
            body = r.body;
            endLine = r.endLine;
            spanEnd = this.pos;
            this.pos = saved;
          } else {
            let d = 0;
            let j = i + 1;
            while (j < endPos) {
              const bt = this.tokens[j];
              if (bt.value === '(' || bt.value === '[' || bt.value === '{') d++;
              else if (bt.value === ')' || bt.value === ']' || bt.value === '}') { if (d === 0) break; d--; }
              else if ((bt.value === ',' || bt.value === ';') && d === 0) break;
              else if (bt.value === '\n' && d === 0) break;
              endLine = bt.line;
              j++;
            }
            spanEnd = j;
          }
          if (!alreadyCovered) {
            this._pendingFnNodes.push({
              type: NodeType.FUNCTION_DECLARATION,
              name: '(callback)',
              params: paramsInfo.params,
              isAsync: false,
              body,
              range: { startLine: paramsInfo.line, endLine },
              line: paramsInfo.line,
              col: paramsInfo.col,
            });
          }
          i = spanEnd;
          continue;
        }
      }

      // Object-literal shorthand method: prev significant token is { or ,
      if (tok.type === TokenType.IDENTIFIER && this._looksLikeMethodShorthand(i)) {
        const prev = this.tokens[this._prevSigIdx(i - 1)];
        if (prev && (prev.value === '{' || prev.value === ',')) {
          const saved = this.pos;
          this.pos = i;
          const fn = this.parseShorthandMethod(false);
          const spanEnd = this.pos;
          this.pos = saved;
          const covered = this._pendingFnNodes.some(f => f.range.startLine <= fn.range.startLine && fn.range.startLine <= f.range.endLine);
          if (!covered) this._pendingFnNodes.push(fn);
          i = spanEnd;
          continue;
        }
      }
      i++;
    }
  }

  /** Python `with expr as target:` — targets scoped to the with-body block. */
  parseWithStatement() {
    const withKw = this.next();
    const targets = [];
    let depth = 0;
    while (this.pos < this.tokens.length) {
      const tok = this.next();
      if (!tok) break;
      if (tok.value === '(' || tok.value === '[' || tok.value === '{') depth++;
      else if (tok.value === ')' || tok.value === ']' || tok.value === '}') depth = Math.max(0, depth - 1);
      else if (tok.type === TokenType.KEYWORD && tok.value === 'as' && depth >= 0) {
        const nextTok = this.peek();
        if (nextTok?.type === TokenType.IDENTIFIER) {
          targets.push(nextTok.value);
          this.next();
        }
      }
      if (tok.value === ':' && depth === 0) break;
      if (tok.value === '\n' && depth === 0) break;
    }
    const { body, endLine } = this._parsePythonIndentedBody(withKw.line, this._getLineIndent(withKw.line));
    return {
      type: NodeType.WITH_STATEMENT,
      targets,
      body,
      line: withKw.line,
      col: withKw.col,
      range: { startLine: withKw.line, endLine },
    };
  }

  _readInitializer(stopOnComma = false) {
    const firstTok = this.peek();
    if (!firstTok) return { init: null, isStatic: false, line: 1 };
    const spanStart = this.pos;

    let depth = 0;
    let initParts = [];
    let allLiterals = true;
    const bracketStack = [];
    let prevTok = null;
    const staticLiterals = new Set(['true', 'false', 'null', 'undefined', 'True', 'False', 'None']);
    const startLine = firstTok.line;

    while (this.pos < this.tokens.length) {
      const tok = this.peek();
      if (!tok) break;
      if (depth === 0) {
        if (tok.value === ';' || tok.value === '\n' || tok.value === '}') break;
        if (stopOnComma && tok.value === ',') break;
        if (tok.line > startLine && tok.type === TokenType.KEYWORD) break;
      }

      this.next();
      initParts.push(tok.value);

      if (tok.value === '(' || tok.value === '[' || tok.value === '{') {
        // Grouping parens and array/object literal brackets are static when
        // their contents are; indexing/calling brackets (prev is a value)
        // belong to a dynamic expression — the preceding identifier already
        // cleared allLiterals in that case.
        const isLiteralBracket = !prevTok
          || ['(', '[', '{', ',', ':', '+', '-', '!', '='].includes(prevTok.value)
          || prevTok.type === TokenType.KEYWORD;
        bracketStack.push(tok.value);
        depth++;
        if (!isLiteralBracket) allLiterals = false;
      } else if (tok.value === ')' || tok.value === ']' || tok.value === '}') {
        bracketStack.pop();
        depth = Math.max(0, depth - 1);
      } else if (tok.value === ',' && depth > 0) {
        // element separator inside an array/object/tuple literal
      } else if (tok.value === ':' && bracketStack[bracketStack.length - 1] === '{') {
        // key separator inside an object literal
      } else if (tok.type === TokenType.IDENTIFIER && bracketStack[bracketStack.length - 1] === '{' && this.peek()?.value === ':') {
        // object-literal key (the following ':' is handled above)
      } else if (tok.type === TokenType.STRING || tok.type === TokenType.TEMPLATE || tok.type === TokenType.NUMBER) {
        // Template literals with ${...} are dynamic
        if (tok.type === TokenType.TEMPLATE && tok.value.includes('${')) {
          allLiterals = false;
        }
      } else if (tok.type === TokenType.KEYWORD && staticLiterals.has(tok.value)) {
        // allowed literal keyword
      } else if (tok.type === TokenType.OPERATOR && (tok.value === '+' || tok.value === '-' || tok.value === '!')) {
        // simple unary/concatenation between literals
      } else {
        allLiterals = false;
      }
      prevTok = tok;
    }

    // Synthesize scopes for arrows/methods inside this initializer span.
    this._scanSpanForFunctions(spanStart, this.pos);

    const hasValue = initParts.length > 0;
    return {
      init: hasValue ? initParts.join(' ') : null,
      isStatic: hasValue && allLiterals,
      line: firstTok.line,
    };
  }

  parseClassDeclaration() {
    const classKw = this.next();
    const nameToken = this.peek()?.type === TokenType.IDENTIFIER ? this.next() : null;
    const name = nameToken ? nameToken.value : '(anonymous)';
    let endLine = classKw.line + 30;
    if (this.lang === 'python') {
      endLine = this._findPythonBlockEnd(classKw.line, this._getLineIndent(classKw.line));
    } else {
      // Scan (without consuming) for the class body's matching close brace.
      let braceDepth = 0;
      let opened = false;
      for (let i = this.pos; i < this.tokens.length; i++) {
        const t = this.tokens[i];
        if (t.value === '{') { braceDepth++; opened = true; }
        else if (t.value === '}') {
          braceDepth--;
          if (opened && braceDepth === 0) { endLine = t.line; break; }
        }
      }
    }
    return {
      type: NodeType.CLASS_DECLARATION,
      name,
      line: classKw.line,
      col: classKw.col,
      range: { startLine: classKw.line, endLine },
    };
  }

  _tryParseArrowFunction() {
    const savePos = this.pos;
    let isAsync = false;
    if (this.peek()?.type === TokenType.KEYWORD && this.peek()?.value === 'async') {
      isAsync = true;
      this.next();
    }
    const params = [];
    if (this.peek()?.value === '(') {
      this.next();
      while (this.pos < this.tokens.length && this.peek()?.value !== ')') {
        const tok = this.next();
        if (tok?.type === TokenType.IDENTIFIER) params.push(tok.value);
        if (tok?.line > (this.tokens[savePos]?.line || 0) + 3) {
          this.pos = savePos;
          return null;
        }
      }
      if (this.peek()?.value !== ')') { this.pos = savePos; return null; }
      this.next();
    } else if (this.peek()?.type === TokenType.IDENTIFIER && this.peek(1)?.value === '=>') {
      params.push(this.next().value);
    } else {
      this.pos = savePos;
      return null;
    }

    if (this.peek()?.value !== '=>') {
      this.pos = savePos;
      return null;
    }
    this.next(); // consume =>
    const startLine = this.tokens[savePos]?.line || 1;
    let endLine = startLine;
    const body = [];
    if (this.peek()?.value === '{') {
      let depth = 0;
      let started = false;
      while (this.pos < this.tokens.length) {
        const peekTok = this.peek();
        if (!peekTok) break;
        if (peekTok.value === '{') { depth++; started = true; this.next(); continue; }
        if (peekTok.value === '}') {
          depth--;
          const closeTok = this.next();
          if (started && depth <= 0) { endLine = closeTok.line; break; }
          continue;
        }
        const prevPos = this.pos;
        const stmt = this.parseStatement();
        if (stmt) body.push(stmt);
        if (this.pos === prevPos) this.next();
      }
    }
    return {
      type: NodeType.FUNCTION_DECLARATION,
      name: '(arrow)',
      params,
      isAsync,
      body,
      range: { startLine, endLine },
      line: startLine,
      col: this.tokens[savePos]?.col || 1,
    };
  }

  parseVariableDeclaration() {
    const kindTok = this.next(); // const, let, var
    const declarations = [];

    while (this.pos < this.tokens.length) {
      const idTok = this.peek();
      if (idTok?.type !== TokenType.IDENTIFIER) break;
      const id = this.next().value;
      let init = null;
      let isStatic = false;
      let fnNode = null;

      if (this.peek()?.value === '=') {
        this.next(); // consume =
        if (this.lang !== 'python') {
          fnNode = this._tryParseArrowFunction();
          if (fnNode) fnNode.name = id;
        }
        if (!fnNode) {
          const parsed = this._readInitializer(true);
          init = parsed.init;
          isStatic = parsed.isStatic;
        }
      }

      declarations.push({
        name: id,
        kind: kindTok.value,
        init,
        isStatic,
        fnNode,
        line: kindTok.line,
        col: kindTok.col,
      });

      if (this.peek()?.value === ',') {
        this.next();
      } else {
        break;
      }
    }

    return {
      type: NodeType.VARIABLE_DECLARATION,
      kind: kindTok.value,
      declarations,
      line: kindTok.line,
    };
  }

  parseAssignment() {
    const targetTok = this.next(); // identifier
    let target = targetTok.value;
    while (this.peek()?.value === '.') {
      this.next(); // consume .
      while (this.peek()?.type === TokenType.NEWLINE) this.next();
      const prop = this.next();
      if (prop) target += '.' + prop.value;
    }
    this.next(); // consume =
    const parsed = this._readInitializer(false);

    return {
      type: NodeType.ASSIGNMENT,
      target,
      value: parsed.init,
      isStatic: parsed.isStatic,
      line: targetTok.line || parsed.line || 1,
    };
  }

  parseImportDeclaration() {
    const importKw = this.next();
    let source = '';
    const importedNames = [];

    while (this.pos < this.tokens.length && this.peek()?.value !== '\n' && this.peek()?.value !== ';') {
      const tok = this.next();
      if (tok.type === TokenType.IDENTIFIER && tok.value !== 'from' && tok.value !== 'as' && tok.value !== 'import') {
        importedNames.push(tok.value);
      } else if (tok.type === TokenType.STRING) {
        source = tok.value.replace(/['"]/g, '');
      }
    }

    return {
      type: NodeType.IMPORT_DECLARATION,
      source,
      importedNames,
      line: importKw.line,
    };
  }

  parseTryStatement() {
    const tryKw = this.next();
    const body = [];
    let endLine = tryKw.line;

    if (this.lang === 'python') {
      // Consume `try:` header, then the indented body; except/finally clauses
      // at the same indent extend the same TryStatement node.
      while (this.pos < this.tokens.length && this.peek()?.value !== '\n') {
        const tok = this.next();
        if (tok?.value === ':') break;
      }
      const baseIndent = this._getLineIndent(tryKw.line);
      const first = this._parsePythonIndentedBody(tryKw.line, baseIndent);
      body.push(...first.body);
      endLine = first.endLine;
      while (this.peek()?.type === TokenType.KEYWORD && ['except', 'finally'].includes(this.peek().value)
        && this._getLineIndent(this.peek().line) === baseIndent) {
        const clauseLine = this.peek().line;
        while (this.pos < this.tokens.length && this.peek()?.value !== '\n') {
          const tok = this.next();
          if (tok?.value === ':') break;
        }
        const clause = this._parsePythonIndentedBody(clauseLine, baseIndent);
        body.push(...clause.body);
        endLine = clause.endLine;
      }
    } else {
      const first = this._parseJsBraceBody(tryKw.line);
      body.push(...first.body);
      endLine = first.endLine;
      // Optional catch clause (with or without binding) and finally clause.
      for (const keyword of ['catch', 'finally']) {
        if (this.peek()?.type !== TokenType.KEYWORD || this.peek().value !== keyword) continue;
        this.next(); // consume catch/finally
        if (keyword === 'catch' && this.peek()?.value === '(') {
          let depth = 0;
          while (this.pos < this.tokens.length) {
            const tok = this.next();
            if (!tok) break;
            if (tok.value === '(') depth++;
            else if (tok.value === ')') { depth--; if (depth <= 0) break; }
          }
        }
        const clause = this._parseJsBraceBody(this.peek()?.line || endLine);
        body.push(...clause.body);
        endLine = clause.endLine;
      }
    }

    return {
      type: NodeType.TRY_STATEMENT,
      body,
      line: tryKw.line,
      range: { startLine: tryKw.line, endLine },
    };
  }

  parseExpressionStatement() {
    const spanStart = this.pos;
    const firstTok = this.next();
    let callChain = [firstTok.value];

    while (this.pos < this.tokens.length) {
      const nextTok = this.peek();
      if (nextTok?.value === '.' || nextTok?.value === '?.') {
        this.next(); // consume .
        const propTok = this.next();
        if (propTok) callChain.push(propTok.value);
      } else if (nextTok?.value === '(') {
        // Call expression — consume the full argument list depth-aware so
        // nested calls/callbacks don't truncate at the first ')'.
        this.next(); // consume (
        const args = [];
        let depth = 1;
        while (this.pos < this.tokens.length) {
          const t = this.peek();
          if (!t) break;
          if (t.value === ')' && depth === 1) break;
          if (t.value === '}' && depth === 1) break;
          if (t.value === '(' || t.value === '[' || t.value === '{') depth++;
          else if (t.value === ')' || t.value === ']' || t.value === '}') depth = Math.max(1, depth - 1);
          const argTok = this.next();
          if (argTok && argTok.value !== ',') {
            args.push(argTok.value);
          }
        }
        if (this.peek()?.value === ')') this.next();

        this._scanSpanForFunctions(spanStart, this.pos);
        return {
          type: NodeType.CALL_EXPRESSION,
          callee: callChain.join('.'),
          args,
          line: firstTok.line,
          col: firstTok.col,
        };
      } else {
        break;
      }
    }

    return null;
  }
}

export default ASTParser;
