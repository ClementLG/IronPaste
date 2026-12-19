// ironpaste/static/js/highlight.js
// Lightweight, linear-time, pure-DOM syntax highlighter (zero innerHTML, zero XSS).

const highlightUtils = (() => {
  const MAX_HIGHLIGHT_CHARS = 300000;

  const KEYWORDS = {
    python: new Set([
      'False', 'None', 'True', 'and', 'as', 'assert', 'async', 'await', 'break',
      'class', 'continue', 'def', 'del', 'elif', 'else', 'except', 'finally',
      'for', 'from', 'global', 'if', 'import', 'in', 'is', 'lambda', 'nonlocal',
      'not', 'or', 'pass', 'raise', 'return', 'try', 'while', 'with', 'yield',
      'match', 'case',
    ]),
    javascript: new Set([
      'async', 'await', 'break', 'case', 'catch', 'class', 'const', 'continue',
      'debugger', 'default', 'delete', 'do', 'else', 'export', 'extends', 'false',
      'finally', 'for', 'from', 'function', 'if', 'import', 'in', 'instanceof',
      'let', 'new', 'null', 'of', 'return', 'static', 'super', 'switch', 'this',
      'throw', 'true', 'try', 'typeof', 'undefined', 'var', 'void', 'while', 'yield',
    ]),
    typescript: new Set([
      'abstract', 'any', 'as', 'async', 'await', 'boolean', 'break', 'case', 'catch',
      'class', 'const', 'continue', 'declare', 'default', 'delete', 'do', 'else',
      'enum', 'export', 'extends', 'false', 'finally', 'for', 'from', 'function',
      'if', 'implements', 'import', 'in', 'instanceof', 'interface', 'keyof', 'let',
      'namespace', 'never', 'new', 'null', 'number', 'of', 'private', 'protected',
      'public', 'readonly', 'return', 'static', 'string', 'super', 'switch', 'this',
      'throw', 'true', 'try', 'type', 'typeof', 'undefined', 'unknown', 'var', 'void',
      'while', 'yield',
    ]),
    c: new Set([
      'auto', 'break', 'case', 'char', 'const', 'continue', 'default', 'do', 'double',
      'else', 'enum', 'extern', 'float', 'for', 'goto', 'if', 'inline', 'int', 'long',
      'register', 'return', 'short', 'signed', 'sizeof', 'static', 'struct', 'switch',
      'typedef', 'union', 'unsigned', 'void', 'volatile', 'while', 'NULL', 'true', 'false',
    ]),
    cpp: new Set([
      'alignas', 'auto', 'bool', 'break', 'case', 'catch', 'char', 'class', 'const',
      'constexpr', 'continue', 'default', 'delete', 'do', 'double', 'else', 'enum',
      'explicit', 'extern', 'false', 'float', 'for', 'friend', 'goto', 'if', 'inline',
      'int', 'long', 'namespace', 'new', 'noexcept', 'nullptr', 'operator', 'override',
      'private', 'protected', 'public', 'return', 'short', 'signed', 'sizeof', 'static',
      'struct', 'switch', 'template', 'this', 'throw', 'true', 'try', 'typedef',
      'typename', 'union', 'unsigned', 'using', 'virtual', 'void', 'volatile', 'while',
    ]),
    go: new Set([
      'break', 'case', 'chan', 'const', 'continue', 'default', 'defer', 'else',
      'fallthrough', 'for', 'func', 'go', 'goto', 'if', 'import', 'interface', 'map',
      'package', 'range', 'return', 'select', 'struct', 'switch', 'type', 'var',
      'true', 'false', 'nil', 'iota', 'string', 'int', 'int64', 'bool', 'byte', 'error',
    ]),
    rust: new Set([
      'as', 'async', 'await', 'break', 'const', 'continue', 'crate', 'dyn', 'else',
      'enum', 'extern', 'false', 'fn', 'for', 'if', 'impl', 'in', 'let', 'loop',
      'match', 'mod', 'move', 'mut', 'pub', 'ref', 'return', 'self', 'Self', 'static',
      'struct', 'super', 'trait', 'true', 'type', 'unsafe', 'use', 'where', 'while',
    ]),
    bash: new Set([
      'if', 'then', 'else', 'elif', 'fi', 'case', 'esac', 'for', 'select', 'while',
      'until', 'do', 'done', 'in', 'function', 'time', 'local', 'export', 'readonly',
      'unset', 'return', 'exit', 'true', 'false', 'echo', 'cd', 'set',
    ]),
    sql: new Set([
      'SELECT', 'FROM', 'WHERE', 'INSERT', 'INTO', 'VALUES', 'UPDATE', 'SET', 'DELETE',
      'CREATE', 'TABLE', 'DROP', 'ALTER', 'INDEX', 'JOIN', 'INNER', 'LEFT', 'RIGHT',
      'OUTER', 'ON', 'AS', 'AND', 'OR', 'NOT', 'NULL', 'IS', 'IN', 'LIKE', 'ORDER',
      'BY', 'GROUP', 'HAVING', 'LIMIT', 'OFFSET', 'DISTINCT', 'UNION', 'ALL', 'CASE',
      'WHEN', 'THEN', 'ELSE', 'END', 'PRIMARY', 'KEY', 'FOREIGN', 'REFERENCES', 'TRUE',
      'FALSE', 'BEGIN', 'COMMIT', 'ROLLBACK', 'WITH', 'RETURNING',
    ]),
  };

  function detectLanguage(text) {
    const sample = text.slice(0, 4000).trim();
    if (!sample) return 'text';

    // JSON check
    if (
      (sample.startsWith('{') && sample.endsWith('}')) ||
      (sample.startsWith('[') && sample.endsWith(']'))
    ) {
      try {
        JSON.parse(text);
        return 'json';
      } catch (_e) {
        // Not valid JSON
      }
    }

    if (/^#!\/.*(ba|z|a)?sh\b/.test(sample)) return 'bash';
    if (/^#!\/.*python/.test(sample)) return 'python';
    if (/^<!DOCTYPE\s+html|^<html\b|^<!--|^<[a-zA-Z][\w-]*(\s+[^>]*)?>[\s\S]*<\/[a-zA-Z][\w-]*>/.test(sample)) {
      return 'html';
    }
    if (/\b(SELECT|INSERT\s+INTO|CREATE\s+TABLE|UPDATE\s+\w+\s+SET)\b/i.test(sample)) return 'sql';
    if (/\bdef\s+\w+\s*\(.*\)\s*(->\s*[^:]+)?:\s*$/m.test(sample) || /^\s*(from\s+\S+\s+import|import\s+\w+)/m.test(sample)) {
      return 'python';
    }
    if (/\bpackage\s+\w+\b/.test(sample) && /\bfunc\s+\w+/.test(sample)) return 'go';
    if (/\bfn\s+\w+\s*\(/.test(sample) && /\blet\s+(mut\s+)?\w+/.test(sample)) return 'rust';
    if (/^\s*#include\s*[<"]/m.test(sample)) return 'cpp';
    if (/\b(interface|type)\s+\w+\s*[={]/.test(sample) && /:\s*(string|number|boolean)\b/.test(sample)) {
      return 'typescript';
    }
    if (/\b(const|let|var|function)\s+\w+/.test(sample) || /=>\s*\{/.test(sample)) return 'javascript';
    if (/^[.#]?[\w-]+\s*\{[^}]*:[^}]*\}/m.test(sample)) return 'css';
    if (/^[\w-]+:\s+.+$/m.test(sample) && !sample.includes(';')) return 'yaml';
    if (/^#{1,6}\s+.+/m.test(sample)) return 'markdown';

    return 'text';
  }

  function appendToken(frag, text, cls) {
    if (!text) return;
    if (!cls) {
      frag.appendChild(document.createTextNode(text));
      return;
    }
    const span = document.createElement('span');
    span.className = `tok-${cls}`;
    span.textContent = text;
    frag.appendChild(span);
  }

  function isIdentStart(ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_' || ch === '$';
  }

  function isIdentPart(ch) {
    return isIdentStart(ch) || (ch >= '0' && ch <= '9');
  }

  function isDigit(ch) {
    return ch >= '0' && ch <= '9';
  }

  function tokenizeCode(text, lang) {
    const frag = document.createDocumentFragment();
    const keywords = KEYWORDS[lang] || new Set();
    const isSql = lang === 'sql';
    const hashComments = lang === 'python' || lang === 'bash' || lang === 'yaml';
    const slashComments = !hashComments && !isSql;
    const dashComments = isSql;
    const len = text.length;
    let i = 0;

    while (i < len) {
      const ch = text[i];
      const next = i + 1 < len ? text[i + 1] : '';

      // Single-line comments (# or // or --)
      if (
        (hashComments && ch === '#') ||
        (slashComments && ch === '/' && next === '/') ||
        (dashComments && ch === '-' && next === '-')
      ) {
        const start = i;
        while (i < len && text[i] !== '\n') i++;
        appendToken(frag, text.slice(start, i), 'comment');
        continue;
      }

      // Block comments /* ... */
      if ((slashComments || isSql) && ch === '/' && next === '*') {
        const start = i;
        i += 2;
        while (i < len && !(text[i] === '*' && text[i + 1] === '/')) i++;
        if (i < len) i += 2;
        appendToken(frag, text.slice(start, i), 'comment');
        continue;
      }

      // Python triple quotes
      if (
        lang === 'python' &&
        (ch === '"' || ch === "'") &&
        text[i + 1] === ch &&
        text[i + 2] === ch
      ) {
        const quote = ch;
        const start = i;
        i += 3;
        while (i < len) {
          if (text[i] === '\\') {
            i += 2;
            continue;
          }
          if (text[i] === quote && text[i + 1] === quote && text[i + 2] === quote) {
            i += 3;
            break;
          }
          i++;
        }
        appendToken(frag, text.slice(start, i), 'string');
        continue;
      }

      // Strings: "...", '...', `...`
      if (ch === '"' || ch === "'" || (ch === '`' && (lang === 'javascript' || lang === 'typescript' || lang === 'go' || lang === 'bash'))) {
        const quote = ch;
        const start = i;
        i++;
        while (i < len) {
          if (text[i] === '\\') {
            i += 2;
            continue;
          }
          if (text[i] === quote) {
            i++;
            break;
          }
          if (text[i] === '\n' && quote !== '`') {
            break;
          }
          i++;
        }
        appendToken(frag, text.slice(start, i), 'string');
        continue;
      }

      // C/C++ preprocessor directives
      if ((lang === 'c' || lang === 'cpp') && ch === '#') {
        const start = i;
        while (i < len && text[i] !== '\n') i++;
        appendToken(frag, text.slice(start, i), 'meta');
        continue;
      }

      // Python decorators
      if (lang === 'python' && ch === '@' && isIdentStart(next)) {
        const start = i;
        i++;
        while (i < len && (isIdentPart(text[i]) || text[i] === '.')) i++;
        appendToken(frag, text.slice(start, i), 'meta');
        continue;
      }

      // Numbers
      if (isDigit(ch)) {
        const start = i;
        if (ch === '0' && (next === 'x' || next === 'X' || next === 'b' || next === 'B')) {
          i += 2;
          while (i < len && /[0-9a-fA-F_]/.test(text[i])) i++;
        } else {
          while (i < len && /[0-9._eE+-]/.test(text[i])) {
            if ((text[i] === '+' || text[i] === '-') && text[i - 1] !== 'e' && text[i - 1] !== 'E') {
              break;
            }
            i++;
          }
        }
        appendToken(frag, text.slice(start, i), 'number');
        continue;
      }

      // Identifiers & keywords
      if (isIdentStart(ch)) {
        const start = i;
        i++;
        while (i < len && isIdentPart(text[i])) i++;
        const word = text.slice(start, i);
        const lookup = isSql ? word.toUpperCase() : word;
        if (keywords.has(lookup)) {
          appendToken(frag, word, 'keyword');
        } else if (i < len && text[i] === '(') {
          appendToken(frag, word, 'function');
        } else {
          appendToken(frag, word, null);
        }
        continue;
      }

      // Operators / punctuation / whitespace
      const start = i;
      i++;
      while (
        i < len &&
        !isIdentStart(text[i]) &&
        !isDigit(text[i]) &&
        text[i] !== '"' &&
        text[i] !== "'" &&
        text[i] !== '`' &&
        text[i] !== '#' &&
        text[i] !== '/' &&
        text[i] !== '-' &&
        text[i] !== '@'
      ) {
        i++;
      }
      appendToken(frag, text.slice(start, i), null);
    }

    return frag;
  }

  function tokenizeJson(text) {
    const frag = document.createDocumentFragment();
    const len = text.length;
    let i = 0;

    while (i < len) {
      const ch = text[i];
      if (ch === '"') {
        const start = i;
        i++;
        while (i < len) {
          if (text[i] === '\\') {
            i += 2;
            continue;
          }
          if (text[i] === '"') {
            i++;
            break;
          }
          i++;
        }
        // Check if followed by colon (property key)
        let j = i;
        while (j < len && (text[j] === ' ' || text[j] === '\t')) j++;
        const isKey = text[j] === ':';
        appendToken(frag, text.slice(start, i), isKey ? 'attr' : 'string');
        continue;
      }
      if (isDigit(ch) || (ch === '-' && isDigit(text[i + 1]))) {
        const start = i;
        i++;
        while (i < len && /[0-9.eE+-]/.test(text[i])) i++;
        appendToken(frag, text.slice(start, i), 'number');
        continue;
      }
      if (isIdentStart(ch)) {
        const start = i;
        while (i < len && isIdentPart(text[i])) i++;
        const word = text.slice(start, i);
        if (word === 'true' || word === 'false' || word === 'null') {
          appendToken(frag, word, 'keyword');
        } else {
          appendToken(frag, word, null);
        }
        continue;
      }
      appendToken(frag, ch, null);
      i++;
    }
    return frag;
  }

  function tokenizeHtml(text) {
    const frag = document.createDocumentFragment();
    const len = text.length;
    let i = 0;

    while (i < len) {
      if (text.startsWith('<!--', i)) {
        const end = text.indexOf('-->', i + 4);
        const stop = end === -1 ? len : end + 3;
        appendToken(frag, text.slice(i, stop), 'comment');
        i = stop;
        continue;
      }
      if (text[i] === '<') {
        const start = i;
        const close = text.indexOf('>', i + 1);
        if (close === -1) {
          appendToken(frag, text.slice(start), null);
          break;
        }
        const tag = text.slice(start, close + 1);
        // Simple safe split inside tag
        const m = tag.match(/^(<\/?[!\w:-]+)([\s\S]*?)(\/?>)$/);
        if (m) {
          appendToken(frag, m[1], 'keyword');
          // Highlight attributes & quoted values
          let rest = m[2];
          let pos = 0;
          const attrRe = /([\w:-]+)(=)("[^"]*"|'[^']*')/g;
          let am;
          while ((am = attrRe.exec(rest)) !== null) {
            if (am.index > pos) appendToken(frag, rest.slice(pos, am.index), null);
            appendToken(frag, am[1], 'attr');
            appendToken(frag, am[2], null);
            appendToken(frag, am[3], 'string');
            pos = am.index + am[0].length;
          }
          if (pos < rest.length) appendToken(frag, rest.slice(pos), null);
          appendToken(frag, m[3], 'keyword');
        } else {
          appendToken(frag, tag, 'keyword');
        }
        i = close + 1;
        continue;
      }
      const nextLt = text.indexOf('<', i);
      const stop = nextLt === -1 ? len : nextLt;
      appendToken(frag, text.slice(i, stop), null);
      i = stop;
    }
    return frag;
  }

  function tokenizeCss(text) {
    const frag = document.createDocumentFragment();
    const len = text.length;
    let i = 0;
    let braceDepth = 0;

    while (i < len) {
      const ch = text[i];
      if (ch === '/' && text[i + 1] === '*') {
        const end = text.indexOf('*/', i + 2);
        const stop = end === -1 ? len : end + 2;
        appendToken(frag, text.slice(i, stop), 'comment');
        i = stop;
        continue;
      }
      if (ch === '{') {
        braceDepth++;
        appendToken(frag, ch, null);
        i++;
        continue;
      }
      if (ch === '}') {
        braceDepth = Math.max(0, braceDepth - 1);
        appendToken(frag, ch, null);
        i++;
        continue;
      }
      if (ch === '"' || ch === "'") {
        const quote = ch;
        const start = i;
        i++;
        while (i < len && text[i] !== quote) {
          if (text[i] === '\\') i++;
          i++;
        }
        if (i < len) i++;
        appendToken(frag, text.slice(start, i), 'string');
        continue;
      }
      if (braceDepth === 0 && /[\w.#@:-]/.test(ch)) {
        const start = i;
        while (i < len && text[i] !== '{' && text[i] !== '\n' && !(text[i] === '/' && text[i + 1] === '*')) i++;
        appendToken(frag, text.slice(start, i), 'keyword');
        continue;
      }
      if (braceDepth > 0 && /[\w-]/.test(ch)) {
        const start = i;
        while (i < len && /[\w-]/.test(text[i])) i++;
        const word = text.slice(start, i);
        let j = i;
        while (j < len && text[j] === ' ') j++;
        if (text[j] === ':') {
          appendToken(frag, word, 'attr');
        } else if (/^\d/.test(word)) {
          appendToken(frag, word, 'number');
        } else {
          appendToken(frag, word, null);
        }
        continue;
      }
      if (ch === '#' && /[0-9a-fA-F]/.test(text[i + 1] || '')) {
        const start = i;
        i++;
        while (i < len && /[0-9a-fA-F]/.test(text[i])) i++;
        appendToken(frag, text.slice(start, i), 'number');
        continue;
      }
      appendToken(frag, ch, null);
      i++;
    }
    return frag;
  }

  function tokenizeYaml(text) {
    const frag = document.createDocumentFragment();
    const lines = text.split('\n');
    lines.forEach((line, idx) => {
      if (idx > 0) frag.appendChild(document.createTextNode('\n'));
      const trimmed = line.trimStart();
      if (trimmed.startsWith('#')) {
        appendToken(frag, line, 'comment');
        return;
      }
      const m = line.match(/^(\s*-?\s*)([\w.-]+)(:)(.*)$/);
      if (m) {
        appendToken(frag, m[1], null);
        appendToken(frag, m[2], 'attr');
        appendToken(frag, m[3], null);
        const val = m[4];
        const vTrim = val.trim();
        if (vTrim === 'true' || vTrim === 'false' || vTrim === 'null') {
          appendToken(frag, val, 'keyword');
        } else if (/^-?\d+(\.\d+)?$/.test(vTrim)) {
          appendToken(frag, val, 'number');
        } else if ((vTrim.startsWith('"') && vTrim.endsWith('"')) || (vTrim.startsWith("'") && vTrim.endsWith("'"))) {
          appendToken(frag, val, 'string');
        } else {
          appendToken(frag, val, null);
        }
      } else {
        appendToken(frag, line, null);
      }
    });
    return frag;
  }

  function tokenizeMarkdown(text) {
    const frag = document.createDocumentFragment();
    const lines = text.split('\n');
    lines.forEach((line, idx) => {
      if (idx > 0) frag.appendChild(document.createTextNode('\n'));
      if (/^\s*#{1,6}\s/.test(line)) {
        appendToken(frag, line, 'keyword');
      } else if (/^\s*```/.test(line)) {
        appendToken(frag, line, 'meta');
      } else if (/^\s*>/.test(line)) {
        appendToken(frag, line, 'comment');
      } else {
        appendToken(frag, line, null);
      }
    });
    return frag;
  }

  /**
   * Safely renders plaintext or syntax-highlighted DOM nodes into `container`.
   * Returns the resolved language name.
   */
  function renderToElement(container, text, language) {
    container.textContent = '';
    const pre = document.createElement('pre');
    pre.className = 'code-block';
    const code = document.createElement('code');

    let resolved = language || 'text';
    if (resolved === 'auto') {
      resolved = detectLanguage(text);
    }

    if (resolved === 'text' || text.length > MAX_HIGHLIGHT_CHARS) {
      code.textContent = text;
    } else if (resolved === 'json') {
      code.appendChild(tokenizeJson(text));
    } else if (resolved === 'html') {
      code.appendChild(tokenizeHtml(text));
    } else if (resolved === 'css') {
      code.appendChild(tokenizeCss(text));
    } else if (resolved === 'yaml') {
      code.appendChild(tokenizeYaml(text));
    } else if (resolved === 'markdown') {
      code.appendChild(tokenizeMarkdown(text));
    } else {
      code.appendChild(tokenizeCode(text, resolved));
    }

    pre.appendChild(code);
    container.appendChild(pre);
    return resolved;
  }

  return {
    renderToElement,
    detectLanguage,
  };
})();
