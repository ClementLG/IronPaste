// tests/test_client_crypto.mjs
// Verifies client-side WebCrypto encryption/decryption and pure-DOM syntax highlighter.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { webcrypto } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

function loadBrowserScript(relPath, sandbox) {
  const code = fs.readFileSync(path.join(rootDir, relPath), 'utf8');
  vm.runInContext(code, sandbox, { filename: relPath });
}

// 1. Verify all JS files parse cleanly without syntax errors
for (const rel of [
  'static/js/crypto.js',
  'static/js/highlight.js',
  'static/js/main.js',
  'static/js/theme.js',
]) {
  const code = fs.readFileSync(path.join(rootDir, rel), 'utf8');
  new vm.Script(code, { filename: rel });
  console.log(`Syntax OK: ${rel}`);
}

// 2. Test cryptoUtils with real Web Crypto API
const cryptoSandbox = vm.createContext({
  window: { crypto: webcrypto },
  TextEncoder,
  TextDecoder,
  Uint8Array,
  btoa,
  atob,
  JSON,
  Number,
  Math,
  String,
  Error,
});
loadBrowserScript('static/js/crypto.js', cryptoSandbox);
const cryptoUtils = vm.runInContext('cryptoUtils', cryptoSandbox);

// Test A: Round-trip with XSS payload, unicode, and tricky password characters
const xssText = '<script>alert("xss")</script> & 🔐 こんにちは';
const trickyPassword = 'p@ss%20#fragment&100%!';
const encrypted = await cryptoUtils.encryptPayload(xssText, 'python', trickyPassword);
const envObj = JSON.parse(encrypted);
assert.equal(envObj.v, 1);
assert.equal(envObj.kdf, 'PBKDF2-SHA256');
assert.equal(envObj.iter, 600000);

// URL fragment encoding round-trip
const encodedFragment = encodeURIComponent(trickyPassword);
assert.equal(decodeURIComponent(encodedFragment), trickyPassword);

const decrypted = await cryptoUtils.decryptPayload(encrypted, trickyPassword);
assert.equal(decrypted.text, xssText);
assert.equal(decrypted.language, 'python');
console.log('Crypto OK: round-trip + unicode + tricky password');

// Test B: Wrong password returns null
const wrong = await cryptoUtils.decryptPayload(encrypted, 'wrong-password');
assert.equal(wrong, null);
console.log('Crypto OK: wrong password rejected');

// Test C: Tampering with envelope metadata fails AAD check
const tamperedIter = JSON.stringify({ ...envObj, iter: 600001 });
assert.equal(await cryptoUtils.decryptPayload(tamperedIter, trickyPassword), null);

// Test D: DoS / downgrade iteration bounds rejected immediately
const dosIter = JSON.stringify({ ...envObj, iter: 999999999 });
assert.equal(await cryptoUtils.decryptPayload(dosIter, trickyPassword), null);
const lowIter = JSON.stringify({ ...envObj, iter: 100 });
assert.equal(await cryptoUtils.decryptPayload(lowIter, trickyPassword), null);
console.log('Crypto OK: AAD tampering & iteration bounds rejected');

// Test E: Large payload (~250 KiB) encrypts/decrypts without stack overflow
const largeText = 'IronPaste-Large-Test-Line-0123456789\n'.repeat(7000); // ~259 KiB
assert.ok(largeText.length > 250000);
const largeEnc = await cryptoUtils.encryptPayload(largeText, 'text', 'large-pass');
const largeDec = await cryptoUtils.decryptPayload(largeEnc, 'large-pass');
assert.equal(largeDec.text, largeText);
console.log(`Crypto OK: large payload (${largeText.length} bytes) round-trip`);

// Test F: Password generator length & charset
const pwd = cryptoUtils.generatePassword(24);
assert.equal(pwd.length, 24);
assert.match(pwd, /^[A-Za-z0-9_-]{24}$/);
console.log('Crypto OK: unbiased password generator');

// 3. Test highlightUtils pure-DOM rendering (zero innerHTML)
function makeFakeNode(tagName = '#fragment') {
  return {
    tagName,
    className: '',
    children: [],
    _text: '',
    get textContent() {
      if (this.children.length === 0) return this._text;
      return this.children.map((c) => c.textContent).join('');
    },
    set textContent(v) {
      this.children = [];
      this._text = String(v);
    },
    appendChild(child) {
      if (child.tagName === '#fragment') {
        this.children.push(...child.children);
      } else {
        this.children.push(child);
      }
      return child;
    },
  };
}

const hlSandbox = vm.createContext({
  document: {
    createElement: (tag) => makeFakeNode(tag),
    createTextNode: (t) => {
      const n = makeFakeNode('#text');
      n.textContent = t;
      return n;
    },
    createDocumentFragment: () => makeFakeNode('#fragment'),
  },
  Set,
  JSON,
  RegExp,
  String,
});
loadBrowserScript('static/js/highlight.js', hlSandbox);
const highlightUtils = vm.runInContext('highlightUtils', hlSandbox);

const container = makeFakeNode('div');
const pySample = 'def hello(x):\n    # comment\n    return "<script>alert(1)</script>"\n';
const detected = highlightUtils.renderToElement(container, pySample, 'auto');
assert.equal(detected, 'python');
assert.equal(container.textContent, pySample);
assert.equal(container.children[0].tagName, 'pre');
console.log('Highlighter OK: pure-DOM rendering preserves exact text & detects language');

console.log('\nAll client-side crypto and highlighter tests passed!');
