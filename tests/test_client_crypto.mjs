// tests/test_client_crypto.mjs
// Verifies client-side WebCrypto (v2 PBKDF2-SHA512 + v1 compat + size padding),
// pure-DOM syntax highlighter, ISO/IEC 18004 SVG QR code encoder, and pure-DOM Markdown renderer.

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

// ---------------------------------------------------------------------------
// 1. Verify all JS files parse cleanly without syntax errors
// ---------------------------------------------------------------------------
for (const rel of [
  'static/js/crypto.js',
  'static/js/highlight.js',
  'static/js/markdown.js',
  'static/js/qrcode.js',
  'static/js/main.js',
  'static/js/theme.js',
]) {
  const code = fs.readFileSync(path.join(rootDir, rel), 'utf8');
  new vm.Script(code, { filename: rel });
  console.log(`Syntax OK: ${rel}`);
}

// ---------------------------------------------------------------------------
// 2. Test cryptoUtils (v2 PBKDF2-SHA512, padding, v1 compat, AAD, large paste)
// ---------------------------------------------------------------------------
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
  Object,
  Error,
});
loadBrowserScript('static/js/crypto.js', cryptoSandbox);
const cryptoUtils = vm.runInContext('cryptoUtils', cryptoSandbox);

// Test A: v2 round-trip with XSS payload, unicode, and tricky password characters
const xssText = '<script>alert("xss")</script> & 🔐 こんにちは';
const trickyPassword = 'p@ss%20#fragment&100%!';
const encrypted = await cryptoUtils.encryptPayload(xssText, 'python', trickyPassword, 'standard');
const envObj = JSON.parse(encrypted);
assert.equal(envObj.v, 2);
assert.equal(envObj.kdf, 'PBKDF2-SHA512');
assert.equal(envObj.iter, 600000);
assert.equal(Buffer.from(envObj.salt, 'base64').length, 32);

// Verify 256-byte size padding: two short texts of different lengths produce identical ciphertext length!
const encShort1 = JSON.parse(await cryptoUtils.encryptPayload('a', 'text', 'pw'));
const encShort2 = JSON.parse(await cryptoUtils.encryptPayload('a'.repeat(120), 'text', 'pw'));
assert.equal(
  Buffer.from(encShort1.ct, 'base64').length,
  Buffer.from(encShort2.ct, 'base64').length,
  'Padded short plaintexts should have identical ciphertext length'
);
assert.equal((Buffer.from(encShort1.ct, 'base64').length - 16) % 256, 0);

const decrypted = await cryptoUtils.decryptPayload(encrypted, trickyPassword);
assert.equal(decrypted.text, xssText);
assert.equal(decrypted.language, 'python');
console.log('Crypto OK: v2 PBKDF2-SHA512 round-trip + 256-byte padding + unicode');

// Test B: High KDF strength (1,000,000 iterations)
const encHigh = await cryptoUtils.encryptPayload('paranoid-secret', 'markdown', 'strong-pw', 'high');
assert.equal(JSON.parse(encHigh).iter, 1000000);
const decHigh = await cryptoUtils.decryptPayload(encHigh, 'strong-pw');
assert.equal(decHigh.text, 'paranoid-secret');
assert.equal(decHigh.language, 'markdown');
console.log('Crypto OK: High KDF strength (1M SHA-512)');

// Test C: Backward compatibility with v1 PBKDF2-SHA256 envelopes
{
  const salt = webcrypto.getRandomValues(new Uint8Array(16));
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const saltB64 = Buffer.from(salt).toString('base64');
  const km = await webcrypto.subtle.importKey('raw', new TextEncoder().encode('legacy-pw'), 'PBKDF2', false, ['deriveKey']);
  const key = await webcrypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' },
    km,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const aad = new TextEncoder().encode(`ironpaste|v=1|kdf=PBKDF2-SHA256|iter=600000|salt=${saltB64}`);
  const ctBuf = await webcrypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    key,
    new TextEncoder().encode(JSON.stringify({ text: 'legacy-v1-data', language: 'json' }))
  );
  const v1Envelope = JSON.stringify({
    v: 1,
    kdf: 'PBKDF2-SHA256',
    iter: 600000,
    salt: saltB64,
    iv: Buffer.from(iv).toString('base64'),
    ct: Buffer.from(ctBuf).toString('base64'),
  });
  const decV1 = await cryptoUtils.decryptPayload(v1Envelope, 'legacy-pw');
  assert.equal(decV1.text, 'legacy-v1-data');
  assert.equal(decV1.language, 'json');
  console.log('Crypto OK: v1 PBKDF2-SHA256 backward compatibility');
}

// Test D: Wrong password, AAD tampering, KDF-version mismatch, oversized password, and iteration DoS/downgrade rejected
assert.equal(await cryptoUtils.decryptPayload(encrypted, 'wrong-password'), null);
assert.equal(await cryptoUtils.decryptPayload(encrypted, 'x'.repeat(2000)), null);
await assert.rejects(() => cryptoUtils.encryptPayload('hi', 'text', 'x'.repeat(2000)));
assert.equal(await cryptoUtils.decryptPayload(JSON.stringify({ ...envObj, iter: 600001 }), trickyPassword), null);
assert.equal(await cryptoUtils.decryptPayload(JSON.stringify({ ...envObj, kdf: 'PBKDF2-SHA256' }), trickyPassword), null);
assert.equal(await cryptoUtils.decryptPayload(JSON.stringify({ ...envObj, iter: 999999999 }), trickyPassword), null);
assert.equal(await cryptoUtils.decryptPayload(JSON.stringify({ ...envObj, iter: 100 }), trickyPassword), null);
console.log('Crypto OK: wrong/oversized password, AAD tampering, KDF pinning & iteration bounds rejected');

// Test E: Large payload (~259 KiB) encrypts/decrypts without stack overflow
const largeText = 'IronPaste-Large-Test-Line-0123456789\n'.repeat(7000);
const largeEnc = await cryptoUtils.encryptPayload(largeText, 'text', 'large-pass');
const largeDec = await cryptoUtils.decryptPayload(largeEnc, 'large-pass');
assert.equal(largeDec.text, largeText);
console.log(`Crypto OK: large payload (${largeText.length} bytes) round-trip`);

// Test F: Unbiased password generator (default 43 chars = 258 bits post-quantum entropy)
const pwd = cryptoUtils.generatePassword();
assert.equal(pwd.length, 43);
assert.match(pwd, /^[A-Za-z0-9_-]{43}$/);
console.log('Crypto OK: unbiased 43-char (258-bit) password generator');

// ---------------------------------------------------------------------------
// Minimal Pure-DOM Harness for Highlight, Markdown, and QR SVG
// ---------------------------------------------------------------------------
function makeFakeNode(tagName = '#fragment') {
  return {
    tagName,
    className: '',
    attrs: {},
    children: [],
    _text: '',
    href: '',
    target: '',
    rel: '',
    type: '',
    disabled: false,
    checked: false,
    setAttribute(k, v) {
      this.attrs[k] = String(v);
    },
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

function collectNodes(node, out = []) {
  out.push(node);
  for (const c of node.children) collectNodes(c, out);
  return out;
}

const domSandbox = vm.createContext({
  document: {
    createElement: (tag) => makeFakeNode(tag),
    createElementNS: (_ns, tag) => makeFakeNode(tag),
    createTextNode: (t) => {
      const n = makeFakeNode('#text');
      n.textContent = t;
      return n;
    },
    createDocumentFragment: () => makeFakeNode('#fragment'),
  },
  TextEncoder,
  Uint8Array,
  Array,
  Set,
  Object,
  URL,
  JSON,
  RegExp,
  Math,
  String,
  Infinity,
  Error,
});

loadBrowserScript('static/js/highlight.js', domSandbox);
loadBrowserScript('static/js/markdown.js', domSandbox);
loadBrowserScript('static/js/qrcode.js', domSandbox);

const highlightUtils = vm.runInContext('highlightUtils', domSandbox);
const markdownUtils = vm.runInContext('markdownUtils', domSandbox);
const qrCodeUtils = vm.runInContext('qrCodeUtils', domSandbox);

// ---------------------------------------------------------------------------
// 3. Test highlightUtils
// ---------------------------------------------------------------------------
{
  const container = makeFakeNode('div');
  const pySample = 'def hello(x):\n    # comment\n    return "<script>alert(1)</script>"\n';
  const detected = highlightUtils.renderToElement(container, pySample, 'auto');
  assert.equal(detected, 'python');
  assert.equal(container.textContent, pySample);
  assert.equal(container.children[0].tagName, 'pre');
  console.log('Highlighter OK: pure-DOM rendering & auto-detection');
}

// ---------------------------------------------------------------------------
// 4. Test markdownUtils (XSS resistance, URL allowlist, privacy image block)
// ---------------------------------------------------------------------------
{
  const mdContainer = makeFakeNode('div');
  const mdInput = [
    '# Title with **bold** and `code`',
    '',
    'Raw HTML <script>alert(1)</script> and <img src=x onerror=alert(1)>',
    '',
    '[Safe Link](https://example.com/path) and [Evil JS](javascript:alert(1)) and [Evil Data](data:text/html,<script>)',
    '',
    '![Tracker Pixel](https://evil.tracker/pixel.png)',
    '',
    '- [x] Done task',
    '- [ ] Open task',
    '',
    '| Col A | Col B |',
    '| --- | --- |',
    '| val1 | val2 |',
    '',
    '```python',
    'print("hi")',
    '```',
  ].join('\n');

  markdownUtils.renderToElement(mdContainer, mdInput);
  const allNodes = collectNodes(mdContainer);

  // Must NEVER create script, img, iframe, or unsafe anchors
  assert.equal(allNodes.filter((n) => n.tagName === 'script').length, 0);
  assert.equal(allNodes.filter((n) => n.tagName === 'img').length, 0);
  assert.equal(allNodes.filter((n) => n.tagName === 'iframe').length, 0);

  // Only the single safe https:// link should become an <a>
  const anchors = allNodes.filter((n) => n.tagName === 'a');
  assert.equal(anchors.length, 1);
  assert.equal(anchors[0].href, 'https://example.com/path');
  assert.equal(anchors[0].rel, 'noopener noreferrer');

  // External image rendered as privacy placeholder
  const blockedImgs = allNodes.filter((n) => n.className === 'md-blocked-img');
  assert.equal(blockedImgs.length, 1);
  assert.ok(blockedImgs[0].textContent.includes('Tracker Pixel'));

  // Raw <script> stays harmless literal text
  assert.ok(mdContainer.textContent.includes('<script>alert(1)</script>'));
  // Table, heading, checkboxes, and code block exist
  assert.equal(allNodes.filter((n) => n.tagName === 'h1').length, 1);
  assert.equal(allNodes.filter((n) => n.tagName === 'table').length, 1);
  assert.equal(allNodes.filter((n) => n.tagName === 'input').length, 2);
  assert.equal(allNodes.filter((n) => n.tagName === 'pre').length, 1);

  // Verify O(N) resistance against quadratic unclosed-delimiter DoS & deep nesting
  const dosHost = makeFakeNode('div');
  const dosPayload = '['.repeat(40000) + '`'.repeat(40000) + '*'.repeat(40000);
  const t0 = performance.now();
  markdownUtils.renderToElement(dosHost, dosPayload);
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 500, `Markdown parser took too long on pathological input: ${elapsedMs}ms`);

  // Verify native URL scheme checks
  assert.equal(markdownUtils.isSafeUrl('https://example.com/a'), true);
  assert.equal(markdownUtils.isSafeUrl('mailto:user@example.com'), true);
  assert.equal(markdownUtils.isSafeUrl('javascript:alert(1)'), false);
  assert.equal(markdownUtils.isSafeUrl('vbscript:msgbox(1)'), false);
  assert.equal(markdownUtils.isSafeUrl('data:text/html,hi'), false);
  assert.equal(markdownUtils.isSafeUrl('//evil.example/x'), false);

  console.log(`Markdown OK: pure-DOM, XSS/tracker blocked, linear-time DoS check (${Math.round(elapsedMs)}ms)`);
}

// ---------------------------------------------------------------------------
// 5. Test qrCodeUtils mathematically across ALL Versions 1..15
// ---------------------------------------------------------------------------
{
  const { ECC_M_TABLE, createMatrix, rsComputeRemainder, gfMul, GF_EXP } = qrCodeUtils._internal;

  // Verify exact bit capacity of every version V1..V15 matches ISO/IEC 18004 ECC-M table!
  for (let v = 1; v < ECC_M_TABLE.length; v++) {
    const [ecPerBlock, g1b, g1d, g2b, g2d] = ECC_M_TABLE[v];
    const expectedTotalCW = g1b * (g1d + ecPerBlock) + g2b * (g2d + ecPerBlock);
    const mat = createMatrix(v);
    let freeModules = 0;
    for (let r = 0; r < mat.size; r++) {
      for (let c = 0; c < mat.size; c++) {
        if (!mat.isFunc[r][c]) freeModules++;
      }
    }
    assert.equal(
      Math.floor(freeModules / 8),
      expectedTotalCW,
      `Version ${v} free module capacity mismatch`
    );
  }

  // Verify Reed-Solomon syndromes evaluate to 0 at alpha^0..alpha^(ec-1)
  const sampleData = [0x40, 0xd2, 0x75, 0x47, 0x76, 0x17, 0x32, 0x06, 0x27, 0x26, 0x96, 0xc6, 0xc6, 0x96, 0x70, 0xec];
  const ecCount = 10;
  const rem = rsComputeRemainder(sampleData, ecCount);
  const fullCW = [...sampleData, ...rem];
  for (let rootIdx = 0; rootIdx < ecCount; rootIdx++) {
    const alpha = GF_EXP[rootIdx];
    let evalVal = 0;
    for (const coeff of fullCW) {
      evalVal = gfMul(evalVal, alpha) ^ coeff;
    }
    assert.equal(evalVal, 0, `RS syndrome non-zero at root alpha^${rootIdx}`);
  }

  // Verify SVG rendering for short, medium (URL + password fragment), and long URLs
  for (const url of [
    'http://127.0.0.1:5005/abc12345',
    'https://paste.example.org/AbCdEf0123456789#Sup3rS3cr3tP4ssw0rd_12345',
    'https://paste.example.org/' + 'a'.repeat(180) + '#' + 'b'.repeat(40),
  ]) {
    const qrHost = makeFakeNode('div');
    const svg = qrCodeUtils.renderSvgToElement(qrHost, url, 220);
    assert.equal(svg.tagName, 'svg');
    assert.equal(svg.attrs.width, '220');
    assert.equal(svg.children.length, 2); // white bg rect + dark modules path
    assert.ok(svg.children[1].attrs.d.length > 50);
  }
  console.log('QR Code OK: ISO/IEC 18004 V1-V15 capacity, RS syndromes = 0, SVG DOM rendering');
}

console.log('\nAll client-side crypto, highlighter, Markdown, and QR code tests passed!');
