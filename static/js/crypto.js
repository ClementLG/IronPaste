// ironpaste/static/js/crypto.js
// Client-side end-to-end encryption using native Web Crypto API
// (100% compatible across desktop, mobile, Safari, Firefox, Chrome & Tor Browser — zero WASM).
//
// Envelope v2: PBKDF2-HMAC-SHA512 (600,000 default / 1,000,000 high), 256-bit salt,
//              AES-256-GCM with AAD header binding and 256-byte bucket size padding.
// Envelope v1: Backward-compatible decryption for PBKDF2-HMAC-SHA256 (128-bit salt).

const cryptoUtils = (() => {
  const CURRENT_VERSION = 2;
  const KDF_PROFILES = {
    standard: {
      name: 'PBKDF2-SHA512',
      hash: 'SHA-512',
      iterations: 600000,
    },
    high: {
      name: 'PBKDF2-SHA512',
      hash: 'SHA-512',
      iterations: 1000000,
    },
  };

  const VERSION_KDF_MAP = {
    1: 'PBKDF2-SHA256',
    2: 'PBKDF2-SHA512',
  };

  const SUPPORTED_KDFS = {
    'PBKDF2-SHA256': { hash: 'SHA-256', minIter: 100000, saltBytes: 16 },
    'PBKDF2-SHA512': { hash: 'SHA-512', minIter: 210000, saltBytes: 32 },
  };

  const MAX_PBKDF2_ITERATIONS = 5000000;
  const MAX_PASSWORD_LENGTH = 1024;
  const IV_BYTES = 12;
  const PAD_BLOCK_BYTES = 256;
  const CHUNK_SIZE = 0x8000; // 32 KiB chunks to prevent call stack overflow

  function ensureWebCrypto() {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error(
        'Web Crypto API is unavailable. IronPaste requires a secure context (HTTPS or localhost).'
      );
    }
  }

  function uint8ArrayToBase64(bytes) {
    const chunks = [];
    for (let i = 0; i < bytes.length; i += CHUNK_SIZE) {
      const sub = bytes.subarray(i, i + CHUNK_SIZE);
      chunks.push(String.fromCharCode.apply(null, sub));
    }
    return btoa(chunks.join(''));
  }

  function base64ToUint8Array(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function padJsonBytes(bytes) {
    const rem = bytes.length % PAD_BLOCK_BYTES;
    const padLen = rem === 0 ? 0 : PAD_BLOCK_BYTES - rem;
    if (padLen === 0) return bytes;
    const padded = new Uint8Array(bytes.length + padLen);
    padded.set(bytes);
    // Trailing ASCII spaces (0x20) are valid JSON whitespace and obscure exact plaintext length
    padded.fill(0x20, bytes.length);
    return padded;
  }

  function buildAad(version, kdf, iterations, saltB64) {
    const enc = new TextEncoder();
    return enc.encode(`ironpaste|v=${version}|kdf=${kdf}|iter=${iterations}|salt=${saltB64}`);
  }

  async function deriveKey(password, salt, iterations, hashName) {
    ensureWebCrypto();
    const enc = new TextEncoder();
    const keyMaterial = await window.crypto.subtle.importKey(
      'raw',
      enc.encode(password),
      { name: 'PBKDF2' },
      false,
      ['deriveKey']
    );
    return window.crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt,
        iterations,
        hash: hashName,
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false, // non-extractable key
      ['encrypt', 'decrypt']
    );
  }

  /**
   * Encrypts text + language metadata into a v2 authenticated JSON envelope.
   * @param {string} text
   * @param {string} language
   * @param {string} password
   * @param {'standard'|'high'} [strength='standard']
   */
  async function encryptPayload(text, language, password, strength = 'standard') {
    ensureWebCrypto();
    if (typeof password !== 'string' || password.length === 0 || password.length > MAX_PASSWORD_LENGTH) {
      throw new Error(`Password must be between 1 and ${MAX_PASSWORD_LENGTH} characters.`);
    }
    const profile = KDF_PROFILES[strength] || KDF_PROFILES.standard;
    const kdfSpec = SUPPORTED_KDFS[profile.name];

    const enc = new TextEncoder();
    const salt = window.crypto.getRandomValues(new Uint8Array(kdfSpec.saltBytes));
    const iv = window.crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const saltB64 = uint8ArrayToBase64(salt);
    const ivB64 = uint8ArrayToBase64(iv);

    const key = await deriveKey(password, salt, profile.iterations, profile.hash);
    const aad = buildAad(CURRENT_VERSION, profile.name, profile.iterations, saltB64);

    const innerBytes = padJsonBytes(
      enc.encode(
        JSON.stringify({
          text,
          language: language || 'text',
        })
      )
    );

    const ciphertextBuf = await window.crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: aad,
      },
      key,
      innerBytes
    );

    return JSON.stringify({
      v: CURRENT_VERSION,
      kdf: profile.name,
      iter: profile.iterations,
      salt: saltB64,
      iv: ivB64,
      ct: uint8ArrayToBase64(new Uint8Array(ciphertextBuf)),
    });
  }

  /**
   * Decrypts a v1 or v2 authenticated JSON envelope and returns { text, language } or null.
   */
  async function decryptPayload(envelopeStr, password) {
    try {
      ensureWebCrypto();
      if (typeof password !== 'string' || password.length === 0 || password.length > MAX_PASSWORD_LENGTH) {
        return null;
      }
      const envelope = JSON.parse(envelopeStr);
      if (
        !envelope ||
        !Object.prototype.hasOwnProperty.call(VERSION_KDF_MAP, envelope.v) ||
        envelope.kdf !== VERSION_KDF_MAP[envelope.v] ||
        typeof envelope.iter !== 'number' ||
        !Number.isInteger(envelope.iter) ||
        typeof envelope.salt !== 'string' ||
        typeof envelope.iv !== 'string' ||
        typeof envelope.ct !== 'string'
      ) {
        return null;
      }

      const kdfSpec = SUPPORTED_KDFS[envelope.kdf];
      if (envelope.iter < kdfSpec.minIter || envelope.iter > MAX_PBKDF2_ITERATIONS) {
        return null;
      }

      const salt = base64ToUint8Array(envelope.salt);
      const iv = base64ToUint8Array(envelope.iv);
      const ciphertext = base64ToUint8Array(envelope.ct);

      if (salt.length !== kdfSpec.saltBytes || iv.length !== IV_BYTES || ciphertext.length < 16) {
        return null;
      }

      const key = await deriveKey(password, salt, envelope.iter, kdfSpec.hash);
      const aad = buildAad(envelope.v, envelope.kdf, envelope.iter, envelope.salt);

      const plaintextBuf = await window.crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv,
          additionalData: aad,
        },
        key,
        ciphertext
      );

      const dec = new TextDecoder();
      const parsed = JSON.parse(dec.decode(plaintextBuf));
      if (!parsed || typeof parsed.text !== 'string') {
        return null;
      }
      return {
        text: parsed.text,
        language: typeof parsed.language === 'string' ? parsed.language : 'text',
      };
    } catch (_err) {
      return null;
    }
  }

  /**
   * Generates a cryptographically strong, unbiased random password using rejection sampling.
   * Default 43 chars (64-char alphabet) = 258 bits of entropy (>= 128-bit post-quantum vs Grover).
   */
  function generatePassword(length = 43) {
    const charset = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_';
    const maxUnbiased = Math.floor(256 / charset.length) * charset.length;
    const result = [];
    const buf = new Uint8Array(length * 2);

    while (result.length < length) {
      window.crypto.getRandomValues(buf);
      for (let i = 0; i < buf.length && result.length < length; i++) {
        if (buf[i] < maxUnbiased) {
          result.push(charset[buf[i] % charset.length]);
        }
      }
    }
    return result.join('');
  }

  return {
    encryptPayload,
    decryptPayload,
    generatePassword,
    ensureWebCrypto,
  };
})();
