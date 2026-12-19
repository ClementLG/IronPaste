// ironpaste/static/js/crypto.js
// Client-side end-to-end encryption using Web Crypto API (AES-256-GCM + PBKDF2-SHA256).

const cryptoUtils = (() => {
  const FORMAT_VERSION = 1;
  const KDF_NAME = 'PBKDF2-SHA256';
  const PBKDF2_ITERATIONS = 600000;
  const MIN_PBKDF2_ITERATIONS = 100000;
  const MAX_PBKDF2_ITERATIONS = 5000000;
  const SALT_BYTES = 16;
  const IV_BYTES = 12;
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

  function buildAad(version, kdf, iterations, saltB64) {
    const enc = new TextEncoder();
    return enc.encode(`ironpaste|v=${version}|kdf=${kdf}|iter=${iterations}|salt=${saltB64}`);
  }

  async function deriveKey(password, salt, iterations) {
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
        hash: 'SHA-256',
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false, // non-extractable key
      ['encrypt', 'decrypt']
    );
  }

  /**
   * Encrypts text + language metadata into a versioned authenticated JSON envelope.
   */
  async function encryptPayload(text, language, password) {
    ensureWebCrypto();
    const enc = new TextEncoder();
    const salt = window.crypto.getRandomValues(new Uint8Array(SALT_BYTES));
    const iv = window.crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const saltB64 = uint8ArrayToBase64(salt);
    const ivB64 = uint8ArrayToBase64(iv);

    const key = await deriveKey(password, salt, PBKDF2_ITERATIONS);
    const aad = buildAad(FORMAT_VERSION, KDF_NAME, PBKDF2_ITERATIONS, saltB64);

    const innerJson = JSON.stringify({
      text,
      language: language || 'text',
    });

    const ciphertextBuf = await window.crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: aad,
      },
      key,
      enc.encode(innerJson)
    );

    return JSON.stringify({
      v: FORMAT_VERSION,
      kdf: KDF_NAME,
      iter: PBKDF2_ITERATIONS,
      salt: saltB64,
      iv: ivB64,
      ct: uint8ArrayToBase64(new Uint8Array(ciphertextBuf)),
    });
  }

  /**
   * Decrypts a versioned JSON envelope and returns { text, language } or null on failure.
   */
  async function decryptPayload(envelopeStr, password) {
    try {
      ensureWebCrypto();
      const envelope = JSON.parse(envelopeStr);
      if (
        !envelope ||
        envelope.v !== FORMAT_VERSION ||
        envelope.kdf !== KDF_NAME ||
        typeof envelope.iter !== 'number' ||
        !Number.isInteger(envelope.iter) ||
        envelope.iter < MIN_PBKDF2_ITERATIONS ||
        envelope.iter > MAX_PBKDF2_ITERATIONS ||
        typeof envelope.salt !== 'string' ||
        typeof envelope.iv !== 'string' ||
        typeof envelope.ct !== 'string'
      ) {
        return null;
      }

      const salt = base64ToUint8Array(envelope.salt);
      const iv = base64ToUint8Array(envelope.iv);
      const ciphertext = base64ToUint8Array(envelope.ct);

      if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES || ciphertext.length < 16) {
        return null;
      }

      const key = await deriveKey(password, salt, envelope.iter);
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
   */
  function generatePassword(length = 24) {
    const charset = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_';
    // charset.length is 64 (power of two), zero modulo bias with 0x3f mask,
    // still use rejection sampling for generality if charset changes.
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
