// ironpaste/static/js/main.js

(() => {
  // In-memory state for view page (never persisted to storage)
  let currentPlaintext = '';
  let currentResolvedLang = 'text';
  let currentRenderMode = 'code'; // 'code' or 'markdown'
  let cachedEncryptedPayload = null;
  let pendingHashPassword = '';
  let lastCreatedPaste = null;

  const EXTENSION_MAP = {
    python: 'py',
    javascript: 'js',
    typescript: 'ts',
    html: 'html',
    css: 'css',
    json: 'json',
    bash: 'sh',
    sql: 'sql',
    c: 'c',
    cpp: 'cpp',
    go: 'go',
    rust: 'rs',
    yaml: 'yml',
    markdown: 'md',
    text: 'txt',
  };

  // Clear in-memory secrets when navigating away
  window.addEventListener('pagehide', () => {
    currentPlaintext = '';
    cachedEncryptedPayload = null;
    pendingHashPassword = '';
    lastCreatedPaste = null;
  });

  document.addEventListener('DOMContentLoaded', () => {
    initCreatePage();
    initViewPage();
  });

  // ---------------------------------------------------------------------------
  // Utility helpers
  // ---------------------------------------------------------------------------

  function show(el) {
    if (el) el.classList.remove('is-hidden');
  }

  function hide(el) {
    if (el) el.classList.add('is-hidden');
  }

  function showFeedback(el, message, isError = false) {
    if (!el) return;
    el.textContent = message;
    el.classList.toggle('is-error', isError);
    el.classList.toggle('is-success-msg', !isError);
    show(el);
  }

  const copyTimers = new WeakMap();

  async function copyToClipboard(text, button, copiedLabel = 'Copied!') {
    if (!button.dataset.originalLabel) {
      button.dataset.originalLabel = button.textContent;
    }
    const original = button.dataset.originalLabel;

    if (copyTimers.has(button)) {
      clearTimeout(copyTimers.get(button));
    }

    let ok = false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        ok = true;
      }
    } catch (_err) {
      ok = false;
    }

    if (!ok) {
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.className = 'sr-only-copy';
        document.body.appendChild(ta);
        ta.select();
        ok = document.execCommand('copy');
        document.body.removeChild(ta);
      } catch (_fallbackErr) {
        ok = false;
      }
    }

    if (ok) {
      button.textContent = copiedLabel;
      button.classList.add('is-copied');
    } else {
      button.textContent = 'Copy failed';
      button.classList.remove('is-copied');
    }

    const timer = setTimeout(() => {
      button.textContent = original;
      button.classList.remove('is-copied');
      copyTimers.delete(button);
    }, 1800);
    copyTimers.set(button, timer);
  }

  function utf8ByteLength(str) {
    return new TextEncoder().encode(str).length;
  }

  function formatByteSize(bytes) {
    if (bytes < 1024) {
      return `${bytes} B`;
    }
    return `${(bytes / 1024).toFixed(1)} KiB`;
  }

  function formatDuration(seconds) {
    if (seconds % 86400 === 0) {
      const d = seconds / 86400;
      return d === 1 ? '1 day' : `${d} days`;
    }
    if (seconds % 3600 === 0) {
      const h = seconds / 3600;
      return h === 1 ? '1 hour' : `${h} hours`;
    }
    const m = Math.round(seconds / 60);
    return m === 1 ? '1 minute' : `${m} minutes`;
  }

  function safeDecodeHash() {
    const raw = window.location.hash;
    if (!raw || raw.length <= 1) return '';
    try {
      return decodeURIComponent(raw.substring(1));
    } catch (_err) {
      return raw.substring(1);
    }
  }

  function stripUrlHash() {
    if (window.location.hash && window.history && window.history.replaceState) {
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
    }
  }

  function downloadPlaintext(text, pasteId, lang) {
    const ext = EXTENSION_MAP[lang] || 'txt';
    const shortId = (pasteId || 'paste').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 12) || 'paste';
    const filename = `ironpaste-${shortId}.${ext}`;
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // ---------------------------------------------------------------------------
  // Create Paste Page
  // ---------------------------------------------------------------------------

  function initCreatePage() {
    const createForm = document.getElementById('create-form');
    if (!createForm) return;

    const passwordInput = document.getElementById('password-input');
    const noPasswordWarning = document.getElementById('no-password-warning');
    const generateBtn = document.getElementById('generate-password-btn');
    const toggleVisBtn = document.getElementById('toggle-password-visibility');
    const expirationSelect = document.getElementById('expiration-select');
    const customExpGroup = document.getElementById('custom-expiration-group');
    const customExpValue = document.getElementById('custom-expiration-value');
    const customExpUnit = document.getElementById('custom-expiration-unit');
    const customExpHint = document.getElementById('custom-expiration-hint');
    const maxReadsSelect = document.getElementById('max-reads-select');
    const customMaxReadsInput = document.getElementById('custom-max-reads');
    const includePasswordCheckbox = document.getElementById('include-password-checkbox');
    const copyUrlBtn = document.getElementById('copy-btn');
    const toggleQrBtn = document.getElementById('toggle-qr-btn');
    const copyTokenBtn = document.getElementById('copy-delete-token-btn');
    const newPasteBtn = document.getElementById('new-paste-btn');
    const quickDeleteBtn = document.getElementById('quick-delete-btn');
    const contentInput = document.getElementById('content-input');
    const sizeCounter = document.getElementById('size-counter');

    const maxBytes = parseInt(document.body.dataset.maxPasteSize || '1048576', 10);
    const minExpSeconds = parseInt(document.body.dataset.minExpiration || '60', 10);
    const maxExpSeconds = parseInt(document.body.dataset.maxExpiration || '2592000', 10);

    function updateSizeCounter() {
      if (!contentInput || !sizeCounter) return;
      const bytes = utf8ByteLength(contentInput.value);
      const maxKb = Math.round(maxBytes / 1024);
      sizeCounter.textContent = `${formatByteSize(bytes)} / ${maxKb} KiB`;
      sizeCounter.classList.toggle('is-over-limit', bytes > maxBytes);
    }

    function syncCustomExpirationConstraints() {
      if (!customExpValue || !customExpUnit) return;
      const unitSec = parseInt(customExpUnit.value, 10) || 3600;
      const maxForUnit = Math.floor(maxExpSeconds / unitSec);
      const minForUnit = Math.max(1, Math.ceil(minExpSeconds / unitSec));
      customExpValue.min = String(minForUnit);
      customExpValue.max = String(maxForUnit);
      if (customExpHint) {
        const unitLabel = customExpUnit.options[customExpUnit.selectedIndex].text.toLowerCase();
        customExpHint.textContent = `Allowed: ${minForUnit} to ${maxForUnit} ${unitLabel} (max 30 days).`;
      }
    }

    // Warn immediately if Web Crypto API is unavailable (non-HTTPS remote host)
    if (!window.crypto || !window.crypto.subtle) {
      const errBox = document.getElementById('create-error');
      showFeedback(
        errBox,
        'Web Crypto API is unavailable in this context. Serve IronPaste over HTTPS (or localhost) to enable encryption.',
        true
      );
    }

    function updatePasswordWarning() {
      if (!passwordInput || !noPasswordWarning) return;
      if (passwordInput.value.length === 0) {
        show(noPasswordWarning);
      } else {
        hide(noPasswordWarning);
      }
    }

    function refreshQrIfVisible() {
      const qrPanel = document.getElementById('qr-panel');
      const qrContainer = document.getElementById('qr-container');
      const qrCaption = document.getElementById('qr-caption');
      const resultUrlInput = document.getElementById('result-url');
      if (!qrPanel || qrPanel.classList.contains('is-hidden') || !qrContainer || !resultUrlInput) {
        return;
      }
      const urlVal = resultUrlInput.value;
      try {
        qrCodeUtils.renderSvgToElement(qrContainer, urlVal, 220);
        if (qrCaption) {
          const includesPwd =
            includePasswordCheckbox &&
            includePasswordCheckbox.checked &&
            lastCreatedPaste &&
            lastCreatedPaste.password;
          qrCaption.textContent = includesPwd
            ? 'Generated locally in your browser. Warning: this QR code includes the decryption password.'
            : 'Generated locally in your browser. Share the password separately.';
        }
      } catch (err) {
        qrContainer.textContent = '';
        if (qrCaption) {
          qrCaption.textContent = err.message || 'URL is too long to encode as a QR code.';
        }
      }
    }

    if (passwordInput) {
      passwordInput.addEventListener('input', updatePasswordWarning);
    }

    if (expirationSelect && customExpGroup) {
      expirationSelect.addEventListener('change', () => {
        if (expirationSelect.value === 'custom') {
          show(customExpGroup);
          syncCustomExpirationConstraints();
          if (customExpValue) customExpValue.focus();
        } else {
          hide(customExpGroup);
          if (customExpValue) customExpValue.value = '';
        }
      });
    }

    if (customExpUnit) {
      customExpUnit.addEventListener('change', syncCustomExpirationConstraints);
      syncCustomExpirationConstraints();
    }

    if (maxReadsSelect && customMaxReadsInput) {
      maxReadsSelect.addEventListener('change', () => {
        if (maxReadsSelect.value === 'custom') {
          show(customMaxReadsInput);
          customMaxReadsInput.focus();
        } else {
          hide(customMaxReadsInput);
          customMaxReadsInput.value = '';
        }
      });
    }

    if (contentInput && sizeCounter) {
      contentInput.addEventListener('input', updateSizeCounter);
      contentInput.addEventListener('change', updateSizeCounter);
      updateSizeCounter();
    }

    if (generateBtn && passwordInput) {
      generateBtn.addEventListener('click', () => {
        const len = parseInt(document.body.dataset.randomPasswordLength || '43', 10);
        passwordInput.value = cryptoUtils.generatePassword(len);
        passwordInput.type = 'text';
        updateToggleIcon(toggleVisBtn, true);
        updatePasswordWarning();
      });
    }

    if (toggleVisBtn && passwordInput) {
      toggleVisBtn.addEventListener('click', () => {
        const nowVisible = passwordInput.type === 'password';
        passwordInput.type = nowVisible ? 'text' : 'password';
        updateToggleIcon(toggleVisBtn, nowVisible);
      });
    }

    if (includePasswordCheckbox) {
      includePasswordCheckbox.addEventListener('change', () => {
        if (!lastCreatedPaste) return;
        const resultUrlInput = document.getElementById('result-url');
        const passwordWarning = document.getElementById('password-warning');
        if (includePasswordCheckbox.checked && lastCreatedPaste.password) {
          const encoded = encodeURIComponent(lastCreatedPaste.password);
          resultUrlInput.value = `${lastCreatedPaste.url}#${encoded}`;
          show(passwordWarning);
        } else {
          resultUrlInput.value = lastCreatedPaste.url;
          hide(passwordWarning);
        }
        refreshQrIfVisible();
      });
    }

    if (toggleQrBtn) {
      toggleQrBtn.addEventListener('click', () => {
        const qrPanel = document.getElementById('qr-panel');
        const qrContainer = document.getElementById('qr-container');
        if (!qrPanel) return;
        const willShow = qrPanel.classList.contains('is-hidden');
        if (willShow) {
          show(qrPanel);
          toggleQrBtn.textContent = 'Hide QR';
          refreshQrIfVisible();
        } else {
          hide(qrPanel);
          toggleQrBtn.textContent = 'QR Code';
          if (qrContainer) qrContainer.textContent = '';
        }
      });
    }

    if (copyUrlBtn) {
      copyUrlBtn.addEventListener('click', () => {
        const resultUrlInput = document.getElementById('result-url');
        if (resultUrlInput && resultUrlInput.value) {
          copyToClipboard(resultUrlInput.value, copyUrlBtn);
        }
      });
    }

    if (copyTokenBtn) {
      copyTokenBtn.addEventListener('click', () => {
        const tokenInput = document.getElementById('delete-token-value');
        if (tokenInput && tokenInput.value) {
          copyToClipboard(tokenInput.value, copyTokenBtn);
        }
      });
    }

    if (newPasteBtn) {
      newPasteBtn.addEventListener('click', () => {
        lastCreatedPaste = null;
        createForm.reset();
        if (passwordInput) {
          passwordInput.type = 'password';
          updateToggleIcon(toggleVisBtn, false);
        }
        hide(noPasswordWarning);
        hide(customExpGroup);
        hide(customMaxReadsInput);
        hide(document.getElementById('qr-panel'));
        if (toggleQrBtn) toggleQrBtn.textContent = 'QR Code';
        const qrContainer = document.getElementById('qr-container');
        if (qrContainer) qrContainer.textContent = '';

        updateSizeCounter();
        hide(document.getElementById('result'));
        hide(document.getElementById('create-error'));
        hide(document.getElementById('quick-delete-status'));
        show(document.querySelector('.paste-form'));
      });
    }

    if (quickDeleteBtn) {
      quickDeleteBtn.addEventListener('click', async () => {
        if (!lastCreatedPaste) return;
        const statusEl = document.getElementById('quick-delete-status');
        quickDeleteBtn.disabled = true;
        try {
          const resp = await fetch(`/api/pastes/${encodeURIComponent(lastCreatedPaste.id)}`, {
            method: 'DELETE',
            headers: {
              'X-Delete-Token': lastCreatedPaste.deleteToken,
            },
          });
          if (resp.ok) {
            showFeedback(statusEl, 'Paste permanently deleted from the server.', false);
            quickDeleteBtn.textContent = 'Deleted';
          } else {
            const errData = await resp.json().catch(() => ({}));
            showFeedback(statusEl, errData.error || 'Could not delete paste.', true);
            quickDeleteBtn.disabled = false;
          }
        } catch (_e) {
          showFeedback(statusEl, 'Network error while deleting paste.', true);
          quickDeleteBtn.disabled = false;
        }
      });
    }

    createForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      await handleCreatePaste(maxBytes, minExpSeconds, maxExpSeconds);
    });
  }

  function updateToggleIcon(btn, isVisible) {
    if (!btn) return;
    const eyeOpen = btn.querySelector('.icon-eye-open');
    const eyeClosed = btn.querySelector('.icon-eye-closed');
    if (eyeOpen && eyeClosed) {
      eyeOpen.classList.toggle('is-hidden', isVisible);
      eyeClosed.classList.toggle('is-hidden', !isVisible);
    }
    btn.setAttribute('aria-label', isVisible ? 'Hide password' : 'Show password');
  }

  function resolveExpirationSelection(minExpSeconds, maxExpSeconds) {
    const select = document.getElementById('expiration-select');
    const customValInput = document.getElementById('custom-expiration-value');
    const customUnitSelect = document.getElementById('custom-expiration-unit');
    if (!select) return { valid: false, error: 'Expiration selection missing.' };

    let seconds;
    if (select.value === 'custom') {
      const raw = customValInput ? customValInput.value.trim() : '';
      const count = Number(raw);
      const unitSec = customUnitSelect ? parseInt(customUnitSelect.value, 10) : 3600;
      if (!raw || !Number.isInteger(count) || count < 1 || !Number.isInteger(unitSec)) {
        return {
          valid: false,
          error: 'Custom duration must be a positive whole number (between 1 minute and 30 days).',
        };
      }
      seconds = count * unitSec;
    } else {
      seconds = parseInt(select.value, 10);
    }

    if (!Number.isInteger(seconds) || seconds < minExpSeconds || seconds > maxExpSeconds) {
      return {
        valid: false,
        error: 'Expiration must be between 1 minute and 30 days (1 month maximum).',
      };
    }
    return { valid: true, value: seconds };
  }

  function resolveMaxReadsSelection() {
    const select = document.getElementById('max-reads-select');
    const customInput = document.getElementById('custom-max-reads');
    if (!select) return { valid: true, value: null };

    if (select.value === '0') {
      return { valid: true, value: null };
    }
    if (select.value === 'custom') {
      const raw = customInput ? customInput.value.trim() : '';
      const parsed = Number(raw);
      if (!raw || !Number.isInteger(parsed) || parsed < 1 || parsed > 10000) {
        return { valid: false, error: 'Custom read limit must be a whole number between 1 and 10,000.' };
      }
      return { valid: true, value: parsed };
    }
    const parsed = parseInt(select.value, 10);
    return { valid: true, value: Number.isNaN(parsed) ? null : parsed };
  }

  async function handleCreatePaste(maxBytes, minExpSeconds, maxExpSeconds) {
    const contentInput = document.getElementById('content-input');
    const passwordInput = document.getElementById('password-input');
    const kdfSelect = document.getElementById('kdf-strength-select');
    const languageSelect = document.getElementById('language-select');
    const createBtn = document.getElementById('create-btn');
    const errBox = document.getElementById('create-error');
    const noPasswordWarning = document.getElementById('no-password-warning');

    hide(errBox);

    const content = contentInput.value;
    const password = passwordInput.value;
    const kdfStrength = kdfSelect ? kdfSelect.value : 'standard';
    const language = languageSelect.value;

    if (!content.trim()) {
      showFeedback(errBox, 'Content cannot be empty.', true);
      contentInput.focus();
      return;
    }

    if (utf8ByteLength(content) > maxBytes) {
      showFeedback(
        errBox,
        `Content exceeds the maximum allowed size (${Math.round(maxBytes / 1024)} KiB).`,
        true
      );
      return;
    }

    const expChoice = resolveExpirationSelection(minExpSeconds, maxExpSeconds);
    if (!expChoice.valid) {
      showFeedback(errBox, expChoice.error, true);
      const customExpVal = document.getElementById('custom-expiration-value');
      if (customExpVal && !document.getElementById('custom-expiration-group').classList.contains('is-hidden')) {
        customExpVal.focus();
      }
      return;
    }
    const expirationSeconds = expChoice.value;

    const readsChoice = resolveMaxReadsSelection();
    if (!readsChoice.valid) {
      showFeedback(errBox, readsChoice.error, true);
      const customInput = document.getElementById('custom-max-reads');
      if (customInput) customInput.focus();
      return;
    }
    const maxReads = readsChoice.value;

    const isEncrypted = password.length > 0;
    if (!isEncrypted) {
      show(noPasswordWarning);
      const confirmed = window.confirm(
        'No password is set. This paste will be stored in plain text on the server. Continue?'
      );
      if (!confirmed) return;
    } else {
      hide(noPasswordWarning);
    }

    const originalBtnText = createBtn.textContent;
    createBtn.disabled = true;

    try {
      let payloadContent = content;
      if (isEncrypted) {
        createBtn.textContent = 'Encrypting in browser...';
        payloadContent = await cryptoUtils.encryptPayload(content, language, password, kdfStrength);
      }

      createBtn.textContent = 'Uploading...';

      const response = await fetch('/api/pastes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          content: payloadContent,
          expiration: expirationSeconds,
          isEncrypted,
          maxReads,
          // Never send language metadata for encrypted pastes (it is inside the ciphertext)
          language: isEncrypted ? null : language,
        }),
      });

      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(data.error || `Server error (${response.status})`);
      }

      const url = `${window.location.origin}/${data.id}`;
      lastCreatedPaste = {
        id: data.id,
        url,
        password,
        deleteToken: data.delete_token,
        maxReads: data.max_reads,
        expiresIn: data.expires_in,
      };

      // Immediately wipe plaintext & password from hidden form DOM inputs
      contentInput.value = '';
      passwordInput.value = '';
      passwordInput.type = 'password';
      updateToggleIcon(document.getElementById('toggle-password-visibility'), false);

      displayResult(lastCreatedPaste);
    } catch (error) {
      showFeedback(errBox, error.message || 'Could not create paste. Please try again.', true);
    } finally {
      createBtn.disabled = false;
      createBtn.textContent = originalBtnText;
    }
  }

  function displayResult({ url, password, deleteToken, maxReads, expiresIn }) {
    const pasteForm = document.querySelector('.paste-form');
    const resultDiv = document.getElementById('result');
    const resultUrlInput = document.getElementById('result-url');
    const deleteTokenInput = document.getElementById('delete-token-value');
    const includePasswordContainer = document.getElementById('include-password-container');
    const includePasswordCheckbox = document.getElementById('include-password-checkbox');
    const passwordWarning = document.getElementById('password-warning');
    const quickDeleteBtn = document.getElementById('quick-delete-btn');
    const metaSummary = document.getElementById('result-meta-summary');
    const qrPanel = document.getElementById('qr-panel');
    const toggleQrBtn = document.getElementById('toggle-qr-btn');

    hide(pasteForm);
    hide(qrPanel);
    if (toggleQrBtn) toggleQrBtn.textContent = 'QR Code';
    show(resultDiv);

    resultUrlInput.value = url;
    deleteTokenInput.value = deleteToken;

    if (metaSummary) {
      let readPart;
      if (maxReads === 1) {
        readPart = '1 read allowed (burn after reading)';
      } else if (typeof maxReads === 'number' && maxReads > 1) {
        readPart = `${maxReads} reads allowed`;
      } else {
        readPart = 'Unlimited reads';
      }
      const expPart =
        typeof expiresIn === 'number' ? ` · Auto-deletes in ${formatDuration(expiresIn)}` : '';
      metaSummary.textContent = `${readPart}${expPart}.`;
    }

    if (quickDeleteBtn) {
      quickDeleteBtn.disabled = false;
      quickDeleteBtn.textContent = 'Delete this paste now';
    }

    if (password && password.length > 0) {
      show(includePasswordContainer);
      includePasswordCheckbox.checked = false;
      hide(passwordWarning);
    } else {
      hide(includePasswordContainer);
    }
  }

  // ---------------------------------------------------------------------------
  // View Paste Page
  // ---------------------------------------------------------------------------

  function initViewPage() {
    const pasteView = document.getElementById('paste-view');
    if (!pasteView) return;

    const pasteId = document.body.dataset.pasteId;
    if (!pasteId) return;

    // Immediately extract and strip any #password fragment from the address bar
    // even before showing the burn-after-reading confirmation screen.
    pendingHashPassword = safeDecodeHash();
    stripUrlHash();

    const willBurn = pasteView.dataset.willBurn === 'true';
    const burnGate = document.getElementById('burn-gate');
    const revealBtn = document.getElementById('reveal-burn-btn');
    const unlockFormEl = document.getElementById('unlock-form-el');
    const copyDecryptedBtn = document.getElementById('copy-decrypted-btn');
    const downloadBtn = document.getElementById('download-btn');
    const toggleMdBtn = document.getElementById('toggle-markdown-btn');
    const deleteTriggers = document.querySelectorAll('.js-toggle-delete');
    const deleteForm = document.getElementById('delete-form');
    const cancelDeleteBtn = document.getElementById('cancel-delete-btn');

    if (copyDecryptedBtn) {
      copyDecryptedBtn.addEventListener('click', () => {
        copyToClipboard(currentPlaintext, copyDecryptedBtn);
      });
    }

    if (downloadBtn) {
      downloadBtn.addEventListener('click', () => {
        downloadPlaintext(currentPlaintext, pasteId, currentResolvedLang);
      });
    }

    if (toggleMdBtn) {
      toggleMdBtn.addEventListener('click', () => {
        currentRenderMode = currentRenderMode === 'markdown' ? 'code' : 'markdown';
        renderCurrentPasteView();
      });
    }

    deleteTriggers.forEach((btn) => {
      btn.addEventListener('click', () => {
        const panel = document.getElementById('delete-panel');
        if (panel) {
          panel.classList.toggle('is-hidden');
          const tokenInput = document.getElementById('delete-token-input');
          if (!panel.classList.contains('is-hidden') && tokenInput) {
            tokenInput.focus();
          }
        }
      });
    });

    if (cancelDeleteBtn) {
      cancelDeleteBtn.addEventListener('click', () => {
        hide(document.getElementById('delete-panel'));
        hide(document.getElementById('delete-error'));
      });
    }

    if (deleteForm) {
      deleteForm.addEventListener('submit', async (event) => {
        event.preventDefault();
        await handleAuthenticatedDelete(pasteId);
      });
    }

    if (unlockFormEl) {
      unlockFormEl.addEventListener('submit', async (event) => {
        event.preventDefault();
        await handleUnlockSubmit();
      });
    }

    // For final/burn-after-reading reads, require explicit user click before consuming the paste.
    if (willBurn && burnGate && revealBtn) {
      hide(document.getElementById('loading-state'));
      show(burnGate);
      revealBtn.addEventListener('click', async () => {
        revealBtn.disabled = true;
        hide(burnGate);
        hide(document.getElementById('delete-panel'));
        show(document.getElementById('loading-state'));
        await fetchAndDisplayPaste(pasteId);
      });
    } else {
      fetchAndDisplayPaste(pasteId);
    }
  }

  function updateReadCountMessaging(data) {
    const burnedBanner = document.getElementById('burned-banner');
    const readsInfoBanner = document.getElementById('reads-info-banner');
    const readsBadge = document.getElementById('paste-reads-badge');

    if (data.burned) {
      if (burnedBanner) {
        burnedBanner.textContent = '';
        const strong = document.createElement('strong');
        strong.textContent = 'Destroyed: ';
        burnedBanner.appendChild(strong);
        const msg =
          typeof data.max_reads === 'number' && data.max_reads > 1
            ? `Final allowed read reached (${data.read_count} of ${data.max_reads}). This paste has been permanently deleted from the server.`
            : 'This burn-after-reading paste (1 of 1) has been permanently deleted from the server. If you close or refresh this tab, it cannot be recovered.';
        burnedBanner.appendChild(document.createTextNode(msg));
        show(burnedBanner);
      }
      if (readsBadge && typeof data.max_reads === 'number') {
        readsBadge.textContent = `Read ${data.read_count}/${data.max_reads} (Destroyed)`;
        show(readsBadge);
      }
      document.querySelectorAll('.js-toggle-delete').forEach((btn) => hide(btn));
      hide(document.getElementById('delete-panel'));
      return;
    }

    document.querySelectorAll('.js-toggle-delete').forEach((btn) => show(btn));

    if (typeof data.max_reads === 'number' && typeof data.remaining_reads === 'number') {
      const remLabel =
        data.remaining_reads === 1
          ? '1 read remaining'
          : `${data.remaining_reads} reads remaining`;
      if (readsBadge) {
        readsBadge.textContent = `Read ${data.read_count}/${data.max_reads}`;
        show(readsBadge);
      }
      if (readsInfoBanner) {
        readsInfoBanner.textContent = '';
        const strong = document.createElement('strong');
        strong.textContent = `Read ${data.read_count} of ${data.max_reads}: `;
        readsInfoBanner.appendChild(strong);
        readsInfoBanner.appendChild(
          document.createTextNode(`${remLabel} before automatic destruction.`)
        );
        show(readsInfoBanner);
      }
    }
  }

  async function fetchAndDisplayPaste(pasteId) {
    const loadingState = document.getElementById('loading-state');
    const loadingText = document.getElementById('loading-text');
    const viewError = document.getElementById('view-error');
    const viewErrorActions = document.getElementById('view-error-actions');

    try {
      const response = await fetch(`/api/pastes/${encodeURIComponent(pasteId)}/read`, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'X-Requested-With': 'IronPaste',
        },
      });

      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        hide(loadingState);
        showFeedback(viewError, data.error || 'Paste not found or has expired.', true);
        show(viewErrorActions);
        return;
      }

      updateReadCountMessaging(data);

      if (!data.is_encrypted) {
        renderDecryptedPaste(data.content, data.language || 'text');
        hide(loadingState);
        return;
      }

      // Keep encrypted envelope in memory so password retries never re-fetch
      cachedEncryptedPayload = data.content;

      const hashPassword = pendingHashPassword || safeDecodeHash();
      pendingHashPassword = '';
      stripUrlHash();

      if (hashPassword) {
        if (loadingText) loadingText.textContent = 'Decrypting locally...';
        const decrypted = await cryptoUtils.decryptPayload(cachedEncryptedPayload, hashPassword);
        if (decrypted !== null) {
          renderDecryptedPaste(decrypted.text, decrypted.language);
          hide(loadingState);
          return;
        }
        const unlockErr = document.getElementById('error-message');
        showFeedback(
          unlockErr,
          'The key in the URL fragment is invalid. Please enter the password manually.',
          true
        );
      }

      hide(loadingState);
      show(document.getElementById('unlock-form'));
      const unlockInput = document.getElementById('unlock-password');
      if (unlockInput) unlockInput.focus();
    } catch (_error) {
      hide(loadingState);
      showFeedback(viewError, 'An error occurred while loading the paste.', true);
      show(viewErrorActions);
    }
  }

  async function handleUnlockSubmit() {
    const unlockInput = document.getElementById('unlock-password');
    const unlockBtn = document.getElementById('unlock-btn');
    const errorMessage = document.getElementById('error-message');

    const password = unlockInput.value;
    if (!password || !cachedEncryptedPayload) return;

    hide(errorMessage);
    unlockBtn.disabled = true;
    const origLabel = unlockBtn.textContent;
    unlockBtn.textContent = 'Decrypting...';

    try {
      const decrypted = await cryptoUtils.decryptPayload(cachedEncryptedPayload, password);
      if (decrypted !== null) {
        unlockInput.value = '';
        hide(document.getElementById('unlock-form'));
        renderDecryptedPaste(decrypted.text, decrypted.language);
      } else {
        showFeedback(errorMessage, 'Incorrect password. Please try again.', true);
        unlockInput.select();
        unlockInput.focus();
      }
    } finally {
      unlockBtn.disabled = false;
      unlockBtn.textContent = origLabel;
    }
  }

  function renderDecryptedPaste(text, language) {
    currentPlaintext = text;
    let resolved = language || 'text';
    if (resolved === 'auto') {
      resolved = highlightUtils.detectLanguage(text);
    }
    currentResolvedLang = resolved;
    currentRenderMode = resolved === 'markdown' ? 'markdown' : 'code';

    const langBadge = document.getElementById('paste-language-badge');
    if (langBadge) {
      langBadge.textContent = resolved;
      show(langBadge);
    }

    renderCurrentPasteView();
    show(document.getElementById('paste-display'));
  }

  function renderCurrentPasteView() {
    const pasteContentEl = document.getElementById('paste-content');
    const toggleMdBtn = document.getElementById('toggle-markdown-btn');
    if (!pasteContentEl) return;

    if (currentRenderMode === 'markdown') {
      markdownUtils.renderToElement(pasteContentEl, currentPlaintext);
      if (toggleMdBtn) {
        toggleMdBtn.textContent = 'Raw Source';
        show(toggleMdBtn);
      }
    } else {
      highlightUtils.renderToElement(pasteContentEl, currentPlaintext, currentResolvedLang);
      if (toggleMdBtn) {
        if (currentResolvedLang === 'markdown') {
          toggleMdBtn.textContent = 'Render Markdown';
          show(toggleMdBtn);
        } else {
          hide(toggleMdBtn);
        }
      }
    }
  }

  async function handleAuthenticatedDelete(pasteId) {
    const tokenInput = document.getElementById('delete-token-input');
    const errEl = document.getElementById('delete-error');
    const confirmBtn = document.getElementById('confirm-delete-btn');

    const token = tokenInput.value.trim();
    if (!token) {
      showFeedback(errEl, 'Please enter your deletion token.', true);
      tokenInput.focus();
      return;
    }

    hide(errEl);
    confirmBtn.disabled = true;

    try {
      const response = await fetch(`/api/pastes/${encodeURIComponent(pasteId)}`, {
        method: 'DELETE',
        headers: {
          'X-Delete-Token': token,
        },
      });

      const data = await response.json().catch(() => ({}));
      if (response.ok) {
        const pasteView = document.getElementById('paste-view');
        pasteView.textContent = '';

        const box = document.createElement('div');
        box.className = 'alert alert-success';
        const heading = document.createElement('h3');
        heading.textContent = 'Paste deleted';
        const p = document.createElement('p');
        p.textContent = 'This paste has been permanently removed from the server.';
        const link = document.createElement('a');
        link.href = '/';
        link.className = 'btn btn-primary mt-3';
        link.textContent = 'Create a new paste';

        box.appendChild(heading);
        box.appendChild(p);
        box.appendChild(link);
        pasteView.appendChild(box);
      } else {
        showFeedback(errEl, data.error || 'Deletion failed.', true);
        confirmBtn.disabled = false;
      }
    } catch (_err) {
      showFeedback(errEl, 'Network error while deleting paste.', true);
      confirmBtn.disabled = false;
    }
  }
})();
