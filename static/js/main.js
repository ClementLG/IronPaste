// ironpaste/static/js/main.js

(() => {
  // In-memory state for view page (never persisted to storage)
  let currentPlaintext = '';
  let cachedEncryptedPayload = null;
  let lastCreatedPaste = null;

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
    const includePasswordCheckbox = document.getElementById('include-password-checkbox');
    const copyUrlBtn = document.getElementById('copy-btn');
    const copyTokenBtn = document.getElementById('copy-delete-token-btn');
    const newPasteBtn = document.getElementById('new-paste-btn');
    const quickDeleteBtn = document.getElementById('quick-delete-btn');
    const contentInput = document.getElementById('content-input');
    const sizeCounter = document.getElementById('size-counter');

    const maxBytes = parseInt(document.body.dataset.maxPasteSize || '1048576', 10);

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

    if (passwordInput) {
      passwordInput.addEventListener('input', updatePasswordWarning);
    }

    if (contentInput && sizeCounter) {
      contentInput.addEventListener('input', () => {
        const bytes = utf8ByteLength(contentInput.value);
        const kb = (bytes / 1024).toFixed(1);
        const maxKb = Math.round(maxBytes / 1024);
        sizeCounter.textContent = `${kb} / ${maxKb} KiB`;
        sizeCounter.classList.toggle('is-over-limit', bytes > maxBytes);
      });
    }

    if (generateBtn && passwordInput) {
      generateBtn.addEventListener('click', () => {
        const len = parseInt(document.body.dataset.randomPasswordLength || '24', 10);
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
        if (sizeCounter) {
          sizeCounter.textContent = `0.0 / ${Math.round(maxBytes / 1024)} KiB`;
          sizeCounter.classList.remove('is-over-limit');
        }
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
      await handleCreatePaste(maxBytes);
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

  async function handleCreatePaste(maxBytes) {
    const contentInput = document.getElementById('content-input');
    const passwordInput = document.getElementById('password-input');
    const expirationSelect = document.getElementById('expiration-select');
    const burnCheckbox = document.getElementById('burn-after-reading-checkbox');
    const languageSelect = document.getElementById('language-select');
    const createBtn = document.getElementById('create-btn');
    const errBox = document.getElementById('create-error');
    const noPasswordWarning = document.getElementById('no-password-warning');

    hide(errBox);

    const content = contentInput.value;
    const password = passwordInput.value;
    const expirationVal = expirationSelect.value;
    const maxReads = burnCheckbox.checked ? 1 : null;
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
        payloadContent = await cryptoUtils.encryptPayload(content, language, password);
      }

      createBtn.textContent = 'Uploading...';

      const response = await fetch('/api/pastes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          content: payloadContent,
          expiration: expirationVal === '0' ? null : parseInt(expirationVal, 10),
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
      };

      displayResult(lastCreatedPaste);
    } catch (error) {
      showFeedback(errBox, error.message || 'Could not create paste. Please try again.', true);
    } finally {
      createBtn.disabled = false;
      createBtn.textContent = originalBtnText;
    }
  }

  function displayResult({ url, password, deleteToken }) {
    const pasteForm = document.querySelector('.paste-form');
    const resultDiv = document.getElementById('result');
    const resultUrlInput = document.getElementById('result-url');
    const deleteTokenInput = document.getElementById('delete-token-value');
    const includePasswordContainer = document.getElementById('include-password-container');
    const includePasswordCheckbox = document.getElementById('include-password-checkbox');
    const passwordWarning = document.getElementById('password-warning');
    const quickDeleteBtn = document.getElementById('quick-delete-btn');

    hide(pasteForm);
    show(resultDiv);

    resultUrlInput.value = url;
    deleteTokenInput.value = deleteToken;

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

    const willBurn = pasteView.dataset.willBurn === 'true';
    const burnGate = document.getElementById('burn-gate');
    const revealBtn = document.getElementById('reveal-burn-btn');
    const unlockFormEl = document.getElementById('unlock-form-el');
    const copyDecryptedBtn = document.getElementById('copy-decrypted-btn');
    const deleteTriggers = document.querySelectorAll('.js-toggle-delete');
    const deleteForm = document.getElementById('delete-form');
    const cancelDeleteBtn = document.getElementById('cancel-delete-btn');

    if (copyDecryptedBtn) {
      copyDecryptedBtn.addEventListener('click', () => {
        copyToClipboard(currentPlaintext, copyDecryptedBtn);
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

    // For burn-after-reading pastes, require explicit user click before consuming the paste.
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

  async function fetchAndDisplayPaste(pasteId) {
    const loadingState = document.getElementById('loading-state');
    const loadingText = document.getElementById('loading-text');
    const viewError = document.getElementById('view-error');
    const viewErrorActions = document.getElementById('view-error-actions');

    try {
      const response = await fetch(`/api/pastes/${encodeURIComponent(pasteId)}/read`, {
        method: 'POST',
        headers: { Accept: 'application/json' },
      });

      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        hide(loadingState);
        showFeedback(viewError, data.error || 'Paste not found or has expired.', true);
        show(viewErrorActions);
        return;
      }

      if (data.burned) {
        show(document.getElementById('burned-banner'));
        // Already deleted on the server, hide all delete buttons and panel
        document.querySelectorAll('.js-toggle-delete').forEach((btn) => hide(btn));
        hide(document.getElementById('delete-panel'));
      } else {
        document.querySelectorAll('.js-toggle-delete').forEach((btn) => show(btn));
      }

      const readsBadge = document.getElementById('paste-reads-badge');
      if (readsBadge && typeof data.remaining_reads === 'number' && data.remaining_reads > 0) {
        readsBadge.textContent =
          data.remaining_reads === 1
            ? '1 read remaining'
            : `${data.remaining_reads} reads remaining`;
        show(readsBadge);
      }

      if (!data.is_encrypted) {
        renderDecryptedPaste(data.content, data.language || 'text');
        hide(loadingState);
        return;
      }

      // Keep encrypted envelope in memory so password retries never re-fetch
      cachedEncryptedPayload = data.content;

      const hashPassword = safeDecodeHash();
      // Remove password fragment from address bar right after reading it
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
    const pasteContentEl = document.getElementById('paste-content');
    const langBadge = document.getElementById('paste-language-badge');
    const pasteDisplay = document.getElementById('paste-display');

    const resolvedLang = highlightUtils.renderToElement(pasteContentEl, text, language);
    if (langBadge) {
      langBadge.textContent = resolvedLang;
      show(langBadge);
    }
    show(pasteDisplay);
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
