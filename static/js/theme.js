// ironpaste/static/js/theme.js
// Loaded in <head> to apply theme before first paint (avoids FOUC) while staying CSP 'self' compliant.

(() => {
  function getPreferredTheme() {
    try {
      const saved = localStorage.getItem('ironpaste-theme');
      if (saved === 'dark' || saved === 'light') {
        return saved;
      }
    } catch (_e) {
      // Ignore storage errors in strict privacy browsers
    }
    if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
      return 'dark';
    }
    return 'light';
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
  }

  applyTheme(getPreferredTheme());

  window.addEventListener('DOMContentLoaded', () => {
    const toggleBtn = document.getElementById('theme-toggle-btn');
    if (!toggleBtn) return;

    function syncLabel() {
      const current = document.documentElement.getAttribute('data-theme');
      toggleBtn.setAttribute(
        'aria-label',
        current === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'
      );
      toggleBtn.setAttribute('title', current === 'dark' ? 'Light mode' : 'Dark mode');
    }

    syncLabel();
    toggleBtn.addEventListener('click', () => {
      const current = document.documentElement.getAttribute('data-theme');
      const next = current === 'dark' ? 'light' : 'dark';
      applyTheme(next);
      try {
        localStorage.setItem('ironpaste-theme', next);
      } catch (_e) {
        // Ignore storage errors
      }
      syncLabel();
    });
  });
})();
