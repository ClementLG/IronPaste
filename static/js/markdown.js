// ironpaste/static/js/markdown.js
// Privacy-first, zero-XSS, pure-DOM Markdown renderer.
// Security guarantees:
// - ZERO innerHTML usage (strictly document.createElement + document.createTextNode).
// - Raw HTML tags are rendered as literal escaped text, never parsed.
// - Links allow ONLY https://, http://, and mailto: schemes (blocks javascript:, data:, vbscript:).
// - External images ![alt](url) are NEVER auto-loaded as <img> to prevent IP tracking pixels.

const markdownUtils = (() => {
  const SAFE_URL_PATTERN = /^(https?:\/\/|mailto:)/i;

  function isSafeUrl(url) {
    if (typeof url !== 'string') return false;
    const trimmed = url.trim();
    if (!SAFE_URL_PATTERN.test(trimmed)) return false;
    // Reject control characters or whitespace inside scheme/URL
    if (/[\u0000-\u001f\u007f]/.test(trimmed)) return false;
    return true;
  }

  /**
   * Parses inline Markdown syntax safely into DOM nodes appended to `parent`.
   */
  function renderInline(parent, text) {
    let i = 0;
    const len = text.length;
    let buf = '';

    function flush() {
      if (buf) {
        parent.appendChild(document.createTextNode(buf));
        buf = '';
      }
    }

    while (i < len) {
      // Backslash escape for punctuation
      if (text[i] === '\\' && i + 1 < len && /[\\`*_{}[\]()#+\-.!~|>]/.test(text[i + 1])) {
        buf += text[i + 1];
        i += 2;
        continue;
      }

      // Inline code: `...`
      if (text[i] === '`') {
        const end = text.indexOf('`', i + 1);
        if (end !== -1) {
          flush();
          const code = document.createElement('code');
          code.textContent = text.slice(i + 1, end);
          parent.appendChild(code);
          i = end + 1;
          continue;
        }
      }

      // Privacy-safe image placeholder: ![alt](url) -> never fires third-party HTTP request
      if (text[i] === '!' && text[i + 1] === '[') {
        const closeBracket = text.indexOf(']', i + 2);
        if (closeBracket !== -1 && text[closeBracket + 1] === '(') {
          const closeParen = text.indexOf(')', closeBracket + 2);
          if (closeParen !== -1) {
            flush();
            const alt = text.slice(i + 2, closeBracket).trim() || 'external image';
            const badge = document.createElement('span');
            badge.className = 'md-blocked-img';
            badge.textContent = `[Image blocked for privacy: ${alt}]`;
            parent.appendChild(badge);
            i = closeParen + 1;
            continue;
          }
        }
      }

      // Links: [label](url)
      if (text[i] === '[') {
        const closeBracket = text.indexOf(']', i + 1);
        if (closeBracket !== -1 && text[closeBracket + 1] === '(') {
          const closeParen = text.indexOf(')', closeBracket + 2);
          if (closeParen !== -1) {
            const label = text.slice(i + 1, closeBracket);
            const url = text.slice(closeBracket + 2, closeParen).trim();
            if (isSafeUrl(url)) {
              flush();
              const a = document.createElement('a');
              a.href = url;
              a.target = '_blank';
              a.rel = 'noopener noreferrer';
              renderInline(a, label);
              parent.appendChild(a);
              i = closeParen + 1;
              continue;
            }
          }
        }
      }

      // Bold: **text** or __text__
      if ((text[i] === '*' && text[i + 1] === '*') || (text[i] === '_' && text[i + 1] === '_')) {
        const delim = text.slice(i, i + 2);
        const end = text.indexOf(delim, i + 2);
        if (end !== -1 && end > i + 2) {
          flush();
          const strong = document.createElement('strong');
          renderInline(strong, text.slice(i + 2, end));
          parent.appendChild(strong);
          i = end + 2;
          continue;
        }
      }

      // Strikethrough: ~~text~~
      if (text[i] === '~' && text[i + 1] === '~') {
        const end = text.indexOf('~~', i + 2);
        if (end !== -1 && end > i + 2) {
          flush();
          const del = document.createElement('del');
          renderInline(del, text.slice(i + 2, end));
          parent.appendChild(del);
          i = end + 2;
          continue;
        }
      }

      // Italic: *text* or _text_
      if (text[i] === '*' || text[i] === '_') {
        const delim = text[i];
        const end = text.indexOf(delim, i + 1);
        if (end !== -1 && end > i + 1 && text[i + 1] !== ' ' && text[end - 1] !== ' ') {
          flush();
          const em = document.createElement('em');
          renderInline(em, text.slice(i + 1, end));
          parent.appendChild(em);
          i = end + 1;
          continue;
        }
      }

      buf += text[i];
      i++;
    }

    flush();
  }

  function parseTableRow(line) {
    let trimmed = line.trim();
    if (trimmed.startsWith('|')) trimmed = trimmed.slice(1);
    if (trimmed.endsWith('|')) trimmed = trimmed.slice(0, -1);
    return trimmed.split('|').map((cell) => cell.trim());
  }

  function isTableSeparator(line) {
    const trimmed = line.trim();
    if (!trimmed.includes('|') && !trimmed.includes('-')) return false;
    const cells = parseTableRow(trimmed);
    return cells.length > 0 && cells.every((c) => /^:?-{3,}:?$/.test(c));
  }

  /**
   * Renders Markdown safely into `container` using strictly DOM APIs.
   */
  function renderToElement(container, source) {
    container.textContent = '';
    const wrapper = document.createElement('div');
    wrapper.className = 'md-body';

    const lines = source.replace(/\r\n/g, '\n').split('\n');
    let i = 0;

    while (i < lines.length) {
      const line = lines[i];
      const trimmed = line.trim();

      // Blank line
      if (!trimmed) {
        i++;
        continue;
      }

      // Fenced code block ```lang
      const fenceMatch = trimmed.match(/^```([\w-]*)\s*$/);
      if (fenceMatch) {
        const lang = fenceMatch[1].toLowerCase() || 'text';
        i++;
        const codeLines = [];
        while (i < lines.length && !lines[i].trim().startsWith('```')) {
          codeLines.push(lines[i]);
          i++;
        }
        if (i < lines.length) i++; // consume closing ```
        const codeHost = document.createElement('div');
        codeHost.className = 'md-code-block';
        if (typeof highlightUtils !== 'undefined' && highlightUtils.renderToElement) {
          highlightUtils.renderToElement(codeHost, codeLines.join('\n'), lang);
        } else {
          const pre = document.createElement('pre');
          pre.className = 'code-block';
          pre.textContent = codeLines.join('\n');
          codeHost.appendChild(pre);
        }
        wrapper.appendChild(codeHost);
        continue;
      }

      // Horizontal rule
      if (/^([-*_])\1{2,}$/.test(trimmed.replace(/\s+/g, ''))) {
        wrapper.appendChild(document.createElement('hr'));
        i++;
        continue;
      }

      // Headings (# to ######)
      const headingMatch = line.match(/^(#{1,6})\s+(.+)$/);
      if (headingMatch) {
        const level = headingMatch[1].length;
        const h = document.createElement(`h${level}`);
        renderInline(h, headingMatch[2].trim());
        wrapper.appendChild(h);
        i++;
        continue;
      }

      // Blockquote
      if (trimmed.startsWith('>')) {
        const bqLines = [];
        while (i < lines.length && lines[i].trim().startsWith('>')) {
          bqLines.push(lines[i].trim().replace(/^>\s?/, ''));
          i++;
        }
        const bq = document.createElement('blockquote');
        const p = document.createElement('p');
        renderInline(p, bqLines.join('\n'));
        bq.appendChild(p);
        wrapper.appendChild(bq);
        continue;
      }

      // GFM Table
      if (
        line.includes('|') &&
        i + 1 < lines.length &&
        isTableSeparator(lines[i + 1])
      ) {
        const headers = parseTableRow(line);
        i += 2;
        const table = document.createElement('table');
        table.className = 'md-table';
        const thead = document.createElement('thead');
        const headRow = document.createElement('tr');
        headers.forEach((hText) => {
          const th = document.createElement('th');
          renderInline(th, hText);
          headRow.appendChild(th);
        });
        thead.appendChild(headRow);
        table.appendChild(thead);

        const tbody = document.createElement('tbody');
        while (i < lines.length && lines[i].trim() && lines[i].includes('|')) {
          const rowCells = parseTableRow(lines[i]);
          const tr = document.createElement('tr');
          for (let col = 0; col < headers.length; col++) {
            const td = document.createElement('td');
            renderInline(td, rowCells[col] || '');
            tr.appendChild(td);
          }
          tbody.appendChild(tr);
          i++;
        }
        table.appendChild(tbody);
        wrapper.appendChild(table);
        continue;
      }

      // Unordered list (with optional task checkboxes)
      if (/^\s*[-*+]\s+/.test(line)) {
        const ul = document.createElement('ul');
        while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
          const itemText = lines[i].replace(/^\s*[-*+]\s+/, '');
          const li = document.createElement('li');
          const taskMatch = itemText.match(/^\[([ xX])\]\s+(.*)$/);
          if (taskMatch) {
            li.className = 'md-task-item';
            const cb = document.createElement('input');
            cb.type = 'checkbox';
            cb.disabled = true;
            cb.checked = taskMatch[1].toLowerCase() === 'x';
            li.appendChild(cb);
            li.appendChild(document.createTextNode(' '));
            renderInline(li, taskMatch[2]);
          } else {
            renderInline(li, itemText);
          }
          ul.appendChild(li);
          i++;
        }
        wrapper.appendChild(ul);
        continue;
      }

      // Ordered list
      if (/^\s*\d+\.\s+/.test(line)) {
        const ol = document.createElement('ol');
        while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
          const itemText = lines[i].replace(/^\s*\d+\.\s+/, '');
          const li = document.createElement('li');
          renderInline(li, itemText);
          ol.appendChild(li);
          i++;
        }
        wrapper.appendChild(ol);
        continue;
      }

      // Paragraph (accumulate contiguous normal lines)
      const paraLines = [];
      while (
        i < lines.length &&
        lines[i].trim() !== '' &&
        !lines[i].trim().startsWith('```') &&
        !/^(#{1,6})\s+/.test(lines[i]) &&
        !lines[i].trim().startsWith('>') &&
        !/^\s*[-*+]\s+/.test(lines[i]) &&
        !/^\s*\d+\.\s+/.test(lines[i]) &&
        !/^([-*_])\1{2,}$/.test(lines[i].trim().replace(/\s+/g, ''))
      ) {
        paraLines.push(lines[i]);
        i++;
      }
      const p = document.createElement('p');
      paraLines.forEach((pLine, idx) => {
        if (idx > 0) p.appendChild(document.createElement('br'));
        renderInline(p, pLine);
      });
      wrapper.appendChild(p);
    }

    container.appendChild(wrapper);
  }

  return {
    renderToElement,
    isSafeUrl,
  };
})();
