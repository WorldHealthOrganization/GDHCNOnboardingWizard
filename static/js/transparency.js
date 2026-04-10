(function () {
  function el(tag, attrs, children) {
    const e = document.createElement(tag);
    if (attrs) {
      Object.entries(attrs).forEach(([k, v]) => {
        if (k === 'class') e.className = v;
        else if (k === 'html') {
          const sanitize = globalThis.WizardApp && typeof globalThis.WizardApp.sanitizeHtmlFragment === 'function'
            ? globalThis.WizardApp.sanitizeHtmlFragment
            : (x) => String(x == null ? '' : x);
          e.innerHTML = sanitize(v);
        }
        else if (k.startsWith('on') && typeof v === 'function') e.addEventListener(k.slice(2), v);
        else e.setAttribute(k, v);
      });
    }
    (children || []).forEach(c => e.appendChild(c));
    return e;
  }

  function safeText(s) { return (s == null ? '' : String(s)); }

  function escapeHtml(s) {
    return safeText(s)
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll('\'', '&#39;');
  }

  function guessPurpose(cmd) {
    const c = (cmd || '').toLowerCase();
    if (c.includes('git config') && c.includes('user.signingkey')) return 'Set local signing key';
    if (c.includes('git config') && c.includes('commit.gpgsign')) return 'Enable signed commits';
    if (c.includes('git config') && c.includes('tag.gpgsign')) return 'Enable signed tags';
    if (c.includes('git config') && c.includes('gpg.program')) return 'Set GPG wrapper';
    if (c.includes('gpg') && c.includes('--import')) return 'Import key material';
    if (c.includes('gpg') && c.includes('--list')) return 'List keys';
    if (c.includes('git push')) return 'Push commit/tag';
    if (c.includes('git commit')) return 'Create signed commit';
    if (c.includes('git tag')) return 'Create signed tag';
    return '';
  }

  function entryClass(en) { // NOSONAR
    try {
      const t = String(en?.type || 'log').toLowerCase();
      if (t === 'command_end') {
        const rc = en?.returncode == null ? '' : String(en.returncode);
        return (rc === '0') ? 'success' : 'error';
      }
      if (t === 'api_end') {
        const st = Number.parseInt(en?.status ?? '', 10);
        if (!Number.isNaN(st)) {
          if (st >= 200 && st < 400) return 'success';
          if (st >= 400) return 'error';
        }
        return 'info';
      }
      if (t === 'live') {
        const lvl = String(en?.level || '').toUpperCase();
        if (lvl.includes('ERROR') || lvl.includes('ERR')) return 'error';
        if (lvl.includes('WARN')) return 'warn';
        if (lvl.includes('SUCCESS') || lvl === 'OK') return 'success';
      }
      const stxt = String(en?.status || '').toLowerCase();
      if (stxt.includes('success') || stxt.includes('ok')) return 'success';
      if (stxt.includes('fail') || stxt.includes('error')) return 'error';
      return 'info';
    } catch {
      return 'info';
    }
  }

  function getCsrfToken() {
    try {
      if (globalThis.WizardApp && typeof globalThis.WizardApp.getCsrfToken === 'function') {
        const token = globalThis.WizardApp.getCsrfToken();
        if (token) return String(token);
      }
    } catch (_) { }

    try {
      const meta = document.querySelector('meta[name="csrf-token"]');
      const token = meta ? meta.getAttribute('content') : '';
      if (token) return String(token);
    } catch (_) { }

    try {
      const hidden = document.querySelector('input[name="csrf_token"]');
      const token = hidden ? hidden.value : '';
      if (token) return String(token);
    } catch (_) { }

    return '';
  }

  function submitLogDownload(url) {
    const form = document.createElement('form');
    form.method = 'POST';
    form.action = url;
    form.style.display = 'none';

    const csrf = getCsrfToken();

    const input = document.createElement('input');
    input.type = 'hidden';
    input.name = 'csrf_token';
    input.value = csrf;

    form.appendChild(input);
    document.body.appendChild(form);
    form.submit();

    window.setTimeout(() => {
      try { form.remove(); } catch (_) { }
    }, 1000);
  }

  function filenameTs() {
    const d = new Date();
    const pad = (n) => String(n).padStart(2, '0');
    return d.getFullYear() + pad(d.getMonth() + 1) + pad(d.getDate()) + '_' + pad(d.getHours()) + pad(d.getMinutes()) + pad(d.getSeconds());
  }

  function buildModal() {
    if (document.getElementById('transparency-overlay')) return;

    const overlay = el('div', { id: 'transparency-overlay', class: 'transparency-overlay' });
    const modal = el('div', { class: 'transparency-modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Logs & transparency' });

    const header = el('div', { class: 'transparency-header' }, [
      el('div', { class: 'transparency-badge', html: 'ℹ️' }),
      el('div', {}, [
        el('div', { class: 'transparency-title', html: 'Logs & Transparency' }),
        el('div', { class: 'transparency-subtitle', html: 'See what commands and API calls the wizard runs (for learning & debugging).' })
      ]),
      el('div', { class: 'transparency-actions' }, [
        el('button', { class: 'transparency-btn', id: 'transparency-min', type: 'button', html: '-', onclick: () => toggleMinimize() }),
        el('button', { class: 'transparency-btn', id: 'transparency-dl', type: 'button', html: 'Download', onclick: () => downloadLogs() }),
        el('button', { class: 'transparency-close', type: 'button', html: 'Close', onclick: () => closeModal() })
      ])
    ]);

    // Make the transparency modal movable (drag the header to reposition).
    // Double-click the header to reset back to centered.
    (function setupTransparencyDragging() {
      if (!modal || !header) return;

      const supportsPointer = (globalThis.window !== undefined) && ('PointerEvent' in globalThis.window);
      let isDragging = false;
      let startX = 0, startY = 0;
      let startLeft = 0, startTop = 0;

      function isInteractiveTarget(target) {
        try {
          return !!target?.closest('.transparency-actions, button, a, input, textarea, select, label');
        } catch { return false; }
      }

      function resetPosition() {
        try {
          modal.style.position = '';
          modal.style.left = '';
          modal.style.top = '';
          modal.style.margin = '';
          modal.classList.remove('is-dragging');
        } catch { /* ignore */ }
      }

      function beginDrag(clientX, clientY) {
        const rect = modal.getBoundingClientRect();
        isDragging = true;
        startX = clientX;
        startY = clientY;
        startLeft = rect.left;
        startTop = rect.top;

        // Switch to fixed positioning so left/top map to viewport coordinates
        modal.style.position = 'fixed';
        modal.style.left = startLeft + 'px';
        modal.style.top = startTop + 'px';
        modal.style.margin = '0';
        try { modal.classList.add('is-dragging'); } catch { /* ignore */ }
      }

      function moveDrag(clientX, clientY) {
        if (!isDragging) return;

        const dx = clientX - startX;
        const dy = clientY - startY;

        const rect = modal.getBoundingClientRect();
        const w = rect.width || 0;
        const h = rect.height || 0;

        let newLeft = startLeft + dx;
        let newTop = startTop + dy;

        const pad = 10;
        const maxLeft = Math.max(pad, (globalThis.window.innerWidth - w - pad));
        const maxTop = Math.max(pad, (globalThis.window.innerHeight - h - pad));

        if (newLeft < pad) newLeft = pad;
        if (newTop < pad) newTop = pad;
        if (newLeft > maxLeft) newLeft = maxLeft;
        if (newTop > maxTop) newTop = maxTop;

        modal.style.left = newLeft + 'px';
        modal.style.top = newTop + 'px';
      }

      function endDrag() {
        if (!isDragging) return;
        isDragging = false;
        try { modal.classList.remove('is-dragging'); } catch { /* ignore */ }
        document.removeEventListener('mousemove', onMouseMove);
        document.removeEventListener('mouseup', onMouseUp);
        document.removeEventListener('pointermove', onPointerMove);
        document.removeEventListener('pointerup', onPointerUp);
      }

      function onMouseMove(e) { moveDrag(e.clientX, e.clientY); }
      function onMouseUp() { endDrag(); }

      function onPointerMove(e) {
        if (e?.isPrimary === false) return;
        moveDrag(e.clientX, e.clientY);
      }
      function onPointerUp() { endDrag(); }

      // Reset to centered on double click
      header.addEventListener('dblclick', function (e) {
        if (isInteractiveTarget(e.target)) return;
        resetPosition();
      });

      if (supportsPointer) {
        header.addEventListener('pointerdown', function (e) {
          if (isInteractiveTarget(e.target)) return;
          e.preventDefault();
          beginDrag(e.clientX, e.clientY);
          document.addEventListener('pointermove', onPointerMove);
          document.addEventListener('pointerup', onPointerUp);
        });
      } else {
        header.addEventListener('mousedown', function (e) {
          if (isInteractiveTarget(e.target)) return;
          e.preventDefault();
          beginDrag(e.clientX, e.clientY);
          document.addEventListener('mousemove', onMouseMove);
          document.addEventListener('mouseup', onMouseUp);
        });
      }
    })();

    const tabs = el('div', { class: 'transparency-tabs', role: 'tablist' });
    const tabBtns = [
      { id: 'tab-live', label: 'Live logs', panel: 'panel-live' },
      { id: 'tab-certs', label: 'Certificates', panel: 'panel-certs' },
      { id: 'tab-apis', label: 'API calls', panel: 'panel-apis' },
    ].map((t, i) => el('button', {
      id: t.id,
      class: 'transparency-tab',
      type: 'button',
      role: 'tab',
      'aria-selected': i === 0 ? 'true' : 'false',
      'aria-controls': t.panel,
      html: t.label,
      onclick: () => selectTab(t.id)
    }));
    tabBtns.forEach(b => tabs.appendChild(b));

    const body = el('div', { class: 'transparency-body' });

    const panelLive = el('div', { id: 'panel-live', role: 'tabpanel' });
    panelLive.appendChild(el('div', {
      class: 'transparency-card', html:
        '<h3>Live logs</h3><div class="transparency-muted">Real-time, scrubbed logs of what the wizard is doing (secrets shown as <b>*******</b>).</div>' +
        '<pre id="live-log" class="transparency-logline" style="margin-top:10px; max-height:52vh; overflow:auto;">Waiting for logs…</pre>'
    }));

    const panelCerts = el('div', { id: 'panel-certs', role: 'tabpanel', style: 'display:none;' });
    panelCerts.appendChild(el('div', {
      class: 'transparency-card', html:
        '<h3>Why are these certificates required?</h3>' +
        '<div class="transparency-muted">' +
        '<ul style="margin:8px 0 0 18px; line-height:1.7;">' +
        '<li><b>SCA certificate</b> (Signing Certificate Authority): this is the certificate authority that *issues and signs Document Signer Certificates (DSCs)*. It acts as the trust anchor for DSCs in the Trust Network PKI model. Protect the private key securely. In this application it remains self-signed for DEV and UAT. </li>' +
        '<li><b>DSC certificate</b> (Document Signer Certificate): used to sign digital COVID-19 certificates or other trust data for exchange. DSCs must be signed by the SCA and are uploaded to the WHO Trust Network Gateway during onboarding and operations. </li>' +
        '<li><b>UP certificate</b> (Upload Certificate): the key material used by your backend system to *authenticate and sign upload requests* (like CMS packages) to the Trust Network Gateway. This certificate is different from SCA/DSC/TLS certificates and must be included during onboarding. </li>' +
        '<li><b>TLS certificate</b> (Transport Layer Authentication): this certificate is used for *mutual TLS* when communicating with the Trust Network Gateway endpoints. It is required for secure API calls such as fetching trust lists and for uploading signed data. </li>' +
        '</ul>' +
        '<div style="margin-top:10px;">' +
        'Ensure you have generated all certificates and kept their corresponding *private keys* secure and available. The onboarding wizard will display a status (✅ / ❌) for each certificate step so you can track completeness.' +
        '</div>' +
        '</div>'
    }));

    const panelApis = el('div', { id: 'panel-apis', role: 'tabpanel', style: 'display:none;' });
    panelApis.appendChild(el('div', {
      class: 'transparency-card', html:
        '<h3>API calls used by the wizard</h3>' +
        '<div class="transparency-muted">' +
        '<div style="margin-top:8px;"><b>External:</b></div>' +
        '<ul style="margin:6px 0 0 18px; line-height:1.7;">' +
        '<li>GitHub REST API (only when you provide a GitHub token): ' +
        '<code>GET /user/gpg_keys</code>, <code>POST /user/gpg_keys</code>, ' +
        '<code>GET /repos/{owner}/{repo}</code>, <code>POST /user/repos</code>, ' +
        '<code>PUT /repos/{owner}/{repo}/collaborators/{bot}</code>, ' +
        '<code>GET /repos/{owner}/{repo}/collaborators/{bot}</code>, ' +
        '<code>GET /repos/{owner}/{repo}/invitations</code>' +
        '</li>' +
        '<li>WHO Trust Service (mTLS): ' +
        '<code>GET /trustList/certificate</code>, <code>POST /trustList/dsc</code>, ' +
        '<code>DELETE /trustList/dsc</code> (exact endpoints depend on environment)</li>' +
        '</ul>' +
        '<div style="margin-top:8px;"><b>Local wizard endpoints:</b></div>' +
        '<ul style="margin:6px 0 0 18px; line-height:1.7;">' +
        '<li><code>GET /api/wizard/status</code> (overall progress)</li>' +
        '<li><code>POST /api/repo/create</code>, <code>POST /api/repo/set</code> (repo step)</li>' +
        '<li><code>POST /gpg/generate</code>, <code>POST /gpg/parse</code>, <code>POST /gpg/github</code> (GPG step)</li>' +
        '<li><code>POST /gitpush</code>, <code>POST /invite-tng-bot</code>, <code>POST /invite-tng-bot/status</code> (collaborator invite)</li>' +
        '<li><code>GET /signing/status</code>, <code>POST /signing/enable</code> (local signing config)</li>' +
        '<li><code>POST /generate</code> (generate key material), <code>GET /download/{kind}</code> (download zip)</li>' +
        '<li><code>POST /upload-dsc</code> (check status / upload DSC / delete old DSC)</li>' +
        '<li><code>GET /dsc/*</code> (DSC steps & downloads)</li>' +
        '<li><code>GET /api/command-log</code> (this log)</li>' +
        '<li><code>GET /api/command-log/stream</code>, <code>POST /api/command-log/download</code></li>' +
        '</ul>' +
        '</div>'
    }));

    body.appendChild(panelLive);
    body.appendChild(panelCerts);
    body.appendChild(panelApis);

    modal.appendChild(header);
    modal.appendChild(tabs);
    modal.appendChild(body);
    overlay.appendChild(modal);
    document.body.appendChild(overlay);

    overlay.addEventListener('click', (e) => { if (e.target === overlay) closeModal(); });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeModal(); });

    function fmtEntry(en) { // NOSONAR
      try {
        const ts = safeText(en.ts_local || en.ts || '');
        const t = (en.type || 'log');
        const prefix = '[' + ts + '] ';

        if (t === 'live') {
          let out = prefix + safeText((en.level || 'INFO').toUpperCase()) + ': ' + safeText(en.message || '');
          if (en.command) out += '\nCommand: ' + safeText(en.command);
          if (en.cmd) {
            const cmd = Array.isArray(en.cmd) ? en.cmd.join(' ') : safeText(en.cmd);
            out += '\nCommand: ' + cmd;
          }
          if (en.purpose) out += '\nPurpose: ' + safeText(en.purpose);
          if (en.status) out += '\nStatus: ' + safeText(en.status);
          if (en.output) out += '\nOutput: ' + safeText(en.output);
          if (en.errors) out += '\nErrors: ' + safeText(en.errors);
          return out;
        }

        if (t === 'command_start') {
          const cmd = Array.isArray(en.cmd) ? en.cmd.join(' ') : safeText(en.cmd || '');
          const purpose = guessPurpose(cmd);
          const action = purpose || 'Running command';
          let out = prefix + 'INFO: ' + action;
          out += '\nCommand: ' + cmd;
          if (purpose) out += '\nPurpose: ' + purpose;
          out += '\nStatus: RUNNING';
          return out;
        }
        if (t === 'output') {
          return '';
        }
        if (t === 'command_end') {
          const rc = (en.returncode == null ? '' : String(en.returncode));
          const st = (rc === '0') ? 'SUCCESS' : ('FAILED (rc=' + rc + ')');
          let out = prefix + 'Status: ' + st;
          const osum = safeText(en.output_summary || en.output || '');
          const esum = safeText(en.errors_summary || en.errors || '');
          if (osum) out += '\nOutput: ' + osum;
          if (esum) out += '\nErrors: ' + esum;
          return out;
        }

        if (t === 'api_start') {
          const method = safeText(en.method || '');
          const url = safeText(en.url || '');
          return prefix + 'INFO: API call\n' + 'Command: ' + method + ' ' + url + '\nStatus: RUNNING';
        }
        if (t === 'api_end') {
          const st = safeText(en.status == null ? '' : String(en.status));
          return prefix + 'Status: ' + (st ? ('HTTP ' + st) : 'DONE');
        }

        if (en.line) return prefix + safeText(en.line);
        return prefix + safeText(JSON.stringify(en));
      } catch {
        return safeText(String(en || ''));
      }
    }

    let _es = null;
    let _connectedOnce = false;

    function stopLive() {
      if (_es) {
        try { _es.close(); } catch { /* ignore */ }
        _es = null;
      }
    }

    function appendLive(text, cls) {
      const out = document.getElementById('live-log');
      if (!out) return;
      const html = '<span class="log-entry ' + cls + '">' + escapeHtml(text) + '</span>';
      const sanitize = globalThis.WizardApp && typeof globalThis.WizardApp.sanitizeHtmlFragment === 'function'
        ? globalThis.WizardApp.sanitizeHtmlFragment
        : (x) => String(x == null ? '' : x);
      const safeHtml = sanitize(html);
      if (out.innerHTML?.trim()) out.insertAdjacentHTML('beforeend', '\n\n' + safeHtml);
      else out.innerHTML = safeHtml;
      out.scrollTop = out.scrollHeight;
    }

    function startLive() {
      const out = document.getElementById('live-log');
      if (!out) return;

      stopLive();
      out.innerHTML = '';
      _connectedOnce = false;

      const url = '/api/command-log/stream?n=400';
      _es = new EventSource(url);

      _es.onmessage = (ev) => {
        let en;
        try { en = JSON.parse(ev.data); } catch { en = { type: 'log', line: String(ev.data || '') }; }
        const line = fmtEntry(en);
        if (!line || !String(line).trim()) return;
        appendLive(line, entryClass(en));
        _connectedOnce = true;
      };

      _es.onerror = () => {
        if (!_connectedOnce && (out.innerText || out.textContent || '').trim() === '') {
          out.textContent = 'Unable to connect to live logs.';
        }
      };
    }

    let _currentTab = 'tab-live';
    let _isMinimized = false;

    function toggleMinimize() {
      _isMinimized = !_isMinimized;
      try { modal.classList.toggle('is-minimized', _isMinimized); } catch { /* ignore */ }
      const btn = document.getElementById('transparency-min');
      if (btn) btn.textContent = _isMinimized ? '+' : '-';
      if (_isMinimized) {
        stopLive();
        return;
      }
      if (_currentTab === 'tab-live') startLive();
    }

    function downloadLogs() {
      try {
        const a = document.createElement('a');
        a.href = '#';
        a.addEventListener('click', (ev) => {
          ev.preventDefault();
          submitLogDownload('/api/command-log/download?format=pretty&n=500&t=' + encodeURIComponent(filenameTs()));
        });
        a.setAttribute('download', '');
        document.body.appendChild(a);
        a.click();
        setTimeout(function () { try { a.remove(); } catch { /* ignore */ } }, 0);
      } catch {
        // ignore
      }
    }

    function openModal() {
      overlay.style.display = 'flex';
      selectTab('tab-live');
    }
    function closeModal() {
      overlay.style.display = 'none';
      stopLive();
    }
    function selectTab(tabId) {
      _currentTab = tabId;
      const maps = {
        'tab-live': panelLive,
        'tab-certs': panelCerts,
        'tab-apis': panelApis
      };
      Object.entries(maps).forEach(([id, panel]) => {
        const btn = document.getElementById(id);
        const selected = (id === tabId);
        if (btn) btn.setAttribute('aria-selected', selected ? 'true' : 'false');
        if (panel) panel.style.display = selected ? '' : 'none';
      });

      if (tabId === 'tab-live' && !_isMinimized) startLive();
      if (tabId !== 'tab-live') stopLive();
    }

    globalThis.__openTransparencyModal = openModal;
    globalThis.__closeTransparencyModal = closeModal;
    globalThis.__selectTransparencyTab = selectTab;
    globalThis.__downloadTransparencyLogs = function (opts = {}) {
      const n = Number.isFinite(opts.n) ? opts.n : 500;
      const format = opts.format || 'pretty';
      const ts = opts.t || filenameTs();
      submitLogDownload('/api/command-log/download?format=' + encodeURIComponent(format) + '&n=' + encodeURIComponent(String(n)) + '&t=' + encodeURIComponent(ts));
    };
  }

  function addFab() {
    if (document.getElementById('transparency-fab')) return;
    const fab = document.createElement('button');
    fab.id = 'transparency-fab';
    fab.type = 'button';
    fab.className = 'transparency-fab';
    fab.textContent = 'Logs';
    fab.addEventListener('click', () => {
      buildModal();
      if (globalThis.__openTransparencyModal) globalThis.__openTransparencyModal();
    });
    document.body.appendChild(fab);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', addFab);
  } else {
    addFab();
  }
})();
