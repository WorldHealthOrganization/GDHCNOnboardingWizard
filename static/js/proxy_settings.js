(function () {
  function qs(sel) {
    return document.querySelector(sel);
  }

  function getCsrfTokenFromMeta() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? (meta.getAttribute('content') || '') : '';
  }

  function t(key, fallback) {
    try {
      return globalThis.I18N && typeof globalThis.I18N.t === 'function'
        ? globalThis.I18N.t(key, fallback)
        : (fallback || key);
    } catch {
      return fallback || key;
    }
  }

  function esc(value) {
    return String(value || '')
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll('\'', '&#39;');
  }

  function resolveBoxClass(kind) {
    if (kind === 'ok') {
      return 'ok';
    }
    if (kind === 'bad') {
      return 'bad';
    }
    return 'info';
  }

  function box(kind, message) {
    const el = qs('#status');
    if (!el) return;

    const cls = resolveBoxClass(kind);
    el.innerHTML = `<div class="box ${cls}">${esc(message)}</div>`;
  }

  function formatHttpStatus(status) {
    return status ? ` (HTTP ${status})` : '';
  }

  function pushDetail(lines, shouldAdd, label, value) {
    if (!shouldAdd) return;
    lines.push(`  ${label}: ${value}`);
  }

  function renderGithubSummary(gh) {
    const lines = [];
    const statusText = gh.ok
      ? t('proxy.test.ok', 'OK')
      : t('proxy.test.actionRequired', 'ACTION REQUIRED');

    lines.push(
      `${t('proxy.test.githubLine', 'GitHub')}: ${statusText}${formatHttpStatus(gh.status)}`
    );

    pushDetail(lines, Boolean(gh.proxy), t('proxy.test.proxy', 'Proxy'), gh.proxy);
    pushDetail(lines, Boolean(gh.error), t('proxy.test.error', 'Error'), gh.error);

    if (!gh.ok) {
      lines.push(
        ...[
          `  ${t('proxy.test.githubHint1', 'Hint')}: ${t('proxy.test.githubHint1', 'Hint: If you are on a corporate network, set Proxy Settings to Auto (system) or Manual.')}`,
          `  ${t('proxy.test.githubHint2', 'Hint')}: ${t('proxy.test.githubHint2', 'If GitHub is blocked by policy, ask IT to allow outbound HTTPS (443) to api.github.com and github.com.')}`
        ]
      );
    }

    return lines;
  }

  function getTrustStatus(tr) {
    if (!tr.ok) {
      return t('proxy.test.actionRequired', 'ACTION REQUIRED');
    }
    if (tr.mtls) {
      return t('proxy.test.reachableMtls', 'REACHABLE (mTLS required)');
    }
    return t('proxy.test.reachable', 'REACHABLE');
  }

  function renderTrustSummary(tr) {
    const lines = [];
    const trustStatus = getTrustStatus(tr);

    lines.push(
      ...[
        '',
        `${t('proxy.test.whoLine', 'WHO trust')}: ${trustStatus}${formatHttpStatus(tr.status)}`
      ]
    );

    pushDetail(lines, Boolean(tr.host), t('proxy.test.host', 'Host'), tr.host);
    pushDetail(lines, Boolean(tr.dns), t('proxy.test.dns', 'DNS'), tr.dns);
    pushDetail(lines, Boolean(tr.proxy), t('proxy.test.proxy', 'Proxy'), tr.proxy);
    pushDetail(lines, Boolean(tr.mtls), t('proxy.test.mtls', 'mTLS'), tr.mtls);
    pushDetail(lines, Boolean(tr.note), t('proxy.test.note', 'Note'), tr.note);
    pushDetail(lines, Boolean(tr.error), t('proxy.test.error', 'Error'), tr.error);
    pushDetail(lines, Boolean(tr.detail), t('proxy.test.details', 'Details'), tr.detail);

    if (!tr.ok) {
      lines.push(
        `  ${t('proxy.test.whoHint', 'Hint')}: ${t('proxy.test.whoHint', 'Hint: If this host is internal, connect VPN / corporate DNS. Proxy settings may not fix internal DNS-only endpoints.')}`
      );
    }

    return lines;
  }

  function summarizeResults(js) {
    const gh = js.github || {};
    const tr = js.trust || {};
    const lines = [
      ...renderGithubSummary(gh),
      ...renderTrustSummary(tr)
    ];

    return { gh, tr, text: lines.join('\n') };
  }

  function setValueIfPresent(selector, value) {
    const el = qs(selector);
    if (el) {
      el.value = value;
    }
  }

  function setTextIfPresent(selector, value) {
    const el = qs(selector);
    if (el) {
      el.textContent = value;
    }
  }

  async function load() {
    try {
      const response = await fetch('/api/proxy/get', { method: 'GET' });
      const js = await response.json();
      if (!js?.ok) return;

      setValueIfPresent('#mode', js.mode || 'auto');
      setValueIfPresent('#http_proxy', js.http_proxy || '');
      setValueIfPresent('#https_proxy', js.https_proxy || '');
      setValueIfPresent('#no_proxy', js.no_proxy || '127.0.0.1,localhost');

      const raw = (js.system_proxy_raw || '').trim();
      const url = (js.system_proxy_url || '').trim();

      setValueIfPresent('#systemProxy', raw);
      setTextIfPresent('#systemProxyUrl', url);
    } catch {
      // Keep the page usable even when the initial lookup fails.
    }
  }

  function readForm() {
    return {
      mode: (qs('#mode').value || 'auto').trim(),
      http_proxy: (qs('#http_proxy').value || '').trim(),
      https_proxy: (qs('#https_proxy').value || '').trim(),
      no_proxy: (qs('#no_proxy').value || '').trim()
    };
  }

  function getSaveErrorMessage(js) {
    return js?.error || t('proxy.status.saveFailed', 'Failed to save proxy settings.');
  }

  async function save() {
    box('info', t('proxy.status.saving', 'Saving proxy settings...'));

    try {
      const response = await fetch('/api/proxy/set', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRFToken': getCsrfTokenFromMeta()
        },
        body: JSON.stringify(readForm())
      });

      const js = await response.json();
      if (js?.ok) {
        box('ok', t('proxy.status.saved', 'Saved. New requests will use these settings immediately.'));
        return;
      }

      box('bad', getSaveErrorMessage(js));
    } catch {
      box('bad', t('proxy.status.saveFailed', 'Failed to save proxy settings.'));
    }
  }

  function getTestErrorMessage(js) {
    return js?.error || t('proxy.status.testFailed', 'Test failed.');
  }

  function getSummaryBoxClass(summary) {
    if (summary.gh.ok) {
      return summary.tr.ok ? 'ok' : 'warn';
    }
    return 'bad';
  }

  async function test() {
    box('info', t('proxy.status.testing', 'Running connectivity test...'));

    try {
      const response = await fetch('/api/proxy/test', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRFToken': getCsrfTokenFromMeta()
        },
        body: JSON.stringify({ test: 'all' })
      });

      const js = await response.json();
      if (!js?.ok) {
        box('bad', getTestErrorMessage(js));
        return;
      }

      const summary = summarizeResults(js);
      const el = qs('#status');
      if (!el) return;

      const cls = getSummaryBoxClass(summary);
      el.innerHTML = `<div class="box ${cls}"><pre style="margin:0;white-space:pre-wrap;font-family:ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, Liberation Mono, Courier New, monospace;font-size:12px;line-height:1.35;">${esc(summary.text)}</pre></div>`;
    } catch {
      box('bad', t('proxy.status.testFailed', 'Test failed.'));
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    load();

    const saveBtn = qs('#btnSave');
    const testBtn = qs('#btnTest');

    if (saveBtn) {
      saveBtn.addEventListener('click', save);
    }

    if (testBtn) {
      testBtn.addEventListener('click', test);
    }
  });
})();
