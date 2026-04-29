function clearFileInput(inputId) {
  const fileInput = document.getElementById(inputId);
  if (!fileInput) {
    return;
  }

  fileInput.value = '';

  const wrapper = fileInput.closest('.file-input-wrapper');
  if (wrapper) {
    const labelSpan = wrapper.querySelector('.file-name');
    if (labelSpan) {
      labelSpan.textContent = t('upload.file.none', 'No file selected');
    }
  }

  const clearBtn = document.getElementById('clear_' + inputId);
  if (clearBtn) {
    const originalText = clearBtn.textContent;
    clearBtn.textContent = t('upload.file.cleared', '✓ Cleared');
    clearBtn.disabled = true;
    setTimeout(() => {
      clearBtn.textContent = originalText;
      clearBtn.disabled = false;
    }, 1500);
  }
}

const form = document.getElementById('dscForm');
const resultBox = document.getElementById('resultBox');

const btnCheck = document.getElementById('btnCheck');
const btnUpload = document.getElementById('btnUpload');
const btnDelete = document.getElementById('btnDelete');
const btnWipeSession = document.getElementById('btnWipeSession');
const actionField = document.getElementById('actionField');
const rateBox = document.getElementById('rateBox');

const checkSection = document.getElementById('checkSection');
const uploadDeleteSection = document.getElementById('uploadDeleteSection');

const checkCertPem = document.getElementById('check_cert_pem');
const checkCertKey = document.getElementById('check_cert_key');
const dscB64Input = document.getElementById('dsc_b64');

const environmentSelect = document.getElementById('environment');
const domainSelect = document.getElementById('domain');

function setDomainOptionsPlaceholder(message, disabled) {
  if (!domainSelect) {
    return;
  }
  domainSelect.innerHTML = '';
  const option = document.createElement('option');
  option.value = '';
  option.textContent = message || 'Select';
  option.selected = true;
  domainSelect.appendChild(option);
  domainSelect.disabled = !!disabled;
}

async function loadDomainsForEnvironment() {
  if (!environmentSelect || !domainSelect) {
    return;
  }

  const env = String(environmentSelect.value || '').trim().toUpperCase();
  const previous = String(domainSelect.value || '').trim().toUpperCase();

  if (!env) {
    setDomainOptionsPlaceholder('Select environment first', true);
    return;
  }

  setDomainOptionsPlaceholder('Loading domains...', true);

  try {
    const response = await fetch('/api/trust/domains?env=' + encodeURIComponent(env), {
      headers: { 'Accept': 'application/json' }
    });
    const payload = await response.json().catch(() => ({}));

    if (!response.ok || !payload.ok || !Array.isArray(payload.domains)) {
      throw new Error((payload && payload.error) || 'Unable to load domains');
    }

    domainSelect.innerHTML = '';
    const placeholder = document.createElement('option');
    placeholder.value = '';
    placeholder.textContent = 'Select';
    placeholder.selected = true;
    domainSelect.appendChild(placeholder);

    let matched = false;
    payload.domains.forEach((code) => {
      const normalized = String(code || '').trim().toUpperCase();
      if (!normalized) {
        return;
      }
      const option = document.createElement('option');
      option.value = normalized;
      option.textContent = normalized;
      if (normalized === previous) {
        option.selected = true;
        matched = true;
      }
      domainSelect.appendChild(option);
    });

    if (!matched) {
      domainSelect.value = '';
    }
    domainSelect.disabled = false;
  } catch (error) {
    setDomainOptionsPlaceholder('Unable to load domains', true);
    console.error('Unable to load domains', error);
  }
}

let checkOk = false;

function t(key, fallback) {
  try {
    return (globalThis.I18N && typeof globalThis.I18N.t === 'function')
      ? globalThis.I18N.t(key, fallback)
      : (fallback || key);
  } catch {
    return fallback || key;
  }
}

function refreshStaticFileLabels() {
  document.querySelectorAll('.file-name').forEach((node) => {
    if (!node.textContent || node.textContent === 'No file selected' || node.textContent === t('upload.file.none', 'No file selected')) {
      node.textContent = t('upload.file.none', 'No file selected');
    }
  });
}

const countryInput = document.getElementById('country');
if (countryInput) {
  countryInput.addEventListener('input', (e) => {
    const v = String(e.target.value || '')
      .toUpperCase()
      .replace(/[^A-Z]/g, '')
      .slice(0, 2);
    e.target.value = v;
  });
}

form.addEventListener('change', (e) => {
  const target = e.target;
  if (!target || target.tagName !== 'INPUT' || target.type !== 'file') {
    return;
  }
  const wrapper = target.closest('.file-input-wrapper');
  if (!wrapper) {
    return;
  }
  const labelSpan = wrapper.querySelector('.file-name');
  if (!labelSpan) {
    return;
  }
  const files = target.files;
  labelSpan.textContent = files && files.length > 0 ? files[0].name : t('upload.file.none', 'No file selected');
});

const UUID_RE = /\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g;

function escapeHtml(str) {
  return String(str || '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    '\'': '&#39;'
  }[ch]));
}

function stripUuidFields(obj) {
  if (obj === null || obj === undefined) {
    return obj;
  }
  if (Array.isArray(obj)) {
    return obj.map(stripUuidFields);
  }
  if (typeof obj === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(obj)) {
      const key = String(k || '');
      if (key.toLowerCase() === 'uuid') {
        continue;
      }
      out[key] = stripUuidFields(v);
    }
    return out;
  }
  return obj;
}

function sanitizeBodyForDisplay(raw) {
  let txt = String(raw || '');
  const trimmed = txt.trim();

  // If the WHO service returns JSON, remove uuid fields cleanly.
  if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
    try {
      const parsed = JSON.parse(trimmed);
      const cleaned = stripUuidFields(parsed);
      txt = JSON.stringify(cleaned, null, 2);
    } catch (e) { console.error(e); }

  }

  // Always redact any UUID-like values.
  txt = txt.replace(UUID_RE, '[redacted]');
  return txt;
}

function formatOutputHtml(text) {
  let esc = escapeHtml(String(text || ''));

  // Bold the first summary line (✅/❌) so users can quickly spot success/failure.
  esc = esc.replace(/(\n\n)(✅[^\n]*|❌[^\n]*)/, '$1<strong>$2</strong>');

  // Bold HTTP status codes.
  esc = esc.replace(/HTTP\s(\d{3})/g, '<strong>HTTP $1</strong>');

  return esc;
}

function showResult(success, text) {
  resultBox.style.display = 'block';
  resultBox.className = 'result-box ' + (success ? 'status-ok' : 'status-err');
  resultBox.innerHTML = formatOutputHtml(text);
}

function setButtonsAfterCheck(ok) {
  checkOk = !!ok;
  btnUpload.disabled = !checkOk;
  btnDelete.disabled = !checkOk;

  if (checkOk) {
    btnUpload.classList.add('ready');
    btnDelete.classList.add('ready');
  } else {
    btnUpload.classList.remove('ready');
    btnDelete.classList.remove('ready');
  }
}

function setWipeSessionEnabled(enabled) {
  if (!btnWipeSession) {
    return;
  }
  btnWipeSession.disabled = !enabled;
  if (enabled) {
    btnWipeSession.classList.add('ready');
  } else {
    btnWipeSession.classList.remove('ready');
  }
}

const apiCallsList = document.getElementById('apiCallsList');

function renderApiCalls(api) {
  if (!apiCallsList || !api) {
    return;
  }

  const items = [];
  if (api.status_url) {
    items.push('<li><code>GET ' + api.status_url + '</code></li>');
  }
  if (api.upload_url) {
    items.push('<li><code>POST ' + api.upload_url + '</code></li>');
  }
  if (api.delete_url) {
    items.push('<li><code>DELETE ' + api.delete_url + '</code></li>');
  }

  if (items.length) {
    apiCallsList.innerHTML = items.join('');
  }
}

function renderRateLimit(rate) {
  if (!rate) {
    rateBox.style.display = 'none';
    rateBox.textContent = '';
    return;
  }

  const perMin = rate.per_minute || {};
  const parts = [];
  if (typeof perMin.limit === 'number') {
    parts.push('Per-minute: limit ' + perMin.limit + ', used ' + perMin.used + ', remaining ' + perMin.remaining);
  }
  // if (typeof perHr.limit === 'number') {
  //   parts.push('Per-hour: limit ' + perHr.limit + ', used ' + perHr.used + ', remaining ' + perHr.remaining);
  // }

  if (!parts.length) {
    rateBox.style.display = 'none';
    rateBox.textContent = '';
    return;
  }

  rateBox.style.display = 'block';
  rateBox.textContent = 'Rate limits: ' + parts.join(' | ');
}

function buildHeader(r) {
  const host = (String(r.host || '').replace(/^https?:\/\//, '').replace(/\/+$/, '') || '-');
  const countryEl = document.getElementById('country');
  const domainEl = document.getElementById('domain');

  const country = String(r.country || (countryEl ? countryEl.value : '')).toUpperCase();
  const domain = String(r.domain || (domainEl ? domainEl.value : '')).trim();

  const lines = [];
  lines.push('Host: ' + host);
  lines.push('Country: ' + (country || ''));
  lines.push('Domain: ' + (domain || '-'));
  lines.push('Action: ' + (r.action || ''));
  return lines.join('\n') + '\n\n';
}

function buildLegend() {
  return [
    '',
    t('upload.legend.title', 'Information:'),
    ' - ' + t('upload.legend.2xx', 'HTTP 200–299: success'),
    ' - ' + t('upload.legend.4xx', 'HTTP 400–499: problem with your request or certificates'),
    ' - ' + t('upload.legend.5xx', 'HTTP 500–599: server error on WHO side (try again later)')
  ].join('\n');
}

function buildSummary(action, finalSuccess) {
  const normalized = (action || '').toLowerCase();
  if (normalized === 'check') {
    return finalSuccess
      ? t('upload.summary.check.ok', '✅ Status check succeeded. Upload/Delete are now enabled.')
      : t('upload.summary.check.fail', '❌ Status check failed. Please fix the issue and try again.');
  }
  if (normalized === 'upload') {
    return finalSuccess
      ? t('upload.summary.upload.ok', '✅ DSC upload succeeded.')
      : t('upload.summary.upload.fail', '❌ DSC upload failed. Please review the details below.');
  }
  if (normalized === 'delete') {
    return finalSuccess
      ? t('upload.summary.delete.ok', '✅ Old DSC deleted successfully.')
      : t('upload.summary.delete.fail', '❌ Delete old DSC failed. Please review the details below.');
  }
  return finalSuccess
    ? t('upload.summary.generic.ok', '✅ Operation completed successfully.')
    : t('upload.summary.generic.fail', '❌ Operation failed. Please review the details below.');
}

function buildStatusLine(call, label, friendlyLabel, opts) {
  if (!call) {
    return null;
  }

  opts = opts || {};
  const hideBodyOnSuccess = !!opts.hideBodyOnSuccess;

  const status = call.status;
  let body = sanitizeBodyForDisplay(call.body || '');
  const statusLabel = friendlyLabel || label;

  const hasStatus = typeof status === 'number';
  const in2xx = hasStatus && status >= 200 && status < 300;
  const in4xx = hasStatus && status >= 400 && status < 500;
  const in5xx = hasStatus && status >= 500 && status < 600;

  let ok = (call.ok === true) && in2xx;

  let line = '[' + statusLabel + '] ';

  if (hasStatus) {
    line += 'HTTP ' + status;
    if (in2xx) {
      line += ' – success';
    } else if (in4xx) {
      line += ' – problem with your request or certificates';
    } else if (in5xx) {
      line += ' – server error on WHO side (try again later)';
    }
  } else {
    line += 'No HTTP status (network / mTLS error)';
    ok = false;
  }

  // Keep success output clean for status-check: no noisy JSON.
  if (body && !(hideBodyOnSuccess && in2xx)) {
    // Trim huge responses so the UI stays readable.
    if (body.length > 4000) {
      body = body.slice(0, 4000) + '\n... (truncated)';
    }
    line += '\n' + body;
  }

  return { line, ok };
}

function focusTlsPassphraseField(action, code) {
  const wantsCheckField = (action === 'check' && code !== 'tls_key_passphrase_unexpected');
  const input = wantsCheckField
    ? document.getElementById('check_key_pass')
    : document.getElementById('tls_key_pass');
  if (!input) {
    return;
  }
  try {
    input.classList.add('input-error');
    input.scrollIntoView({ behavior: 'smooth', block: 'center' });
    input.focus();
    setTimeout(() => input.classList.remove('input-error'), 2500);
  } catch (e) { console.error(e); }
}

function setUiForAction(action) {
  actionField.value = action;

  // Always show both sections so users understand the workflow.
  checkSection.style.display = '';
  uploadDeleteSection.style.display = '';

  if (action === 'check') {
    checkCertPem.required = true;
    checkCertKey.required = true;
    dscB64Input.required = false;
  } else {
    // For upload/delete, TLS can be reused from the last successful status check.
    checkCertPem.required = false;
    checkCertKey.required = false;
    dscB64Input.required = true;
  }
}

function encodeSecretHeader(value) {
  const text = String(value || '');
  if (!text) return '';
  try {
    return globalThis.btoa(unescape(encodeURIComponent(text)));
  } catch {
    return '';
  }
}

async function runAction(action) {
  if ((action === 'upload' || action === 'delete') && !checkOk) {
    showResult(false, t('upload.error.checkFirst', 'Please click "Check status" first. Upload/Delete are enabled only after a successful status check.'));
    return;
  }

  setUiForAction(action);

  // For Upload/Delete, require the DSC file BEFORE calling the backend,
  // so users see the upload option first and avoid confusing errors.
  if (action === 'upload' || action === 'delete') {
    const hasFile = dscB64Input && dscB64Input.files && dscB64Input.files.length > 0;
    if (!hasFile) {
      showResult(false, t('upload.error.selectDscPrefix', 'Please select the DSC CMS (base64) file above, then click') + ' "' + (action === 'upload' ? t('upload.action.upload', 'Upload DSC') : t('upload.action.delete', 'Delete old DSC')) + '".');
      try {
        dscB64Input.classList.add('input-error');
        dscB64Input.scrollIntoView({ behavior: 'smooth', block: 'center' });
        setTimeout(() => dscB64Input.classList.remove('input-error'), 2000);
      } catch (e) { console.error(e); }

      return;
    }
  }

  const formData = new FormData(form);
  const passInput = action === 'check'
    ? document.getElementById('check_key_pass')
    : document.getElementById('tls_key_pass');
  const passphraseHeader = encodeSecretHeader(passInput ? passInput.value : '');
  formData.delete('check_key_pass');
  formData.delete('tls_key_pass');

  btnCheck.disabled = true;
  btnUpload.disabled = true;
  btnDelete.disabled = true;

  showResult(true, t('upload.status.calling', 'Calling WHO trust service…'));

  try {
    const headers = {
      'X-CSRFToken': getCsrfTokenFromMeta()
    };
    if (passphraseHeader) {
      headers['X-TLS-Key-Passphrase'] = passphraseHeader;
    }

    const res = await fetch(globalThis.location.pathname, {
      method: 'POST',
      headers,
      body: formData
    });

    const ct = res.headers.get('Content-Type') || '';
    let data = null;

    if (ct.includes('application/json')) {
      data = await res.json();
    } else {
      const rawText = await res.text();
      showResult(false, t('upload.error.nonJson', 'Backend returned a non-JSON response') + ' (HTTP ' + res.status + ').\n\n' + rawText.slice(0, 1000));
      return;
    }

    if (!data || !data.ok) {
      const errMsg = (data && data.error) || (t('upload.error.backend', 'Error while calling backend') + ' (HTTP ' + res.status + ').');
      const r = (data && data.result) || {};
      const code = (data && data.code) || '';
      r.action = r.action || action;
      const header = buildHeader(r);
      const legend = buildLegend();
      showResult(false, header + '❌ ' + errMsg + '\n\n' + legend);
      if (code === 'tls_key_passphrase_required' || code === 'tls_key_passphrase_invalid' || code === 'tls_key_passphrase_unexpected') {
        focusTlsPassphraseField(action, code);
      }
      return;
    }

    const r = data.result || {};
    renderRateLimit(r.rate_limit);
    renderApiCalls(r.api_endpoints);

    const header = buildHeader(r);
    let finalSuccess = true;
    const details = [];

    const calls = [
      { key: 'status_call', label: 'Status', friendly: 'Status check' },
      { key: 'upload_call', label: 'Upload', friendly: 'Upload DSC' },
      { key: 'delete_call', label: 'Delete', friendly: 'Delete old DSC' }
    ];

    for (const cfg of calls) {
      const call = r[cfg.key];
      const normalizedAction = (r.action || '').toLowerCase();
      // Keep successful action flows clean. Upload currently performs an internal
      // status check first, so hide the successful body for both status and upload.
      const hideBody = (
        (normalizedAction === 'check' && cfg.key === 'status_call') ||
            (normalizedAction === 'upload' && (cfg.key === 'status_call' || cfg.key === 'upload_call')) ||
            (normalizedAction === 'delete' && cfg.key === 'delete_call')
      );
      const result = buildStatusLine(call, cfg.label, cfg.friendly, { hideBodyOnSuccess: hideBody });
      if (!result) {
        continue;
      }
      details.push(result.line);
      if (!result.ok) {
        finalSuccess = false;
      }
    }

    const summary = buildSummary(r.action, finalSuccess);
    const legend = buildLegend();

    let out = header + summary + '\n\n';
    if (details.length) {
      out += details.join('\n\n') + legend;
    } else {
      out += t('upload.error.noData', 'No response data.') + legend;
    }

    showResult(finalSuccess, out);

    if ((r.action || '').toLowerCase() === 'upload' || (r.action || '').toLowerCase() === 'delete') {
      setWipeSessionEnabled(finalSuccess);
    }

    // Gate upload/delete based on status check.
    if ((r.action || '').toLowerCase() === 'check') {
      const ok = !!(r.workflow && r.workflow.status_ok);
      setButtonsAfterCheck(ok);
    }

  } catch (err) {
    showResult(false, String(err));
  } finally {
    btnCheck.disabled = false;
    btnUpload.disabled = !checkOk;
    btnDelete.disabled = !checkOk;
  }
}

// Default state
setUiForAction('check');
setButtonsAfterCheck(false);
setWipeSessionEnabled(false);
refreshStaticFileLabels();
loadDomainsForEnvironment();
document.addEventListener('i18n:changed', refreshStaticFileLabels);

btnCheck.addEventListener('click', () => runAction('check'));
btnUpload.addEventListener('click', () => runAction('upload'));
btnDelete.addEventListener('click', () => runAction('delete'));

if (environmentSelect) {
  environmentSelect.addEventListener('change', () => {
    loadDomainsForEnvironment();
  });
}

// Prevent accidental submit
form.addEventListener('submit', (e) => {
  e.preventDefault();
});




async function performWipeSession() {
  if (!btnWipeSession || btnWipeSession.disabled) {
    return;
  }

  const originalText = btnWipeSession.textContent;
  btnWipeSession.disabled = true;
  btnWipeSession.textContent = t('upload.wipe.progress', 'Wiping session...');
  showResult(true, t('upload.wipe.progressMessage', 'Clearing session data and temporary files...'));

  try {
    const res = await fetch('/session/wipe-post-onboarding', {
      method: 'POST',
      headers: { 'X-CSRFToken': getCsrfTokenFromMeta() }
    });
    const data = await res.json().catch(() => ({}));

    if (!res.ok || !(data && (data.ok || data.wiped))) {
      const errMsg = (data && (data.error || data.details)) ? (data.error || data.details) : t('upload.wipe.fail', 'Unable to wipe the session.');
      showResult(false, errMsg);
      btnWipeSession.disabled = false;
      btnWipeSession.textContent = originalText;
      return;
    }

    const newCsrf = data && data.new_csrf;
    if (newCsrf) {
      const meta = document.querySelector('meta[name="csrf-token"]');
      if (meta) {
        meta.setAttribute('content', newCsrf);
      }
    }

    btnWipeSession.textContent = t('upload.wipe.done', 'Session wiped');
    showResult(true, t('upload.wipe.doneMessage', 'Session data cleared. You can now close the wizard.'));
  } catch (err) {
    showResult(false, String(err || t('upload.wipe.fail', 'Unable to wipe the session.')));
    btnWipeSession.disabled = false;
    btnWipeSession.textContent = originalText;
  }
}

function getCsrfTokenFromMeta() {
  var meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute('content') : '';
}


function handleDataNavClick(el) {
  const href = el.dataset.nav;
  if (!href) {
    return false;
  }
  globalThis.location.href = href;
  return true;
}

const clickHandlers = {
  clearPemPassphrase() {
    if (typeof clearPemPassphrase === 'function') {
      clearPemPassphrase();
    }
  },
  savePemPassphrase() {
    if (typeof savePemPassphrase === 'function') {
      savePemPassphrase();
    }
  },
  nextStep(el) {
    if (typeof nextStep !== 'function') {
      return;
    }
    const arg = el.dataset.arg;
    const index = arg ? Number.parseInt(arg, 10) : undefined;
    nextStep(index);
  },
  addCertificate() {
    if (typeof addCertificate === 'function') {
      addCertificate();
    }
  },
  generateCerts() {
    if (typeof generateCerts === 'function') {
      generateCerts();
    }
  },
  setBusy(el) {
    if (typeof setBusy !== 'function') {
      return;
    }
    const label = el.dataset.label || 'Working...';
    setBusy(el, label);
  },
  toggleSignerPass(el) {
    const wrap = el.closest('.pass-wrap');
    if (!wrap) {
      return;
    }
    const input = wrap.querySelector('.signer-key-pass');
    if (!input) {
      return;
    }
    input.type = input.type === 'password' ? 'text' : 'password';
  },
  removeParent(el) {
    if (el.parentElement) {
      el.parentElement.remove();
    }
  },
  copyFromBase64(el) {
    if (typeof copyFromBase64 === 'function') {
      const b = el.dataset.b;
      copyFromBase64(b);
    }
  },
  downloadFromBase64(el) {
    if (typeof downloadFromBase64 === 'function') {
      const name = el.dataset.name || 'download.txt';
      const b64 = el.dataset.b;
      downloadFromBase64(name, b64);
    }
  },
  validateUP() {
    if (typeof validateUP === 'function') {
      validateUP();
    }
  },
  clearFileInput(el) {
    if (typeof clearFileInput === 'function') {
      const target = el.dataset.target;
      clearFileInput(target);
    }
  },
  closeGpgModal() {
    if (typeof closeGpgModal === 'function') {
      closeGpgModal();
    }
  },
  wipeSession() {
    performWipeSession();
  }
};

document.addEventListener('click', function (ev) {
  const el = ev.target.closest('[data-nav],[data-click]');
  if (!el) {
    return;
  }

  if (handleDataNavClick(el)) {
    return;
  }

  const action = el.dataset.click;
  if (!action) {
    return;
  }

  const handler = clickHandlers[action];
  if (!handler) {
    return;
  }

  try {
    handler(el);
  } catch (e) {
    console.error('click handler failed', e);
  }
});
