(function () {
  const App = globalThis.WizardApp || {};
  const createElement = App.createElement;
  const clearElement = App.clearElement;
  const apiFetch = App.apiFetch;
  const t = App.t || function (key, fallback) { return fallback || key; };

  const CERTIFICATES = ['SCA', 'TLS', 'UP'];
  const CERTIFICATE_LABELS = { TLS: 'TLS/CA' };
  const VALIDITY_BY_CERT = {
    SCA: [
      { value: '1460', label: '4 years', i18n: 'index.form.year4' },
    ],
    TLS: [
      { value: '', label: '-- Select --', i18n: null },
      { value: '365', label: '1 year', i18n: 'index.form.year1' },
      { value: '730', label: '2 years', i18n: 'index.form.year2' },
    ],
    UP: [
      { value: '', label: '-- Select --', i18n: null },
      { value: '365', label: '1 year', i18n: 'index.form.year1' },
      { value: '730', label: '2 years', i18n: 'index.form.year2' },
    ],
    DEFAULT: [
      { value: '', label: '-- Select --', i18n: null },
    ],
  };
  const KEY_TYPES = ['EC-prime256v1', 'RSA-3072', 'RSA-4096'];

  function qs(selector, root) {
    return (root || document).querySelector(selector);
  }

  function qsa(selector, root) {
    return Array.from((root || document).querySelectorAll(selector));
  }

  function getCurrentStepNumber() {
    const active = document.querySelector('.step.active');
    if (!active) return 1;
    const id = active.getAttribute('id') || 'step1';
    const num = parseInt(id.replace('step', ''), 10);
    return Number.isFinite(num) ? num : 1;
  }

  function updateStepperProgress(step) {
    const progressBar = document.getElementById('stepProgress');
    const stepperItems = [1, 2, 3, 4].map(function (num) {
      return document.getElementById('stepper-step' + num);
    });

    stepperItems.forEach(function (item, index) {
      if (!item) return;
      const itemStep = index + 1;
      item.classList.remove('active', 'completed');
      if (itemStep < step) {
        item.classList.add('completed');
      } else if (itemStep === step) {
        item.classList.add('active');
      }
    });

    if (progressBar) {
      const width = ((Math.max(1, step) - 1) / 3) * 100;
      progressBar.style.width = width + '%';
    }
  }

  function maybeShowStep3Info(step) {
    const modal = document.getElementById('step3-info-modal');
    if (!modal) return;
    if (step === 3 && !sessionStorage.getItem('wizard_step3_info_seen')) {
      modal.style.display = 'flex';
    } else {
      modal.style.display = 'none';
    }
  }

  function showStep(step) {
    qsa('.step').forEach(function (el) {
      el.classList.toggle('active', el.id === 'step' + step);
    });
    updateStepperProgress(step);
    maybeShowStep3Info(step);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function syncEnvironmentAttrs() {
    const envField = document.getElementById('environment');
    const env = String(((envField || {}).value) || '').trim().toUpperCase();
    if (env === 'DEV' || env === 'UAT') {
      document.documentElement.setAttribute('data-env', env);
      return env;
    }
    document.documentElement.removeAttribute('data-env');
    return '';
  }


  function setDomainSelectState(message, disabled) {
    const domainField = document.getElementById('domain');
    if (!domainField) return;
    clearElement(domainField);
    const option = createElement('option', { value: '', text: (message || '-- Select --') });
    option.selected = true;
    domainField.appendChild(option);
    domainField.disabled = !!disabled;
  }

  async function loadTrustDomainsForEnvironment() {
    const env = syncEnvironmentAttrs();
    const domainField = document.getElementById('domain');
    if (!domainField) return;

    const previous = String(domainField.value || '').trim().toUpperCase();
    if (!env) {
      setDomainSelectState('Select environment first', true);
      return;
    }

    setDomainSelectState('Loading domains...', true);

    try {
      const response = await fetch('/api/trust/domains?env=' + encodeURIComponent(env), {
        headers: { 'Accept': 'application/json' }
      });
      const payload = await response.json().catch(function () { return {}; });
      if (!response.ok || !payload.ok || !Array.isArray(payload.domains)) {
        throw new Error((payload && payload.error) || 'Unable to load domains');
      }

      clearElement(domainField);
      const placeholder = createElement('option', { value: '', text: '-- Select --' });
      placeholder.selected = true;
      domainField.appendChild(placeholder);

      let matched = false;
      payload.domains.forEach(function (code) {
        const normalized = String(code || '').trim().toUpperCase();
        if (!normalized) return;
        const option = createElement('option', { value: normalized, text: normalized });
        if (normalized === previous) {
          option.selected = true;
          matched = true;
        }
        domainField.appendChild(option);
      });

      if (!matched) {
        domainField.value = '';
      }
      domainField.disabled = false;
    } catch (error) {
      setDomainSelectState('Unable to load domains', true);
      console.error('Unable to load domains', error);
    }
  }

  function normalizeInputs() {
    const country = document.getElementById('C');
    if (country && typeof country.value === 'string') {
      country.value = country.value.trim().toUpperCase();
    }
    const envField = document.getElementById('environment');
    if (envField && typeof envField.value === 'string') {
      envField.value = envField.value.trim().toUpperCase();
    }
  }

  function bindInputNormalization() {
    const country = document.getElementById('C');
    if (country) {
      country.addEventListener('input', function () {
        const start = typeof country.selectionStart === 'number' ? country.selectionStart : null;
        const end = typeof country.selectionEnd === 'number' ? country.selectionEnd : null;
        country.value = (country.value || '').toUpperCase();
        if (start !== null && end !== null) {
          try {
            country.setSelectionRange(start, end);
          } catch {}
        }
      });
      country.addEventListener('blur', function () {
        country.value = (country.value || '').trim().toUpperCase();
      });
    }
  }

  function validateStep(stepNumber) {
    const stepEl = document.getElementById('step' + stepNumber);
    if (!stepEl) return true;
    normalizeInputs();
    const requiredFields = qsa('input[required], select[required], textarea[required]', stepEl).filter(function (field) {
      return !field.disabled;
    });

    for (const field of requiredFields) {
      const value = typeof field.value === 'string' ? field.value.trim() : '';
      if (!value) {
        field.focus();
        alert(t('common.fillRequired', 'Please fill all required fields before continuing.'));
        return false;
      }
    }

    if (stepNumber === 1) {
      const env = ((document.getElementById('environment') || {}).value || '').toUpperCase();
      if (env !== 'DEV' && env !== 'UAT') {
        alert('Environment must be DEV or UAT.');
        return false;
      }
    }

    if (stepNumber === 2) {
      const country = ((document.getElementById('C') || {}).value || '').trim().toUpperCase();
      if (country.length !== 2) {
        alert('Country code must be exactly 2 letters.');
        return false;
      }
    }

    return true;
  }

  function getCertificateRows() {
    return qsa('#certificates-container .certificate-row');
  }

  function getSelectedCertificates() {
    return new Set(getCertificateRows().map(function (row) {
      const select = qs('.cert-select', row);
      return select ? select.value : '';
    }).filter(Boolean));
  }

  function buildSelectOptions(select, values, selectedValue, options) {
    clearElement(select);
    (values || []).forEach(function (entry) {
      let value;
      let label;
      let key;
      if (typeof entry === 'string') {
        value = entry;
        label = entry;
      } else {
        value = entry.value;
        label = entry.label;
        key = entry.i18n;
      }
      const option = document.createElement('option');
      option.value = value;
      option.textContent = key ? t(key, label) : label;
      if (options && options.includeDataI18n && key) {
        option.dataset.i18n = key;
      }
      if (selectedValue === value) {
        option.selected = true;
      }
      select.appendChild(option);
    });
  }

  function setPassphraseError(message) {
    const errorBox = document.getElementById('pemPassphraseError');
    if (!errorBox) return;
    errorBox.textContent = message || '';
    errorBox.style.display = message ? '' : 'none';
  }

  function getValidityOptions(certValue) {
    return VALIDITY_BY_CERT[certValue] || VALIDITY_BY_CERT.DEFAULT;
  }

  function getDefaultValidityValue(certValue) {
    return certValue === 'SCA' ? '1460' : '';
  }

  function syncValidityOptions(validitySelect, certValue, preferredValue) {
    if (!validitySelect) return;
    const options = getValidityOptions(certValue);
    const currentValue = preferredValue != null ? preferredValue : validitySelect.value;
    buildSelectOptions(validitySelect, options, null, { includeDataI18n: true });
    const allowedValues = options.map(function (item) { return item.value; });
    const nextValue = allowedValues.includes(currentValue) ? currentValue : getDefaultValidityValue(certValue);
    validitySelect.value = nextValue;
  }

  async function ensureMandatoryPassphrase() {
    if (globalThis._encStatusSet) {
      setPassphraseError('');
      return true;
    }

    const input = document.getElementById('pemPassphrase');
    const value = input ? (input.value || '').trim() : '';
    if (!value) {
      setPassphraseError('Please set a key passphrase (minimum 8 characters) to continue.');
      if (input) input.focus();
      return false;
    }
    if (value.length < 8) {
      setPassphraseError('Passphrase must be at least 8 characters.');
      if (input) input.focus();
      return false;
    }

    try {
      await savePemPassphrase();
      setPassphraseError('');
      return true;
    } catch (error) {
      setPassphraseError(error && error.message ? error.message : 'Unable to save passphrase.');
      if (input) input.focus();
      return false;
    }
  }

  function buildCertificateRow(preset) {
    const row = createElement('div', { className: 'form-row certificate-row' });

    const certSelect = document.createElement('select');
    certSelect.className = 'cert-select';
    certSelect.required = true;

    const validitySelect = document.createElement('select');
    validitySelect.className = 'validity-select';
    validitySelect.required = true;

    const keyTypeSelect = document.createElement('select');
    keyTypeSelect.className = 'keytype-select';
    keyTypeSelect.required = true;

    row.appendChild(createElement('div', { className: 'form-group' }, [
      createElement('label', null, [createElement('span', { dataset: { i18n: 'index.form.certificate' }, text: t('index.form.certificate', 'Certificate') }), ' ', createElement('strong', { text: '*' })]),
      certSelect,
    ]));

    row.appendChild(createElement('div', { className: 'form-group' }, [
      createElement('label', null, [createElement('span', { dataset: { i18n: 'index.form.validity' }, text: t('index.form.validity', 'Validity') }), ' ', createElement('strong', { text: '*' })]),
      validitySelect,
    ]));

    row.appendChild(createElement('div', { className: 'form-group' }, [
      createElement('label', null, [createElement('span', { dataset: { i18n: 'index.form.keyType' }, text: t('index.form.keyType', 'Key Type') }), ' ', createElement('strong', { text: '*' })]),
      keyTypeSelect,
    ]));

    const removeButton = createElement('button', {
      className: 'btn remove-cert-btn',
      type: 'button',
      text: t('index.form.remove', 'Remove'),
      dataset: { i18n: 'index.form.remove' },
    });
    row.appendChild(removeButton);

    syncValidityOptions(validitySelect, (preset && preset.cert) || '', (preset && preset.validity) || getDefaultValidityValue((preset && preset.cert) || ''));

    removeButton.addEventListener('click', function () {
      row.remove();
      syncCertificateRows();
    });
    certSelect.addEventListener('change', syncCertificateRows);

    syncRow(row, preset || {});
    return row;
  }

  function syncRow(row, preset) {
    const certSelect = qs('.cert-select', row);
    const keyTypeSelect = qs('.keytype-select', row);
    const currentValue = certSelect ? certSelect.value : '';
    const presetValue = (preset && preset.cert) || currentValue || '';
    const selected = getSelectedCertificates();
    if (currentValue) {
      selected.delete(currentValue);
    }
    const options = [''].concat(CERTIFICATES.filter(function (name) {
      return !selected.has(name) || name === currentValue || name === presetValue;
    }));
    buildSelectOptions(certSelect, options.map(function (value) {
      return { value: value, label: value ? (CERTIFICATE_LABELS[value] || value) : '-- Select --' };
    }), presetValue, {});

    const selectedCert = certSelect ? certSelect.value : '';
    const preferredValidity = (preset && Object.prototype.hasOwnProperty.call(preset, 'validity')) ? preset.validity : undefined;
    syncValidityOptions(qs('.validity-select', row), selectedCert, preferredValidity);

    const globalKeyType = ((document.getElementById('globalKeyType') || {}).value) || KEY_TYPES[0];
    buildSelectOptions(keyTypeSelect, KEY_TYPES, globalKeyType, {});
    if (keyTypeSelect) {
      keyTypeSelect.value = globalKeyType;
      keyTypeSelect.disabled = true;
      keyTypeSelect.setAttribute('aria-disabled', 'true');
      keyTypeSelect.title = t('certwiz.keytype.hint', 'This key type will be used for all certificates in this run.');
    }
  }

  function syncCertificateRows() {
    getCertificateRows().forEach(function (row) {
      syncRow(row, {});
    });
    const addButton = document.getElementById('addBtn');
    if (addButton) {
      addButton.disabled = getCertificateRows().length >= CERTIFICATES.length;
    }
  }

  function ensureBaseRows() {
    const container = document.getElementById('certificates-container');
    if (!container) return;
    clearElement(container);
    container.appendChild(buildCertificateRow({ cert: 'SCA', validity: '1460' }));
    syncCertificateRows();
  }

  async function refreshEncryptionStatus() {
    const toast = document.getElementById('encToast');
    const message = document.getElementById('encMsg');
    if (!apiFetch || !toast || !message) return;
    try {
      const response = await apiFetch('/encryption/status', { method: 'GET', headers: {} });
      const data = await response.json();
      const isSet = !!(data && data.set);
      globalThis._encStatusSet = isSet;
      toast.style.display = isSet ? '' : 'none';
      message.textContent = isSet
        ? 'Passphrase is saved for this session. Generated keys will remain encrypted.'
        : 'Passphrase is required. Keys will be saved encrypted using this passphrase.';
    } catch {
      toast.style.display = 'none';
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

  async function savePemPassphrase() {
    const input = document.getElementById('pemPassphrase');
    const errorBox = document.getElementById('pemPassphraseError');
    if (!input || !apiFetch) return;
    const value = (input.value || '').trim();

    if (errorBox) {
      errorBox.style.display = 'none';
      errorBox.textContent = '';
    }

    if (value.length < 8) {
      if (errorBox) {
        errorBox.textContent = 'Passphrase must be at least 8 characters.';
        errorBox.style.display = '';
      }
      input.focus();
      return;
    }

    const headers = { 'Content-Type': 'application/json' };
    const encoded = encodeSecretHeader(value);
    if (encoded) headers['X-PEM-Passphrase'] = encoded;
    const response = await apiFetch('/encryption/save', {
      method: 'POST',
      headers,
      body: JSON.stringify({}),
    });
    const data = await response.json();
    if (!response.ok || !data.ok) {
      throw new Error((data && (data.error || data.message)) || 'Unable to save passphrase.');
    }
    globalThis._encStatusSet = true;
    setPassphraseError('');
    await refreshEncryptionStatus();
  }

  async function clearPemPassphrase() {
    const input = document.getElementById('pemPassphrase');
    if (input) {
      input.value = '';
    }
    globalThis._encStatusSet = false;
    setPassphraseError('');
    if (!apiFetch) return;
    await apiFetch('/encryption/clear', { method: 'POST', headers: {} });
    await refreshEncryptionStatus();
  }

  function collectPayload() {
    const rows = getCertificateRows().map(function (row) {
      return {
        certificate: ((qs('.cert-select', row) || {}).value) || '',
        validity: ((qs('.validity-select', row) || {}).value) || '',
        keyType: ((qs('.keytype-select', row) || {}).value) || '',
      };
    }).filter(function (item) {
      return item.certificate;
    });

    return {
      environment: String(((document.getElementById('environment') || {}).value) || '').trim().toUpperCase(),
      domain: ((document.getElementById('domain') || {}).value) || '',
      dn: {
        C: ((document.getElementById('C') || {}).value) || '',
        ST: ((document.getElementById('ST') || {}).value) || '',
        L: ((document.getElementById('L') || {}).value) || '',
        O: ((document.getElementById('O') || {}).value) || '',
        OU: ((document.getElementById('OU') || {}).value) || '',
        CN: ((document.getElementById('CN') || {}).value) || '',
      },
      certs: rows,
    };
  }

  function renderOutputs(data) {
    const out = document.getElementById('output');
    if (!out) return;
    clearElement(out);

    const items = (data && data.certificates) || [];
    if (!Array.isArray(items) || !items.length) {
      out.appendChild(createElement('div', { className: 'alert-danger', text: t('index.output.empty', 'No certificates produced. Check your selections.') }));
      return;
    }

    const names = Array.from(new Set(items.map(function (item) {
      return item && item.name ? item.name : '';
    }).filter(Boolean)));

    out.appendChild(createElement('div', {
      className: 'alert-success',
      text: 'Certificates generated successfully.',
    }));

    const box = createElement('div', {
      className: 'certificate-box',
      style: {
        background: '#f8fafc',
        border: '1px solid #d0d8e8',
        borderRadius: '12px',
        padding: '14px',
      },
    });
    box.appendChild(createElement('div', {
      text: t('index.output.generated', 'Generated'),
      style: { fontWeight: '700', color: '#0b3d91', marginBottom: '8px' },
    }));

    const list = document.createElement('ul');
    list.style.margin = '0 0 0 18px';
    list.style.color = '#111827';
    names.forEach(function (name) {
      list.appendChild(createElement('li', { text: name }));
    });
    box.appendChild(list);
    box.appendChild(createElement('div', {
      text: 'Your certificate ZIP download should start automatically. Use Certificates if your browser blocks it.',
      style: { marginTop: '10px', color: '#374151', fontSize: '13px' },
    }));
    out.appendChild(box);
  }

  async function generateCerts() {
    if (!validateStep(1) || !validateStep(2) || !validateStep(3) || !getCertificateRows().length) {
      return;
    }

    if (!(await ensureMandatoryPassphrase())) {
      showStep(1);
      return;
    }

    const button = document.getElementById('generateBtn');
    const originalLabel = button ? button.textContent : 'Generate';
    try {
      if (button) {
        button.disabled = true;
        button.textContent = t('common.preparing', 'Preparing...');
      }
      const response = await apiFetch('/generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(collectPayload()),
      });
      const data = await response.json().catch(function () { return {}; });
      if (!response.ok) {
        throw new Error((data && (data.message || data.error || (Array.isArray(data.details) ? data.details.join(', ') : ''))) || ('HTTP ' + response.status));
      }
      renderOutputs(data || {});
      showStep(4);
      if (App.downloadInHiddenIframe) {
        window.setTimeout(function () {
          App.downloadInHiddenIframe('/download/all');
        }, 250);
      }
    } catch (error) {
      alert('Generation failed: ' + (error && error.message ? error.message : error));
    } finally {
      if (button) {
        button.disabled = false;
        button.textContent = originalLabel || t('certwiz.generate', 'Generate');
      }
    }
  }

  function bindNavigation() {
    const next1 = document.getElementById('next1');
    const next2 = document.querySelector('#step2 .nav-buttons button[data-click="nextStep"]');

    if (next1) {
      next1.addEventListener('click', async function () {
        if (!validateStep(1)) return;
        if (!(await ensureMandatoryPassphrase())) return;
        showStep(2);
      });
    }
    if (next2) {
      next2.addEventListener('click', function () {
        if (validateStep(2)) showStep(3);
      });
    }
  }

  function bindActions() {
    const addButton = document.getElementById('addBtn');
    if (addButton) {
      addButton.addEventListener('click', function (event) {
        event.preventDefault();
        const container = document.getElementById('certificates-container');
        if (!container || getCertificateRows().length >= CERTIFICATES.length) return;
        container.appendChild(buildCertificateRow({ validity: '' }));
        syncCertificateRows();
      });
    }

    const generateButton = document.getElementById('generateBtn');
    if (generateButton) {
      generateButton.addEventListener('click', function (event) {
        event.preventDefault();
        generateCerts();
      });
    }

    const globalKeyType = document.getElementById('globalKeyType');
    if (globalKeyType) {
      buildSelectOptions(globalKeyType, KEY_TYPES, globalKeyType.value || KEY_TYPES[0], {});
      globalKeyType.addEventListener('change', syncCertificateRows);
    }

    const envField = document.getElementById('environment');
    if (envField) {
      envField.addEventListener('change', function () {
        syncEnvironmentAttrs();
        loadTrustDomainsForEnvironment();
      });
    }

    const modalClose = document.getElementById('step3-info-close');
    if (modalClose) {
      modalClose.addEventListener('click', function () {
        const modal = document.getElementById('step3-info-modal');
        sessionStorage.setItem('wizard_step3_info_seen', '1');
        if (modal) modal.style.display = 'none';
      });
    }

    const saveBtn = document.querySelector('[data-click="savePemPassphrase"]');
    if (saveBtn) {
      saveBtn.addEventListener('click', function () {
        savePemPassphrase().catch(function (error) {
          alert(error && error.message ? error.message : 'Unable to save passphrase.');
        });
      });
    }

    const clearBtn = document.querySelector('[data-click="clearPemPassphrase"]');
    if (clearBtn) {
      clearBtn.addEventListener('click', function () {
        clearPemPassphrase().catch(function () {
          alert('Unable to clear passphrase.');
        });
      });
    }
  }

  document.addEventListener('DOMContentLoaded', function () {
    syncEnvironmentAttrs();
    loadTrustDomainsForEnvironment();
    bindNavigation();
    bindActions();
    bindInputNormalization();
    ensureBaseRows();
    refreshEncryptionStatus();
    updateStepperProgress(getCurrentStepNumber());
    document.addEventListener('i18n:changed', function () {
      syncCertificateRows();
      refreshEncryptionStatus();
    });
  });

  globalThis.updateStepperProgress = updateStepperProgress;
  globalThis.renderOutputs = renderOutputs;
  globalThis.generateCerts = generateCerts;
})();
