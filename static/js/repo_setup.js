(function () {
  const I18N = (globalThis.I18N && typeof globalThis.I18N.t === 'function')
    ? globalThis.I18N
    : { t: function (key, fallback) { return fallback || key; } };

  function qs(sel) { return document.querySelector(sel); }
  function qsa(sel) { return Array.from(document.querySelectorAll(sel)); }

  function getCsrfTokenFromMeta() {
    const m = document.querySelector('meta[name="csrf-token"]');
    return m ? (m.getAttribute('content') || '') : '';
  }

  function updateCsrfToken(token) {
    const clean = String(token || '').trim();
    if (!clean) return '';
    const m = document.querySelector('meta[name="csrf-token"]');
    if (m) m.setAttribute('content', clean);
    return clean;
  }

  async function ensureFreshCsrfToken() {
    const current = getCsrfTokenFromMeta();
    try {
      const res = await fetch('/csrf', {
        method: 'GET',
        headers: { 'Accept': 'application/json' },
        credentials: 'same-origin',
        cache: 'no-store'
      });
      const js = await res.json().catch(() => null);
      const fresh = (js && (js.csrf || js.token)) ? (js.csrf || js.token) : '';
      return updateCsrfToken(fresh || current);
    } catch {
      return current;
    }
  }

  function esc(s) {
    return String(s || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function boxHtml(kind, msg) {
    if (kind === 'success') {
      return '<div class="certificate-box" style="background:#e6f4ea;border:1px solid #b7dfc6;border-radius:12px;padding:14px;color:#1e7e34;font-weight:600;">' +
        esc(msg) + '</div>';
    }
    if (kind === 'error') {
      return '<div class="certificate-box" style="background:#fdecea;border:1px solid #f5c6cb;border-radius:12px;padding:14px;color:#a71d2a;font-weight:600;">' +
        esc(msg) + '</div>';
    }
    return '<div class="certificate-box" style="background:#f8fafc;border:1px solid #d0d8e8;border-radius:12px;padding:14px;">' +
      esc(msg) + '</div>';
  }

  function validRepoUrl(url) {
    // Fixed: Unnecessary escapes inside the character classes `[^/]` removed
    return /^https:\/\/github\.com\/[^/]+\/[^/]+\.git$/i.test((url || '').trim());
  }

  document.addEventListener('DOMContentLoaded', function () { // NOSONAR
    const existingRepoBox = qs('#existingRepoBox');
    const newRepoBox = qs('#newRepoBox');

    const repoUrl = qs('#repoUrl');
    const envSelect = qs('#envSelect');
    const iso3 = qs('#iso3');
    const repoPat = qs('#repoPat');
    const repoPreview = qs('#repoPreview');
    const createRepoBtn = qs('#createRepoBtn');

    const repoStatus = qs('#repoStatus');
    const btnNext = qs('#btnNext');
    const mainStatus = qs('#mainStatus');
    const btnBack = qs('#btnBack');

    const radios = qsa('input[name="repoMode"]');

    function updateNextEnabled(on) {
      if (!btnNext) return;
      btnNext.disabled = !on;
      btnNext.classList.toggle('btn-ready', !!on);
    }

    function setRepoModeUI(mode) {
      // reflect selection
      radios.forEach(r => { r.checked = (r.value === mode); });

      if (existingRepoBox) existingRepoBox.style.display = (mode === 'existing') ? '' : 'none';
      if (newRepoBox) newRepoBox.style.display = (mode === 'new') ? '' : 'none';

      if (mainStatus) { mainStatus.className = 'status'; mainStatus.innerHTML = ''; }
      if (repoStatus) { repoStatus.className = 'status'; repoStatus.innerHTML = ''; }

      updatePreview();
      updateNextEnabled(false);
    }

    function updatePreview() {
      if (!repoPreview) return;
      const mode = (qs('input[name="repoMode"]:checked')?.value || 'existing');
      if (mode !== 'new') { repoPreview.value = ''; return; }

      const env = (envSelect?.value || '').trim().toUpperCase();
      const cc = (iso3?.value || '').trim().toUpperCase();
      if (!env || !/^[A-Z]{3}$/.test(cc)) { repoPreview.value = ''; return; }
      repoPreview.value = `https://github.com/<username>/tng-participant-${env}-${cc}.git`;
    }

    async function apiSetExistingRepo(url) {
      if (!mainStatus) return false;
      mainStatus.className = 'status';
      mainStatus.innerHTML = boxHtml('info', I18N.t('repo.status.saving', 'Saving repository...'));
      try {
        const res = await fetch('/api/repo/set', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRFToken': await ensureFreshCsrfToken()
          },
          body: JSON.stringify({ mode: 'existing', repo_url: url })
        });

        let js;
        // Fixed: removed unused 'e'
        try { js = await res.json(); } catch { js = null; }

        if (!res.ok || !js?.ok) {
          const err = js?.error || I18N.t('repo.status.setFailed', 'Failed to set repository.');
          mainStatus.innerHTML = boxHtml('error', err);
          return false;
        }

        if (js.env_detected && js.env) {
          mainStatus.innerHTML = boxHtml('success', I18N.t('repo.status.savedDetected', 'Repository saved. Environment detected: {env}.').replace('{env}', js.env || ''));
        } else {
          mainStatus.innerHTML = boxHtml('success', I18N.t('repo.status.savedUndetected', 'Repository saved. Environment not detected; you will select it in Key material step.'));
        }
        updateNextEnabled(true);
        return true;
      } catch (e) {
        mainStatus.innerHTML = boxHtml('error', e?.message || String(e));
        return false;
      }
    }

    async function apiCreateRepo() { // NOSONAR
      const env = (envSelect?.value || '').trim().toUpperCase();
      const cc = (iso3?.value || '').trim().toUpperCase();
      const pat = (repoPat?.value || '').trim();

      if (!repoStatus) return;

      if (!env || (env !== 'DEV' && env !== 'UAT')) {
        repoStatus.innerHTML = boxHtml('error', I18N.t('repo.validation.env', 'Select DEV or UAT.'));
        return;
      }
      if (!/^[A-Z]{3}$/.test(cc)) {
        repoStatus.innerHTML = boxHtml('error', I18N.t('repo.validation.code', 'Participant code must be exactly 3 letters.'));
        return;
      }
      if (!pat) {
        repoStatus.innerHTML = boxHtml('error', I18N.t('repo.validation.pat', 'PAT is required.'));
        return;
      }

      repoStatus.innerHTML = boxHtml('info', I18N.t('repo.status.creating', 'Creating repository...'));
      try {
        const res = await fetch('/api/repo/create', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRFToken': await ensureFreshCsrfToken()
          },
          body: JSON.stringify({ env: env, iso3: cc, pat: pat })
        });

        let js;
        // Fixed: removed unused 'e'
        try { js = await res.json(); } catch { js = null; }

        if (!res.ok || !js?.ok) {
          const err = js?.error || I18N.t('repo.status.createFailed', 'Failed to create repository.');
          repoStatus.innerHTML = boxHtml('error', err);
          return;
        }

        const msg = js.message || (js.created ? I18N.t('repo.status.created', 'Created successfully.') : I18N.t('repo.status.exists', 'Repository already exists.'));
        repoStatus.innerHTML = boxHtml('success', msg);

        if (repoUrl && js.repo_url) repoUrl.value = js.repo_url;

        if (mainStatus) mainStatus.innerHTML = boxHtml('success', I18N.t('repo.status.ready', 'Repository ready.'));
        updateNextEnabled(true);
      } catch (e) {
        repoStatus.innerHTML = boxHtml('error', e?.message || String(e));
      }
    }

    // Events: radio change
    radios.forEach(r => {
      r.addEventListener('change', () => {
        const mode = qs('input[name="repoMode"]:checked')?.value || 'existing';
        // Fixed: removed unused 'e' and added ignore comment
        try { sessionStorage.setItem('repo_mode', mode); } catch { /* ignore */ }
        setRepoModeUI(mode);
      });
    });

    // ISO sanitize + preview
    if (iso3) {
      iso3.addEventListener('input', () => {
        const cleaned = (iso3.value || '').replaceAll(/[^a-zA-Z]/g, '').toUpperCase().slice(0, 3);
        if (iso3.value !== cleaned) iso3.value = cleaned;
        // Fixed: removed unused 'e' and added ignore comment
        try { sessionStorage.setItem('repo_iso3', iso3.value || ''); } catch { /* ignore */ }
        updatePreview();
      });
    }

    if (envSelect) {
      envSelect.addEventListener('change', () => {
        // Fixed: removed unused 'e' and added ignore comment
        try { sessionStorage.setItem('repo_env', envSelect.value || ''); } catch { /* ignore */ }
        updatePreview();
      });
    }


    if (createRepoBtn) {
      createRepoBtn.addEventListener('click', apiCreateRepo);
    }

    // Existing repo auto-save debounce
    let saveTimer = null;
    let lastSaved = '';
    function scheduleSave() {
      if (!repoUrl) return;
      const mode = qs('input[name="repoMode"]:checked')?.value || 'existing';
      if (mode !== 'existing') return;

      const url = (repoUrl.value || '').trim();
      if (!validRepoUrl(url)) {
        updateNextEnabled(false);
        return;
      }
      if (url === lastSaved) {
        updateNextEnabled(true);
        return;
      }

      clearTimeout(saveTimer);
      saveTimer = setTimeout(async () => {
        lastSaved = url;
        await apiSetExistingRepo(url);
      }, 450);
    }

    if (repoUrl) {
      repoUrl.addEventListener('input', () => {
        // Fixed: removed unused 'e' and added ignore comment
        try { sessionStorage.setItem('repo_url', repoUrl.value || ''); } catch { /* ignore */ }
        updateNextEnabled(false);
        scheduleSave();
      });
      repoUrl.addEventListener('blur', () => { scheduleSave(); });
      repoUrl.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          scheduleSave();
        }
      });
    }

    if (btnBack) {
      btnBack.addEventListener('click', () => {
        const nav = btnBack.dataset.nav || '/pre-onboarding';
        location.href = nav;
      });
    }

    if (btnNext) {
      btnNext.addEventListener('click', () => { location.href = '/gpg'; });
    }

    // Restore persisted state
    let initialMode = 'existing';
    // Fixed: removed unused 'e' and added ignore comment
    try { initialMode = sessionStorage.getItem('repo_mode') || initialMode; } catch { /* ignore */ }
    setRepoModeUI(initialMode);

    try {
      const savedRepo = sessionStorage.getItem('repo_url') || '';
      if (repoUrl && savedRepo && !repoUrl.value) repoUrl.value = savedRepo;

      const savedIso = sessionStorage.getItem('repo_iso3') || '';
      if (iso3 && savedIso && !iso3.value) iso3.value = savedIso;

      const savedEnv = sessionStorage.getItem('repo_env') || '';
      if (envSelect && savedEnv && !envSelect.value) envSelect.value = savedEnv;

    // Fixed: removed unused 'e' and added ignore comment
    } catch { /* ignore */ }

    updatePreview();

    // If repo already present in field and valid, attempt save once
    if (repoUrl && validRepoUrl(repoUrl.value || '')) {
      scheduleSave();
    }
  });
})();
