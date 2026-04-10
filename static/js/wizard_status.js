(function () {
  const FALLBACK_LOCKED_MESSAGE = 'Please complete the previous step first.';

  function clamp(value, min, max) {
    return Math.max(min, Math.min(max, value));
  }

  function translateLockedMessage() {
    try {
      return globalThis.I18N?.t('wizard.locked', FALLBACK_LOCKED_MESSAGE) || FALLBACK_LOCKED_MESSAGE;
    } catch {
      return FALLBACK_LOCKED_MESSAGE;
    }
  }

  function calcMaxStepFromState(state) {
    if (!state.step1_done) return 1;
    if (!state.step2_done) return 2;
    if (!state.step3_done) return 3;
    if (!state.step4_done) return 4;
    if (!state.step5_done) return 5;
    return 5;
  }

  function showToast(message) {
    let toast = document.getElementById('wizToast');
    if (!toast) {
      toast = document.createElement('div');
      toast.id = 'wizToast';
      document.body.appendChild(toast);
    }

    toast.textContent = message || translateLockedMessage();
    toast.classList.add('show');
    setTimeout(() => {
      try {
        toast.classList.remove('show');
      } catch {
        // Ignore DOM timing issues while the toast is fading out.
      }
    }, 2500);
  }

  function applyClasses(root, current, maxStep) {
    const steps = Array.from(root.querySelectorAll('.wiz-step'));
    const bar = document.getElementById('wizBarFill');

    steps.forEach((stepLink) => {
      const step = Number.parseInt(stepLink.dataset.step || '0', 10);
      stepLink.classList.remove('is-complete', 'is-current', 'is-locked');

      if (step < current) stepLink.classList.add('is-complete');
      if (step === current) {
        stepLink.classList.add('is-current');
        stepLink.setAttribute('aria-current', 'step');
      } else {
        stepLink.removeAttribute('aria-current');
      }
      if (step > maxStep) stepLink.classList.add('is-locked');
    });

    if (bar) {
      const pct = ((maxStep - 1) / 4) * 100;
      bar.style.width = `${pct}%`;
    }
  }

  function wireLockedStepGuard(root) {
    root.addEventListener('click', (event) => {
      const link = event.target.closest('.wiz-step');
      if (!link?.classList.contains('is-locked')) return;
      event.preventDefault();
      event.stopPropagation();
      showToast(translateLockedMessage());
    }, true);
  }

  async function initWizard() {
    const root = document.getElementById('wizardStatus');
    if (!root) return;

    const current = clamp(Number.parseInt(root.dataset.currentStep || '1', 10) || 1, 1, 5);
    let maxStep = clamp(Number.parseInt(root.dataset.maxStep || '5', 10) || 5, 1, 5);

    applyClasses(root, current, maxStep);
    wireLockedStepGuard(root);

    try {
      const response = await fetch('/api/wizard/status', { credentials: 'same-origin' });
      const payload = await response.json();
      if (response.ok && payload?.ok && payload?.state) {
        maxStep = calcMaxStepFromState(payload.state);
        applyClasses(root, current, maxStep);
      }
    } catch {
      // Keep the optimistic render if the refresh call fails.
    }
  }

  document.addEventListener('DOMContentLoaded', initWizard);
})();
