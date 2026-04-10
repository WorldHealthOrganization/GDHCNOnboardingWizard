const I18N = (function () {
  const cache = {};
  let currentLang = 'en';
  let currentDict = {};

  async function loadTranslations(lang) {
    if (cache[lang]) return cache[lang];

    try {
      const response = await fetch(`/static/i18n/${lang}.json`);
      if (!response.ok) {
        console.warn('i18n: missing file for', lang, 'falling back to en');
        if (lang !== 'en') return loadTranslations('en');
        return {};
      }

      const dict = await response.json();
      cache[lang] = dict;
      return dict;
    } catch (error) {
      console.error('i18n: unable to load', lang, error);
      if (lang !== 'en') return loadTranslations('en');
      return {};
    }
  }

  function applyValue(el, value) {
    if (el.dataset.i18nHtml !== undefined) {
      const sanitize = globalThis.WizardApp && typeof globalThis.WizardApp.sanitizeHtmlFragment === 'function'
        ? globalThis.WizardApp.sanitizeHtmlFragment
        : (v) => String(v == null ? '' : v);
      el.innerHTML = sanitize(value);
      return;
    }

    if (el.dataset.i18nValue !== undefined) {
      el.value = value;
      return;
    }

    const wantsPlaceholder = el.dataset.i18nPlaceholder !== undefined;
    if ((el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') && wantsPlaceholder) {
      el.placeholder = value;
      return;
    }

    el.textContent = value;
  }

  function applyTranslations(dict) {
    if (!dict) return;

    document.querySelectorAll('[data-i18n]').forEach((el) => {
      const key = el.dataset.i18n;
      if (!key) return;

      const value = dict[key];
      if (value == null) return;

      applyValue(el, value);

      if (el.dataset.i18nTitle !== undefined) {
        el.title = value;
      }
      if (el.dataset.i18nAriaLabel !== undefined) {
        el.setAttribute('aria-label', value);
      }
    });

    document.querySelectorAll('[data-i18n-title-key]').forEach((el) => {
      const key = el.dataset.i18nTitleKey;
      const value = dict[key];
      if (key && value != null) {
        el.title = value;
      }
    });

    document.querySelectorAll('[data-i18n-aria-label-key]').forEach((el) => {
      const key = el.dataset.i18nAriaLabelKey;
      const value = dict[key];
      if (key && value != null) {
        el.setAttribute('aria-label', value);
      }
    });

    const dir = currentLang === 'ar' ? 'rtl' : 'ltr';
    document.documentElement.setAttribute('dir', dir);
    document.documentElement.setAttribute('lang', currentLang);
    document.body?.setAttribute('dir', dir);
  }

  async function setLanguage(lang) {
    currentLang = lang || 'en';
    localStorage.setItem('wizard_lang', currentLang);

    currentDict = await loadTranslations(currentLang) || {};
    applyTranslations(currentDict);

    document.dispatchEvent(new CustomEvent('i18n:changed', {
      detail: { lang: currentLang, dict: currentDict },
    }));
  }

  async function init(defaultLang) {
    const savedLang = localStorage.getItem('wizard_lang');
    const initialLang = savedLang || defaultLang || 'en';

    const select = document.getElementById('language-select');
    if (select) {
      select.value = initialLang;
      select.addEventListener('change', (event) => {
        setLanguage(event.target.value || 'en');
      });
    }

    await setLanguage(initialLang);
  }

  function t(key, fallback = '') {
    return currentDict[key] || fallback || key;
  }

  const api = { init, setLanguage, t };
  globalThis.I18N = api;
  return api;
})();

document.addEventListener('DOMContentLoaded', () => {
  I18N.init('en');
});
