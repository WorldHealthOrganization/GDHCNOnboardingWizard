(function () {
  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? (meta.getAttribute('content') || '') : '';
  }

  async function apiFetch(url, options) {
    const opts = Object.assign({ credentials: 'same-origin' }, options || {});
    const headers = Object.assign({}, opts.headers || {});
    if (!headers['X-CSRFToken']) {
      headers['X-CSRFToken'] = getCsrfToken();
    }
    opts.headers = headers;
    return fetch(url, opts);
  }

  function clearElement(el) {
    if (!el) return;
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  const SAFE_HTML_TAGS = new Set(['B', 'BR', 'STRONG', 'EM', 'I', 'U', 'CODE', 'PRE', 'SPAN', 'SMALL', 'UL', 'OL', 'LI', 'P']);

  function sanitizeHtmlFragment(value) {
    const template = document.createElement('template');
    template.innerHTML = String(value == null ? '' : value);

    const walker = document.createTreeWalker(template.content, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_COMMENT);
    const toReplace = [];
    const toRemove = [];

    while (walker.nextNode()) {
      const node = walker.currentNode;
      if (node.nodeType === Node.COMMENT_NODE) {
        toRemove.push(node);
        continue;
      }
      const el = node;
      if (!SAFE_HTML_TAGS.has(el.tagName)) {
        toReplace.push(el);
        continue;
      }
      Array.from(el.attributes).forEach(function (attr) {
        const name = String(attr.name || '').toLowerCase();
        if (name === 'class') {
          return;
        }
        el.removeAttribute(attr.name);
      });
    }

    toRemove.forEach(function (node) {
      try { node.remove(); } catch (_) {}
    });

    toReplace.forEach(function (node) {
      const text = document.createTextNode(node.textContent || '');
      try { node.replaceWith(text); } catch (_) {}
    });

    return template.innerHTML;
  }

  function createElement(tag, props, children) {
    const el = document.createElement(tag);
    const config = props || {};
    Object.keys(config).forEach(function (key) {
      const value = config[key];
      if (value == null) return;
      if (key === 'text') {
        el.textContent = value;
      } else if (key === 'html') {
        el.textContent = String(value);
      } else if (key === 'className') {
        el.className = value;
      } else if (key === 'dataset' && typeof value === 'object') {
        Object.keys(value).forEach(function (name) {
          el.dataset[name] = value[name];
        });
      } else if (key === 'style' && typeof value === 'object') {
        Object.keys(value).forEach(function (name) {
          el.style[name] = value[name];
        });
      } else if (key in el) {
        try {
          el[key] = value;
        } catch (_) {
          el.setAttribute(key, value);
        }
      } else {
        el.setAttribute(key, value);
      }
    });

    (children || []).forEach(function (child) {
      if (child == null) return;
      if (typeof child === 'string') {
        el.appendChild(document.createTextNode(child));
      } else {
        el.appendChild(child);
      }
    });
    return el;
  }

  function setVisible(el, visible) {
    if (!el) return;
    el.style.display = visible ? '' : 'none';
  }

  function escapeHtml(value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function renderAlert(target, kind, message, options) {
    if (!target) return;
    const opts = options || {};
    const box = createElement('div', {
      className: opts.className || ('alert-' + (kind || 'info')),
      text: message || '',
    });
    clearElement(target);
    target.appendChild(box);
  }

  function setText(target, text) {
    if (!target) return;
    target.textContent = text || '';
  }

  function downloadInHiddenIframe(url) {
    const iframe = document.createElement('iframe');
    iframe.style.display = 'none';
    iframe.src = url;
    document.body.appendChild(iframe);
    window.setTimeout(function () {
      try { iframe.remove(); } catch (_) {}
    }, 15000);
  }

  function t(key, fallback) {
    if (globalThis.I18N && typeof globalThis.I18N.t === 'function') {
      return globalThis.I18N.t(key, fallback);
    }
    return fallback || key;
  }

  globalThis.WizardApp = Object.assign(globalThis.WizardApp || {}, {
    getCsrfToken: getCsrfToken,
    apiFetch: apiFetch,
    clearElement: clearElement,
    createElement: createElement,
    setVisible: setVisible,
    escapeHtml: escapeHtml,
    sanitizeHtmlFragment: sanitizeHtmlFragment,
    renderAlert: renderAlert,
    setText: setText,
    downloadInHiddenIframe: downloadInHiddenIframe,
    t: t,
  });
})();
