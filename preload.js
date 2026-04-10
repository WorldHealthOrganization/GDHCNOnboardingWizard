'use strict';

const { contextBridge, clipboard, ipcRenderer } = require('electron');

const MAX_CLIPBOARD_TEXT_LENGTH = 10_000;

function sanitizeClipboardText(text) {
  const value = String(text ?? '');
  if (value.length > MAX_CLIPBOARD_TEXT_LENGTH) {
    throw new Error(`Clipboard text exceeds ${MAX_CLIPBOARD_TEXT_LENGTH} characters`);
  }
  if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(value)) {
    throw new Error('Clipboard text contains unsupported control characters');
  }
  return value;
}

const api = Object.freeze({
  version: () => process.env.WHO_WIZARD_VERSION || 'dev',

  // Use Electron's clipboard bridge because browser clipboard access can be blocked
  // in the hardened renderer configuration.
  clipboardWriteText: async (text) => {
    try {
      const value = sanitizeClipboardText(text);

      if (clipboard && typeof clipboard.writeText === 'function') {
        clipboard.writeText(value);
        return { ok: true };
      }

      if (ipcRenderer && typeof ipcRenderer.invoke === 'function') {
        await ipcRenderer.invoke('clipboard-write', value);
        return { ok: true };
      }

      return { ok: false, error: 'Clipboard API unavailable' };
    } catch (error) {
      return { ok: false, error: String(error?.message || error) };
    }
  },
});

contextBridge.exposeInMainWorld('whoWizard', api);
