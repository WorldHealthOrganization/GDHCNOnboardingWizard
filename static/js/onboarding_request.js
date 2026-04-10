document.addEventListener('DOMContentLoaded', () => {
  const sendBtn   = document.getElementById('sendBtn');
  const wipeBtn   = document.getElementById('wipeBtn');
  const statusBox = document.getElementById('statusBox');
  const formEl    = document.getElementById('emailForm');

  const homeLink   = document.getElementById('home-link');
  const backPreBtn = document.getElementById('back-pre-btn');

  let emailPrepared = false;
  let sessionWiped  = false;

  const wipeOverlay = document.getElementById('wipe-overlay');
  const wipeOkBtn   = document.getElementById('wipe-modal-ok');

  if (wipeOkBtn && wipeOverlay) {
    wipeOkBtn.addEventListener('click', () => {
      wipeOverlay.style.display = 'none';
    });
  }
  if (wipeOverlay) {
    wipeOverlay.addEventListener('click', (e) => {
      if (e.target === wipeOverlay) wipeOverlay.style.display = 'none';
    });
  }
  ;

  function setStatus(kind, msg, isHtml = false) {
    if (!statusBox) return;
    statusBox.style.display = 'block';
    statusBox.className = 'status-box ' + (kind === 'ok' ? 'status-ok' : 'status-err');
    if (isHtml) {
      statusBox.innerHTML = msg;
    } else {
      statusBox.textContent = msg;
    }
  }

  function updateCsrf(newToken) {
    if (!newToken) return;
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) meta.setAttribute('content', newToken);
  }

  function disableWipe(reason) {
    if (!wipeBtn) return;
    wipeBtn.disabled = true;
    wipeBtn.title = reason || '';
    wipeBtn.style.opacity = '0.65';
    wipeBtn.style.cursor = 'not-allowed';
  }

  function enableWipe() {
    if (!wipeBtn) return;
    wipeBtn.disabled = false;
    wipeBtn.title = '';
    wipeBtn.style.opacity = '';
    wipeBtn.style.cursor = '';
  }

  // Default: block wiping until email is prepared
  disableWipe('Send email first to avoid losing data.');

  function go(url) {
    window.location.href = url;
  }

  if (homeLink) {
    homeLink.addEventListener('click', (e) => {
      e.preventDefault();
      go('/');
    });
  }
  if (backPreBtn) {
    backPreBtn.addEventListener('click', (e) => {
      e.preventDefault();
      go('/gitpush');
    });
  }


  function submitLogDownload(url) {
    try {
      const form = document.createElement('form');
      form.method = 'POST';
      form.action = url;
      form.style.display = 'none';
      const input = document.createElement('input');
      input.type = 'hidden';
      input.name = 'csrf_token';
      input.value = getCsrfTokenFromMeta();
      form.appendChild(input);
      document.body.appendChild(form);
      form.submit();
      setTimeout(() => {
        try { form.remove(); } catch (e) { console.error(e); }
      }, 1500);
    } catch (e) { console.error(e); }
  }

  // Auto-download live logs once when arriving on onboarding request page.
  try {
    const shouldDownload = sessionStorage.getItem('auto_download_logs_on_onboarding');
    if (shouldDownload === '1') {
      const t = Date.now();
      submitLogDownload('/api/command-log/download?format=pretty&n=2000&t=' + encodeURIComponent(String(t)));
      sessionStorage.removeItem('auto_download_logs_on_onboarding');
    }
  } catch (e) { console.error(e); }

  if (sendBtn && formEl) {
    sendBtn.addEventListener('click', async (e) => {
      e.preventDefault();

      const to = (document.getElementById('to')?.value || '').trim();
      const cc = (document.getElementById('cc')?.value || '').trim();
      const subject = (document.getElementById('subject')?.value || '').trim();
      const body = (document.getElementById('body')?.value || '');
      const attach_gpg = !!document.getElementById('attach_gpg')?.checked;
      const attach_repo = !!document.getElementById('attach_repo')?.checked;

      if (!to) {
        setStatus('err', 'Please enter a recipient in the To field.');
        return;
      }

      const originalText = sendBtn.textContent;
      sendBtn.disabled = true;
      sendBtn.textContent = 'Preparing email...';
      setStatus('ok', 'Preparing email draft with attachments...');

      try {
        const res = await fetch('/onboarding-request/send', {
          method: 'POST',
          headers: {
            'X-CSRFToken': getCsrfTokenFromMeta(),
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({ to, cc, subject, body, attach_gpg, attach_repo })
        });

        const data = await res.json().catch(() => ({}));

        if (!res.ok || !data.ok) {
          setStatus('err', (data && (data.error || data.details)) ? (data.error || data.details) : 'Unable to prepare email draft.');
          return;
        }

        let msg = 'Formatted email draft created.';
        if (data.opened && data.opened_mode === 'folder') {
          msg += ' The draft folder has been opened. Please open the .eml file in Outlook or another mail application. Avoid opening it in text editors like Notepad, because they will show raw email code.';
        } else if (data.opened) {
          msg += ' It should open in your mail application as an editable draft. Review and edit it, then click Send.';
        } else if (data.eml) {
          msg += ' Open this .eml file in Outlook or another mail client: ' + data.eml;
        }


        if (data.attached && data.attached.length) {
          msg += ' Attachments: ' + data.attached.join(', ');
        }

        setStatus('ok',
          msg +
          '<div style="margin-top:10px;padding:12px;border-radius:12px;background:rgba(11,61,145,0.08);color:#0b3d91;font-size:13px;line-height:1.5;">After you send the email from your mail client, you can click <strong>Wipe session</strong>.</div>',
          true
        );

        emailPrepared = true;
        enableWipe();
      } catch (err) {
        setStatus('err', String(err || 'Send email failed.'));
      } finally {
        sendBtn.disabled = false;
        sendBtn.textContent = originalText;
      }
    });
  }

  if (wipeBtn) {
    wipeBtn.addEventListener('click', async (e) => {
      e.preventDefault();

      if (!emailPrepared) {
        setStatus('err', 'Please click Send email first. Wipe session is enabled only after preparing the email draft.');
        disableWipe('Send email first to avoid losing data.');
        return;
      }

      wipeBtn.disabled = true;
      const originalText = wipeBtn.textContent;
      wipeBtn.textContent = 'Wiping session...';
      setStatus('ok', 'Clearing local wizard data...');

      try {
        const res = await fetch('/session/wipe', {
          method: 'POST',
          headers: { 'X-CSRFToken': getCsrfTokenFromMeta() }
        });

        const data = await res.json().catch(() => ({}));

        if (!res.ok || !(data && (data.ok || data.wiped))) {
          const errMsg = (data && (data.error || data.details)) ? (data.error || data.details) : 'Unable to wipe session.';
          setStatus('err', errMsg);
          wipeBtn.disabled = false;
          wipeBtn.textContent = originalText;
          return;
        }

        // Keep CSRF updated so user can continue using app after wipe
        updateCsrf(data.new_csrf);

        sessionWiped = true;
        wipeBtn.textContent = 'Session wiped';

        setStatus('ok', 'Session cleared.');

        const titleEl = document.querySelector('.wipe-modal-title');
        const msgEl   = document.getElementById('wipe-modal-message');
        const subEl   = document.querySelector('.wipe-modal-subtext');
        if (titleEl) titleEl.textContent = 'Next steps';
        if (msgEl) {
          msgEl.innerHTML = 'The TNG Support Team will review your onboarding request and notify you via email (gdhcn-support@who.int) once it has been successfully completed.';
        }
        if (subEl) {
          subEl.innerHTML = 'If your onboarding is confirmed as successful, please proceed with the post-onboarding process. Otherwise, kindly wait until you receive a response.';
        }
        if (wipeOverlay) wipeOverlay.style.display = 'flex';
      } catch (err) {
        wipeBtn.disabled = false;
        wipeBtn.textContent = originalText;
        setStatus('err', String(err || 'Wipe session failed.'));
      }
    });
  }
});

function getCsrfTokenFromMeta() {
  var meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute('content') : '';
}
