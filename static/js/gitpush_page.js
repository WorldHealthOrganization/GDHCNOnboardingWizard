const form = document.getElementById('gpForm');
const resultBox = document.getElementById('result');
const statusEl = document.getElementById('status');
const logEl = document.getElementById('log');
const goBtn = document.getElementById('goBtn');
const goBtnOriginalText = goBtn ? goBtn.textContent : '';

// Stepper elements
const step1 = document.getElementById('step1');
const step2 = document.getElementById('step2');
const step3 = document.getElementById('step3');
const stepProgress = document.getElementById('stepProgress');

function showResultBox() {
  if (resultBox) {
    resultBox.style.display = 'block';
  }
}

function escapeHtml(v) {
  return String(v || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function setStatus(kind, message) {
  if (!statusEl) return;
  showResultBox();
  const msg = escapeHtml(message || '');

  if (kind === 'ok') {
    statusEl.innerHTML =
          '<div class="certificate-box" style="background:#e6f4ea;border:1px solid #b7dfc6;border-radius:12px;padding:14px;color:#1e7e34;font-weight:600;">'
          + msg +
          '</div>';
  } else if (kind === 'warn') {
    statusEl.innerHTML =
          '<div class="certificate-box" style="background:#fff4e5;border:1px solid #ffd8a8;border-radius:12px;padding:14px;color:#8a4b00;font-weight:600;">'
          + msg +
          '</div>';
  } else {
    statusEl.innerHTML =
          '<div class="certificate-box" style="background:#fdecea;border:1px solid #f5c6cb;border-radius:12px;padding:14px;color:#a71d2a;font-weight:600;">'
          + msg +
          '</div>';
  }
}

function resetLog() {
  if (logEl) {
    logEl.textContent = '';
  }
}

function appendLog(text) {
  if (!logEl) return;
  showResultBox();
  if (logEl.textContent) {
    logEl.textContent += '\n' + text;
  } else {
    logEl.textContent = text;
  }
}

// Update stepper progress
function updateStepper(completedStep) {
  if (completedStep >= 1) {
    step1.classList.add('completed');
    step1.classList.remove('active');
    step2.classList.add('active');
    stepProgress.style.width = '50%';
  }
  if (completedStep >= 2) {
    step2.classList.add('completed');
    step2.classList.remove('active');
    step3.classList.add('active');
    stepProgress.style.width = '100%';
  }
  if (completedStep >= 3) {
    step3.classList.add('completed');
    step3.classList.remove('active');
  }
}

// Show step 2 buttons and update stepper
function showStep2() {
  const step2Buttons = document.getElementById('step2Buttons');
  if (step2Buttons) step2Buttons.style.display = 'flex';

  // Mark Git Push as completed
  if (goBtn) {
    goBtn.classList.add('completed');
    goBtn.disabled = true;
    goBtn.textContent = '✓ Completed';
  }

  updateStepper(1);
}

// Show step 3 buttons and update stepper
function showStep3() {
  const step3Buttons = document.getElementById('step3Buttons');
  if (step3Buttons) step3Buttons.style.display = 'flex';

  // Mark Invite Bot as completed
  const inviteBotBtn = document.getElementById('inviteBotBtn');
  if (inviteBotBtn) {
    inviteBotBtn.classList.add('completed');
    inviteBotBtn.disabled = true;
    inviteBotBtn.textContent = '✓ Completed';
  }

  updateStepper(2);
}

function buildGitPushLogLines(data) {
  const result = [];
  if (data.repo) result.push('Repo: ' + data.repo);
  if (data.branch) result.push('Branch: ' + data.branch);
  if (data.tag) result.push('Tag: ' + data.tag);
  if (data.remote_links && data.remote_links.tag) {
    result.push('\nOpen tag in browser: ' + data.remote_links.tag);
  }
  if (data.verify) {
    result.push('\nTag verification:', data.verify);

  }
  return result;
}

function handleGitPushSuccess(data) {
  const repo = (data && data.repo) ? String(data.repo) : '';
  const branch = (data && data.branch) ? String(data.branch) : '';
  const tag = (data && data.tag) ? String(data.tag) : '';
  if (nextTagInput && tag) nextTagInput.value = tag;

  const tagLink = (data && data.remote_links && data.remote_links.tag) ? String(data.remote_links.tag) : '';

  const html = ''
        + '<div class="certificate-box" style="background:#e6f4ea;border:1px solid #b7dfc6;border-radius:12px;padding:14px;color:#1e7e34;font-weight:600;">'
        + '<div style="font-weight:800;margin-bottom:8px;">Git push completed successfully.</div>'
        + '<div><strong>Repo:</strong> <span class="mono">' + escapeHtml(repo) + '</span></div>'
        + '<div><strong>Branch:</strong> <span class="mono">' + escapeHtml(branch) + '</span></div>'
        + (tag ? ('<div><strong>Signed tag:</strong> <span class="mono">' + escapeHtml(tag) + '</span>'
          + (tagLink ? (' <span style="margin-left:8px"><a href="' + escapeHtml(tagLink) + '" target="_blank" rel="noopener">Open tag</a></span>') : '')
          + '</div>') : '')
        + '</div>';

  if (statusEl) statusEl.innerHTML = html;
  showStep2();
}

function handleGitPushError(data) {
  const msg = (data && data.error) ? String(data.error) : 'Git push failed';
  if (statusEl) {
    statusEl.innerHTML = '<div class="alert-danger"><strong>' + escapeHtml(msg) + '</strong></div>';
  }
  const details = ((data && data.hint) ? String(data.hint) + '\n\n' : '') + ((data && data.details) ? String(data.details) : '');
  resetLog();
  appendLog(details || JSON.stringify(data, null, 2));
}

async function doGitPush() {
  const repo = document.getElementById('repo').value.trim();
  const branch = (document.getElementById('branch').value || 'main').trim() || 'main';
  const message = (document.getElementById('message').value || '').trim();
  if (!message) {
    setStatus('warn', 'Commit message/comment is required.');
    return;
  }
  const pat = document.getElementById('pat').value.trim();
  const btn = goBtn;

  if (!repo) {
    setStatus('warn', 'Repository URL is required.');
    return;
  }

  btn.disabled = true;
  btn.textContent = 'Pushing...';
  setStatus('ok', 'Working...');
  resetLog();

  try {
    const res = await fetch('/gitpush', {
      method: 'POST',
      headers: { 'X-CSRFToken': getCsrfTokenFromMeta(), 'Content-Type': 'application/json' },
      body: JSON.stringify({ repo, branch, message, pat })
    });

    const data = await res.json();
    if (res.ok && data.ok) {
      handleGitPushSuccess(data);
    } else {
      handleGitPushError(data);
    }
  } catch (err) {
    setStatus('warn', '✖ Request failed.');
    appendLog(String(err));
  } finally {
    btn.disabled = false;
    btn.textContent = goBtnOriginalText;
  }
}

if (form) {
  form.addEventListener('submit', function (e) {
    e.preventDefault();
    doGitPush();
  });
}


const nextTagInput = document.getElementById('nextTag');

const patInput = document.getElementById('pat');
const repoInput = document.getElementById('repo');
const nextTagMsg = document.getElementById('nextTagMsg');
let _tagTimer = null;

function showEnterPatHint() {
  if (nextTagInput) nextTagInput.value = '';
  if (nextTagMsg) {
    nextTagMsg.innerHTML =
          '<div class="certificate-box" style="background:#f8fafc;border:1px solid #d0d8e8;border-radius:12px;padding:14px;">'
          + 'Enter PAT. After that, the wizard will automatically check the latest tag '
          + '(defaults to <span class="mono">V1.0.0</span> if none).'
          + '</div>';
  }
}

async function fetchNextTag() {
  if (!nextTagInput) return;
  const repo = (repoInput && repoInput.value) ? repoInput.value.trim() : '';
  const pat = (patInput && patInput.value) ? patInput.value.trim() : '';

  if (!repo) {
    nextTagInput.value = '';
    if (nextTagMsg) {
      nextTagMsg.innerHTML = 'Enter a repository URL first. Then enter PAT to fetch the latest tag.';
    }
    return;
  }

  if (!pat) {
    showEnterPatHint();
    return;
  }

  nextTagInput.value = '...';
  if (nextTagMsg) nextTagMsg.innerHTML = '<div class="certificate-box" style="background:#f8fafc;border:1px solid #d0d8e8;border-radius:12px;padding:14px;">Checking latest tag...</div>';

  try {
    const res = await fetch('/api/git/next-tag', {
      method: 'POST',
      headers: {
        'X-CSRFToken': getCsrfTokenFromMeta(),
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ repo: repo, pat: pat })
    });
    const data = await res.json();
    if (res.ok && data && data.ok) {
      const latest = String(data.latest_tag || '').trim();
      const next = String(data.next_tag || data.tag || '').trim();
      nextTagInput.value = next;

      if (nextTagMsg) {
        if (latest) {
          nextTagMsg.innerHTML =
                '<div class="certificate-box" style="background:#e6f4ea;border:1px solid #b7dfc6;border-radius:12px;padding:14px;color:#1e7e34;font-weight:600;">'
                + '<div><strong>Latest tag:</strong> <span class="mono">' + escapeHtml(latest) + '</span></div>'
                + '<div style="margin-top:6px;"><strong>Next tag:</strong> <span class="mono">' + escapeHtml(next) + '</span></div>'
                + '</div>';
        } else {
          nextTagMsg.innerHTML =
                '<div class="certificate-box" style="background:#e6f4ea;border:1px solid #b7dfc6;border-radius:12px;padding:14px;color:#1e7e34;font-weight:600;">'
                + '<div>No existing tags found.</div>'
                + '<div style="margin-top:6px;"><strong>Next tag:</strong> <span class="mono">' + escapeHtml(next) + '</span></div>'
                + '</div>';
        }
      }
    } else {
      nextTagInput.value = '';
      if (nextTagMsg) {
        nextTagMsg.innerHTML =
              '<div class="certificate-box" style="background:#fdecea;border:1px solid #f5c6cb;border-radius:12px;padding:14px;color:#a71d2a;font-weight:600;">'
              + 'Unable to fetch tags now. You can still proceed (default <span class="mono">V1.0.0</span> if none).'
              + '</div>';
      }
    }
  } catch (e) {
    nextTagInput.value = '';
    if (nextTagMsg) {
      nextTagMsg.innerHTML =
            '<div class="certificate-box" style="background:#fdecea;border:1px solid #f5c6cb;border-radius:12px;padding:14px;color:#a71d2a;font-weight:600;">'
            + 'Tag fetch failed. You can still proceed.'
            + '</div>';
    }
  }
}

function scheduleFetchNextTag() {
  if (_tagTimer) clearTimeout(_tagTimer);
  _tagTimer = setTimeout(fetchNextTag, 450);
}

// Auto-fetch when PAT is entered (debounced)
if (patInput) {
  patInput.addEventListener('input', () => {
    const pat = (patInput.value || '').trim();
    if (!pat) {
      if (_tagTimer) clearTimeout(_tagTimer);
      showEnterPatHint();
      return;
    }
    scheduleFetchNextTag();
  });
  patInput.addEventListener('blur', () => {
    const pat = (patInput.value || '').trim();
    if (!pat) {
      showEnterPatHint();
      return;
    }
    fetchNextTag();
  });
}

// Persist branch + message for Back/Next navigation
const branchInput = document.getElementById('branch');
if (branchInput) branchInput.addEventListener('input', () => {
  try { sessionStorage.setItem('gitpush_branch', branchInput.value || ''); } catch (e) { console.error(e); }
});
const messageInput = document.getElementById('message');
if (messageInput) messageInput.addEventListener('input', () => {
  try { sessionStorage.setItem('gitpush_message', messageInput.value || ''); } catch (e) { console.error(e); }
});

// Restore saved values and fetch tag if PAT exists
document.addEventListener('DOMContentLoaded', () => {
  try {
    const sb = sessionStorage.getItem('gitpush_branch') || '';
    const sm = sessionStorage.getItem('gitpush_message') || '';
    if (branchInput && sb && !branchInput.value) branchInput.value = sb;
    if (messageInput && sm && !messageInput.value) messageInput.value = sm;
  } catch (e) { console.error(e); }


  if (patInput && (patInput.value || '').trim()) {
    fetchNextTag();
  } else {
    showEnterPatHint();
  }
});

// Back → previous page
const backBtn = document.getElementById('backBtn');
if (backBtn) {
  backBtn.addEventListener('click', function (e) {
    e.preventDefault();
    globalThis.location.href = '/wizard?start_step=4';
  });
}

function submitLogDownload(url) {
  try {
    let iframe = document.getElementById('logDownloadFrame');
    if (!iframe) {
      iframe = document.createElement('iframe');
      iframe.id = 'logDownloadFrame';
      iframe.name = 'logDownloadFrame';
      iframe.style.display = 'none';
      document.body.appendChild(iframe);
    }

    const form = document.createElement('form');
    form.method = 'POST';
    form.action = url;
    form.target = 'logDownloadFrame';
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

// Next → onboarding/participation request email page
const nextBtn = document.getElementById('nextBtn');
if (nextBtn) {
  nextBtn.addEventListener('click', function (e) {
    e.preventDefault();

    // Mark final step as completed
    updateStepper(3);

    // Trigger log download from the same user gesture.
    // This is more reliable than trying to auto-download after navigation,
    // which Chromium/Electron may block as a non-user-initiated download.
    try {
      submitLogDownload('/api/command-log/download?format=pretty&n=500&t=' + encodeURIComponent(new Date().toISOString().replace(/[:.]/g, '-')));
    } catch (e) { console.error(e); }

    // Keep a one-time fallback flag for the next page in case the download
    // is delayed or blocked by timing on some systems.
    try {
      sessionStorage.setItem('auto_download_logs_on_onboarding', '1');
    } catch (e) { console.error(e); }

    // Navigate shortly after the POST download is dispatched.
    setTimeout(function () {
      globalThis.location.href = '/onboarding-request';
    }, 250);
  });
}

// --- Invite tng-bot modal + API calls ---
const inviteBotBtn = document.getElementById('inviteBotBtn');
const botModal = document.getElementById('botModal');
const botModalBox = document.getElementById('botModalBox');
const botModalHeader = document.getElementById('botModalHeader');
const botUserInput = document.getElementById('botUserInput');
const botModalError = document.getElementById('botModalError');
const botModalClose = document.getElementById('botModalClose');
const botInviteConfirm = document.getElementById('botInviteConfirm');
const botStatusBtn = document.getElementById('botStatusBtn');

// helper: reset / enable Send invite button state
function resetSendInviteState() {
  if (!botInviteConfirm) return;
  botInviteConfirm.disabled = true;
  botInviteConfirm.classList.remove('blinking');
}

function enableSendInviteWithBlink() {
  if (!botInviteConfirm) return;
  botInviteConfirm.disabled = false;
  botInviteConfirm.classList.add('blinking');
}

// ensure initial disabled state
resetSendInviteState();

// Open modal centered and reset drag position
function openBotModal() {
  if (!botModal || !botModalBox) return;
  botModal.style.display = 'flex';
  botModalError.textContent = '';
  resetSendInviteState(); // user must always click Check status first

  // Reset to centered position
  botModalBox.style.left = '50%';
  botModalBox.style.top = '50%';
  botModalBox.style.transform = 'translate(-50%, -50%)';

  if (botUserInput) {
    if (!botUserInput.value) {
      botUserInput.value = 'tng-bot-dev';
    }
    botUserInput.focus();
  }
}

function closeBotModal() {
  if (!botModal) return;
  botModal.style.display = 'none';
}

async function callBotEndpoint(path) {
  const repo = document.getElementById('repo').value.trim();
  const pat = document.getElementById('pat').value.trim();
  const bot = botUserInput.value.trim();

  if (!repo || !pat || !bot) {
    botModalError.textContent = 'Repository, PAT and bot username are required.';
    return null;
  }

  setStatus('ok', 'Contacting GitHub for ' + bot + ' ...');
  resetLog();

  const res = await fetch(path, {
    method: 'POST',
    headers: { 'X-CSRFToken': getCsrfTokenFromMeta(), 'Content-Type': 'application/json' },
    body: JSON.stringify({ repo, pat, bot })
  });

  const data = await res.json();
  const ok = res.ok && data.ok;

  if (!ok) {
    setStatus('warn', '✖ ' + (data.error || 'GitHub API call failed'));
  }

  return data;
}

// Build invite success message (refactor for lower complexity)
function buildInviteSuccessMessage(bot, statusCode) {
  if (statusCode === 201) {
    return '✔ Invitation created for ' + bot + ' (pending acceptance).';
  }
  if (statusCode === 204) {
    return '✔ ' + bot + ' is already a collaborator on this repository.';
  }
  return '✔ Invite request sent to ' + bot + '.';
}

function handleInviteResponse(data, originalText) {
  if (!botInviteConfirm) return;

  const bot = data.bot || (botUserInput ? botUserInput.value.trim() : '');
  const statusCode = data.status_code;

  if (data.ok) {
    // Keep success short & user-friendly
    let msg;
    if (statusCode === 204) {
      msg = '✔ ' + bot + ' is an active collaborator on this repository.';
    } else if (statusCode === 201) {
      msg = '✔ Invitation sent to ' + bot + '. (Pending acceptance)';
    } else {
      msg = '✔ Invite request sent to ' + bot + '.';
    }

    setStatus('ok', msg);

    resetSendInviteState();
    botInviteConfirm.textContent = originalText;
    closeBotModal();
    showStep3();
  } else {
    // error on invite – show helpful summary (no raw JSON dump)
    const err = data.error || 'Invite failed';
    setStatus('warn', err);
    botInviteConfirm.disabled = false;
    botInviteConfirm.textContent = originalText;
    botInviteConfirm.classList.add('blinking');
  }
}

if (inviteBotBtn && botModal) {
  inviteBotBtn.addEventListener('click', function (e) {
    e.preventDefault();
    openBotModal();
  });
}

if (botModalClose) {
  botModalClose.addEventListener('click', function (e) {
    e.preventDefault();
    closeBotModal();
  });
}

// Close when clicking outside the box
if (botModal) {
  botModal.addEventListener('click', function (e) {
    if (e.target === botModal) {
      closeBotModal();
    }
  });
}

if (botInviteConfirm) {
  botInviteConfirm.addEventListener('click', async function (e) {
    e.preventDefault();
    // if still disabled, ignore (user must click Check status)
    if (botInviteConfirm.disabled) {
      return;
    }

    const originalText = botInviteConfirm.textContent;
    botInviteConfirm.disabled = true;
    botInviteConfirm.classList.remove('blinking');
    botInviteConfirm.textContent = 'Sending...';

    const data = await callBotEndpoint('/invite-tng-bot');
    if (!data) {
      // validation failure, restore button so user can fix inputs
      botInviteConfirm.disabled = false;
      botInviteConfirm.textContent = originalText;
      return;
    }

    handleInviteResponse(data, originalText);
  });
}

if (botStatusBtn) {
  botStatusBtn.addEventListener('click', async function (e) {
    e.preventDefault();
    const data = await callBotEndpoint('/invite-tng-bot/status');
    if (!data) {
      return;
    }

    const bot = data.bot || (botUserInput ? botUserInput.value.trim() : '');
    const state = data.state || 'unknown';
    const isOk = !!data.ok;
    let msg;

    if (isOk && state === 'active') {
      msg = '✔ ' + bot + ' is an active collaborator on this repository.';
      setStatus('ok', msg);
      resetSendInviteState();
      closeBotModal();
      showStep3();
    } else if (isOk && state === 'pending') {
      msg = 'ℹ Invitation to ' + bot + ' is pending acceptance.';
      setStatus('ok', msg);
      resetSendInviteState();
      closeBotModal();
      showStep3(); // allow proceed
    } else if (isOk && state === 'none') {
      // none = not invited yet OR previous invitation expired → same next action
      msg = 'No active invitation found for ' + bot + ' (may have expired). Please send an invite.';
      setStatus('warn', msg);
      enableSendInviteWithBlink();
    } else {
      msg = 'Unable to determine invitation state for ' + bot + '. You can still send an invite.';
      setStatus('warn', msg);
      enableSendInviteWithBlink();
    }
  });
}

// --- Make bot modal draggable (header as handle) ---
(function setupBotModalDragging() {
  if (!botModalBox || !botModalHeader) return;

  let isDragging = false;
  let startX = 0, startY = 0;
  let startLeft = 0, startTop = 0;

  botModalHeader.addEventListener('mousedown', function (e) {
    e.preventDefault();
    isDragging = true;
    startX = e.clientX;
    startY = e.clientY;

    const rect = botModalBox.getBoundingClientRect();
    startLeft = rect.left;
    startTop = rect.top;

    // Switch to absolute pixels and remove centering transform
    botModalBox.style.transform = 'none';
    botModalBox.style.left = startLeft + 'px';
    botModalBox.style.top = startTop + 'px';

    document.addEventListener('mousemove', onMouseMove);
    document.addEventListener('mouseup', onMouseUp);
  });

  function onMouseMove(e) {
    if (!isDragging) return;
    e.preventDefault();
    const dx = e.clientX - startX;
    const dy = e.clientY - startY;
    const newLeft = startLeft + dx;
    const newTop = startTop + dy;

    botModalBox.style.left = newLeft + 'px';
    botModalBox.style.top = newTop + 'px';
  }

  function onMouseUp(e) {
    if (!isDragging) return;
    isDragging = false;
    document.removeEventListener('mousemove', onMouseMove);
    document.removeEventListener('mouseup', onMouseUp);
  }
})();


function getCsrfTokenFromMeta() {
  var meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute('content') : '';
}
