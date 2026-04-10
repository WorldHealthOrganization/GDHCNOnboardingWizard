localStorage.setItem('gpgPath', 'existing');

async function postJSON(url, payload) {
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': document.querySelector('meta[name=csrf-token]')?.content || ''
    },
    body: JSON.stringify(payload || {})
  });
  if (!res.ok) {
    throw new Error(await res.text() || ('HTTP ' + res.status));
  }
  return res.json();
}



function toggleParseBtn() {
  const btn = document.getElementById('parseBtn');
  const file = document.getElementById('gpgFile')?.files?.[0];
  const txt = (document.getElementById('gpgPaste')?.value || '').trim();
  const ok = Boolean(file) || txt.length > 30;
  if (btn) btn.disabled = !ok;
}

document.getElementById('gpgFile')?.addEventListener('change', toggleParseBtn);
document.getElementById('gpgPaste')?.addEventListener('input', toggleParseBtn);
toggleParseBtn();

document.getElementById('parseBtn').addEventListener('click', async () => {
  try {
    const file = document.getElementById('gpgFile').files[0];
    let text = document.getElementById('gpgPaste').value.trim();
    if (!text && file) {
      text = await file.text();
    }
    if (!text) {
      alert('Please upload or paste an armored key');
      return;
    }
    await postJSON('/gpg/parse', { armored: text });
    location.href = '/gpg/output';
  } catch (e) {
    alert('Parse failed: ' + e.message);
  }
});


// Initialize stepper progress
document.addEventListener('DOMContentLoaded', function () {
  const progressBar = document.getElementById('stepProgress');
  if (progressBar) {
    setTimeout(() => {
      progressBar.style.width = '33.33333333333333%';
    }, 100);
  }
});


function getCsrfTokenFromMeta() {
  var meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute('content') : '';
}
