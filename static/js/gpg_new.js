localStorage.setItem('gpgPath', 'new');

function encodeSecretHeader(value) {
  const text = String(value || '');
  if (!text) return '';
  try {
    return globalThis.btoa(unescape(encodeURIComponent(text)));
  } catch (_) {
    return '';
  }
}

async function postJSON(url, payload) {
  const headers = {
    'Content-Type': 'application/json',
    'X-CSRF-Token': document.querySelector('meta[name=csrf-token]')?.content || ''
  };
  if (payload && payload.passphrase) {
    headers['X-GPG-Passphrase'] = encodeSecretHeader(payload.passphrase);
    delete payload.passphrase;
  }
  const res = await fetch(url, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload || {})
  });
  if (!res.ok) {
    throw new Error(await res.text() || ('HTTP ' + res.status));
  }
  return res.json();
}

const algoSel = document.getElementById('algo');
const genBtn = document.getElementById('genBtn');

algoSel.addEventListener('change', () => {
  genBtn.disabled = (algoSel.value === 'card_existing');
  if (algoSel.value === 'card_existing') {
    alert('Existing key from card is not supported in this flow. Use the Existing Key flow instead.');
  }
});

genBtn.addEventListener('click', async () => {
  try {
    const name = document.getElementById('name').value.trim();
    const email = document.getElementById('email').value.trim();
    const comment = document.getElementById('comment').value.trim();
    const bits = Number.parseInt(document.getElementById('bits').value, 10);
    const expires = Number.parseInt(document.getElementById('expires').value, 10);
    const pass1 = document.getElementById('pass1').value;
    const pass2 = document.getElementById('pass2').value;
    const algo_choice = algoSel.value;

    if (algo_choice === 'card_existing') {
      alert('Use Existing flow for hardware card keys.');
      return;
    }
    if (!name || name.length < 5) {
      alert('Name must be at least 5 characters.');
      return;
    }
    if (!email || !email.includes('@')) {
      alert('Please enter a valid email.');
      return;
    }
    if (pass1 !== pass2) {
      alert('Passphrases do not match.');
      return;
    }

    const payload = {
      name,
      email,
      comment,
      bits,
      expires,
      passphrase: pass1 || '',
      algo_choice
    };

    // Show spinner + disable button while generating
    const originalHtml = genBtn.innerHTML;
    genBtn.disabled = true;
    genBtn.innerHTML = '<span class="spinner" aria-hidden="true"></span><span>Generating...</span>';

    const js = await postJSON('/gpg/generate', payload);
    if (js && js.ok) {
      location.href = '/gpg/output';
    } else {
      alert('Generate failed: ' + (js && js.error ? js.error : 'Unknown error'));
    }

    genBtn.disabled = false;
    genBtn.innerHTML = originalHtml;

  } catch (err) {
    alert('Generate failed: ' + err.message);
    genBtn.disabled = false;
    genBtn.innerHTML = 'Generate';
  }
});


// Initialize stepper progress
document.addEventListener('DOMContentLoaded', function () {
  const progressBar = document.getElementById('stepProgress');
  if (progressBar) {
    setTimeout(() => {
      progressBar.style.width = '25.0%';
    }, 100);
  }
});


function getCsrfTokenFromMeta() {
  var meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute('content') : '';
}
