'use strict';
export const GatewayAuth = (() => {
  let csrf = '',
    current = null,
    resolveReady,
    navigating = false;
  const ready = new Promise(resolve => {
    resolveReady = resolve;
  });
  const $ = id => document.getElementById(id);
  const loginPage = location.pathname === '/login';
  const enrollment = new URLSearchParams(location.search).get('mfa') === 'setup';
  const destination = new URLSearchParams(location.search).get('next') === '/admin' ? '/admin' : '/';
  function go(path) {
    if (!navigating) {
      navigating = true;
      location.replace(path);
    }
  }
  function signIn() {
    document.documentElement.classList.remove('gateway-authenticated');
    go('/login?next=' + encodeURIComponent(location.pathname === '/admin' ? '/admin' : '/'));
  }
  async function json(url, options = {}) {
    let response;
    try {
      response = await fetch(url, { credentials: 'same-origin', cache: 'no-store', ...options });
    } catch {
      throw Error('Cannot reach SSH Gateway. Check your connection and retry.');
    }
    const value = await response.json().catch(() => ({}));
    if (options.signal?.aborted) throw Error('Request timed out');
    if (!response.ok) throw Object.assign(Error(value.error || 'HTTP ' + response.status), { status: response.status });
    return value;
  }
  async function session() {
    const result = await json('/api/auth/session');
    csrf = result.csrf;
    current = result.user;
    return current;
  }
  async function request(url, payload, signal) {
    if (url === '/api/sftp/upload' && payload?.file instanceof globalThis.File) {
      const { file, ...metadata } = payload;
      return json(url, {
        signal,
        method: 'POST',
        headers: {
          'content-type': 'application/octet-stream',
          'x-csrf-token': csrf,
          'x-file-metadata': encodeURIComponent(JSON.stringify({ ...metadata, size: file.size }))
        },
        body: file
      });
    }
    try {
      return await json(url, {
        signal,
        method: payload === undefined ? 'GET' : 'POST',
        headers: payload === undefined ? {} : { 'content-type': 'application/json', 'x-csrf-token': csrf },
        body: payload === undefined ? undefined : JSON.stringify(payload)
      });
    } catch (e) {
      if (e.status === 401 && !loginPage) signIn();
      throw e;
    }
  }
  async function download(metadata, onProgress) {
    const frame = document.createElement('iframe'),
      form = document.createElement('form');
    frame.hidden = true;
    frame.name = 'download-' + metadata.transfer_id;
    form.method = 'post';
    form.action = '/api/sftp/download';
    form.target = frame.name;
    for (const [name, value] of Object.entries({ csrf, metadata: JSON.stringify(metadata) })) {
      const field = document.createElement('input');
      field.type = 'hidden';
      field.name = name;
      field.value = value;
      form.append(field);
    }
    document.body.append(frame, form);
    try {
      form.submit();
      form.remove();
      let missed = 0;
      for (;;) {
        await new Promise(resolve => setTimeout(resolve, 800));
        let result;
        try {
          const { identity_id, session_id, transfer_id } = metadata;
          result = await request('/api/sftp/transfer-status', { identity_id, session_id, transfer_id });
          missed = 0;
          onProgress(result);
        } catch (e) {
          if (e.status === 404 && ++missed < 6) continue;
          throw Error('Check your browser downloads for the transfer outcome.');
        }
        if (result.phase === 'complete') return result;
        if (result.phase === 'failed') throw Error(result.error);
      }
    } finally {
      form.remove();
      frame.remove();
    }
  }
  async function logout() {
    try {
      await request('/api/auth/logout', {});
      csrf = '';
      current = null;
      signIn();
    } catch (e) {
      if (e.status === 401) signIn();
      else alert(e.message);
    }
  }
  async function initWorkspace() {
    try {
      const user = await session();
      if (user.must_change || user.mfa_required) return signIn();
      document.documentElement.classList.add('gateway-authenticated');
      resolveReady(user);
      window.dispatchEvent(new CustomEvent('gateway-authenticated', { detail: user }));
    } catch (e) {
      if (e.status === 401 || e.status === 403) return signIn();
      const status = $('sessionLoading');
      if (status) status.textContent = e.message + ' Refresh to retry.';
    }
  }
  async function initLogin() {
    const login = $('loginForm'),
      change = $('passwordForm'),
      error = $('authError'),
      loading = $('authLoading');
    const start = $('mfaStart'),
      confirm = $('mfaConfirm'),
      recovery = $('mfaRecovery');
    const factor = $('factorDialog'),
      otp = $('loginOtp');
    const showError = msg => {
      const target = factor.open ? $('factorError') : error;
      target.hidden = !msg;
      target.textContent = msg || '';
    };
    function mode(changing, temporary = '') {
      login.hidden = changing;
      change.hidden = !changing;
      start.hidden = true;
      confirm.hidden = true;
      recovery.hidden = true;
      loading.hidden = true;
      $('loginTitle').textContent = changing ? 'Choose a new password' : 'Sign in';
      $('loginSubtitle').textContent = changing
        ? 'Complete your first-time account setup.'
        : 'Connect to your remote systems.';
      if (changing) {
        $('currentPassword').value = temporary;
        $('newPassword').focus();
      } else $('username').focus();
    }
    function setup(user) {
      login.hidden = true;
      change.hidden = true;
      loading.hidden = true;
      $('loginTitle').textContent = 'Authenticator setup';
      $('loginSubtitle').textContent = user.mfa_enabled
        ? 'An authenticator is already configured.'
        : 'Secure your account with a time-based one-time code.';
      $('exitSetup').hidden = !!user.mfa_enabled;
      $('exitSetup').textContent = user.mfa_required ? 'Sign out' : 'Return to my account';
      $('exitSetup').onclick = () => {
        if (user.mfa_required) void logout();
        else go('/#account');
      };
      if (user.mfa_enabled) {
        const link = document.createElement('a');
        link.href = '/';
        link.textContent = 'Return to workspace';
        $('loginSubtitle').after(link);
      } else start.hidden = false;
    }
    function proceed(user, temporary = '') {
      if (user.must_change) mode(true, temporary);
      else if (user.mfa_required || enrollment) setup(user);
      else go(destination);
    }
    async function busy(form, fn) {
      const submit = form.querySelector('button[type=submit]');
      if (submit.disabled) return;
      submit.disabled = true;
      showError('');
      try {
        await fn();
      } catch (e) {
        showError(e.message);
      } finally {
        submit.disabled = false;
      }
    }
    function setFactor(useRecovery) {
      otp.value = '';
      otp.inputMode = useRecovery ? 'text' : 'numeric';
      otp.maxLength = useRecovery ? 32 : 6;
      otp.pattern = useRecovery ? '[a-fA-F0-9]{32}' : '[0-9]{6}';
      $('factorLabel').textContent = useRecovery ? 'Recovery code' : 'Authenticator code';
      $('factorHint').textContent = useRecovery
        ? 'Enter one unused 32-character recovery code.'
        : 'Enter the six-digit code from your authenticator app.';
      $('switchFactor').textContent = useRecovery ? 'Use authenticator app' : 'Use a recovery code';
      showError('');
      otp.focus();
    }
    $('switchFactor').onclick = () => setFactor(otp.maxLength === 6);
    $('cancelFactor').onclick = () => factor.close();
    factor.oncancel = e => {
      if ($('cancelFactor').disabled) e.preventDefault();
    };
    factor.onclose = () => {
      otp.value = '';
      $('loginPassword').value = '';
      if (!navigating && !login.hidden) $('loginPassword').focus();
    };
    const check = $('sessionCheck');
    let accepted = null;
    async function resumeSession() {
      $('restartLogin').disabled = true;
      try {
        const result = await json('/api/auth/session', { signal: AbortSignal.timeout(15000) });
        if (!accepted?.csrf || result.csrf !== accepted.csrf || result.user?.id !== accepted.id) {
          throw Object.assign(Error('Session changed'), { status: 401 });
        }
        csrf = result.csrf;
        current = result.user;
        accepted = null;
        check.hidden = true;
        proceed(current);
      } catch (e) {
        const missing = e.status === 401 || e.status === 403;
        if (missing) accepted = null;
        $('retrySession').hidden = missing;
        $('loginSubtitle').textContent = missing
          ? 'The sign-in session is missing or has changed. Start over to sign in.'
          : 'Your code was accepted. Retry the session check without entering another code.';
        check.hidden = false;
        $('restartLogin').disabled = false;
        (missing ? $('restartLogin') : $('retrySession')).focus();
      }
    }
    check.onsubmit = e => {
      e.preventDefault();
      if (accepted) void busy(check, resumeSession);
    };
    $('restartLogin').onclick = () => {
      accepted = null;
      check.hidden = true;
      mode(false);
    };
    async function authenticate(second) {
      const temporary = $('loginPassword').value;
      const payload = { username: $('username').value, password: temporary };
      if (second) payload.otp = otp.value.trim();
      else payload.prompt_mfa = true;
      const result = await json('/api/auth/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload)
      });
      if (!second && result.factor_required) {
        factor.showModal();
        setFactor(false);
        return;
      }
      if (second) {
        accepted = { csrf: result.csrf, id: result.user?.id };
        otp.value = '';
        $('loginPassword').value = '';
        factor.close();
        login.hidden = true;
        $('loginTitle').textContent = 'Checking session';
        $('loginSubtitle').textContent = 'Your code was accepted.';
        await resumeSession();
        return;
      }
      csrf = result.csrf;
      let user;
      try {
        user = await session();
      } catch (e) {
        if (e.status === 401) throw Error('Session cookie was not retained. Check HTTPS and WEB_SECURE_COOKIE.');
        throw e;
      }
      $('loginPassword').value = '';
      otp.value = '';
      proceed(user, temporary);
    }
    login.onsubmit = e => {
      e.preventDefault();
      void busy(login, () => authenticate(false));
    };
    $('factorForm').onsubmit = e => {
      e.preventDefault();
      void busy($('factorForm'), async () => {
        $('cancelFactor').disabled = $('switchFactor').disabled = true;
        try {
          await authenticate(true);
        } finally {
          $('cancelFactor').disabled = $('switchFactor').disabled = false;
          otp.value = '';
          if (factor.open) otp.focus();
        }
      });
    };
    change.addEventListener('submit', e => {
      e.preventDefault();
      void busy(change, async () => {
        const password = $('newPassword').value;
        if (password !== $('confirmPassword').value) throw Error('New passwords do not match.');
        if (password.length < 12) throw Error('Use at least 12 characters.');
        if (password === $('currentPassword').value) throw Error('Choose a different password.');
        try {
          await request('/api/auth/password', { current_password: $('currentPassword').value, new_password: password });
        } catch (e) {
          try {
            const user = await session();
            if (!user.must_change) {
              proceed(user);
              return;
            }
          } catch {}
          throw e;
        }
        change.reset();
        proceed(await session());
      });
    });
    $('cancelPassword').addEventListener('click', async () => {
      try {
        await request('/api/auth/logout', {});
        csrf = '';
        current = null;
        change.reset();
        mode(false);
      } catch (e) {
        if (e.status === 401) {
          mode(false);
          return;
        }
        showError(e.message);
      }
    });
    const canvas = $('setupQr');
    async function drawQr(secret) {
      const { qrcode } = await import('/vendor/qrcode.mjs');
      const issuer = encodeURIComponent('SSH Gateway ' + location.hostname);
      const account = encodeURIComponent(current.username.replaceAll(':', '-'));
      const qr = qrcode(0, 'M');
      qr.addData(
        'otpauth://totp/' +
          issuer +
          ':' +
          account +
          '?secret=' +
          secret +
          '&issuer=' +
          issuer +
          '&algorithm=SHA1&digits=6&period=30'
      );
      qr.make();
      const n = qr.getModuleCount(),
        scale = Math.max(1, Math.floor(252 / (n + 8)));
      canvas.width = canvas.height = (n + 8) * scale;
      const ctx = canvas.getContext('2d');
      ctx.fillStyle = '#fff';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.fillStyle = '#000';
      for (let y = 0; y < n; y++)
        for (let x = 0; x < n; x++) if (qr.isDark(y, x)) ctx.fillRect((x + 4) * scale, (y + 4) * scale, scale, scale);
      canvas.hidden = false;
    }
    start.onsubmit = e => {
      e.preventDefault();
      void busy(start, async () => {
        const result = await request('/api/auth/mfa/start', { password: $('mfaPassword').value });
        start.reset();
        $('mfaSecret').value = result.secret;
        try {
          await drawQr(result.secret);
          $('loginSubtitle').textContent = 'Scan with your authenticator app, then verify within 5 minutes.';
        } catch {
          $('manualSetup').open = true;
          $('loginSubtitle').textContent = 'Add the key manually and verify within 5 minutes.';
        }
        start.hidden = true;
        confirm.hidden = false;
        $('mfaOtp').focus();
      });
    };
    function clearSetup() {
      confirm.reset();
      $('mfaSecret').value = '';
      canvas.width = 0;
      canvas.hidden = true;
    }
    function restartSetup() {
      clearSetup();
      $('manualSetup').open = false;
      confirm.hidden = true;
      setup(current);
      $('mfaPassword').focus();
    }
    $('restartSetup').onclick = () => {
      showError('');
      restartSetup();
    };
    const codes = $('mfaCodes');
    const textCodes = () => Array.from(codes.children, item => item.textContent).join('\n');
    $('copyCodes').onclick = async () => {
      try {
        await navigator.clipboard.writeText(textCodes());
        $('codeStatus').textContent = 'Copied. Clear your clipboard after saving.';
      } catch {
        $('codeStatus').textContent = 'Clipboard unavailable. Select the codes or download a copy.';
      }
    };
    $('saveCodes').onclick = () => {
      const link = document.createElement('a');
      link.href = URL.createObjectURL(new Blob([textCodes() + '\n'], { type: 'text/plain' }));
      link.download = 'ssh-gateway-recovery.txt';
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
      $('codeStatus').textContent = 'Move the plain text file to secure storage.';
    };
    confirm.onsubmit = e => {
      e.preventDefault();
      void busy(confirm, async () => {
        let result;
        $('restartSetup').disabled = true;
        try {
          result = await request('/api/auth/mfa/confirm', { otp: $('mfaOtp').value });
        } catch (err) {
          if (err.status === 409) restartSetup();
          throw err;
        } finally {
          $('restartSetup').disabled = false;
        }
        clearSetup();
        confirm.hidden = true;
        $('exitSetup').hidden = true;
        $('loginTitle').textContent = 'Save your recovery codes';
        $('loginSubtitle').textContent =
          'Each code works once. Store them in a password manager before leaving this page.';
        for (const code of result.recovery_codes) {
          const item = document.createElement('li');
          item.textContent = code;
          codes.append(item);
        }
        recovery.hidden = false;
        $('copyCodes').focus();
      });
    };
    window.addEventListener('pagehide', () => {
      clearSetup();
      codes.replaceChildren();
      login.reset();
      change.reset();
      start.reset();
      otp.value = '';
    });
    window.addEventListener('pageshow', event => {
      if (event.persisted) location.reload();
    });
    try {
      const user = await session();
      proceed(user);
    } catch (e) {
      mode(false);
      if (e.status !== 401) showError(e.message);
    }
  }
  function init() {
    if (loginPage) void initLogin();
    else void initWorkspace();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init, { once: true });
  else init();
  return { request, download, ready, logout, user: () => current, show: signIn };
})();
