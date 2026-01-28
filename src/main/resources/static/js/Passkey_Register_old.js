/**
 * WebAuthn (Passkeys) end-to-end driver with step-wise alerts & cancel checkpoints.
 * Origin: window.location.origin (http/https localhost auto)
 * Endpoints:
 *   GET  /api/csrf-token
 *   GET  /api/webauthn/register/options
 *   POST /api/webauthn/register/finish
 *   GET  /api/webauthn/login/options
 *   POST /api/webauthn/login/finish
 *
 * Exposed to window:
 *   - registerPasskey(label?: string)
 *   - loginPasskey()
 *   - setQrVisible(visible: boolean), setQrImage(qrValue: string|dataURL), waitForQrDecode(timeoutMS?: number)
 *
 * Includes:
 *   - Robust Base64URL + ArrayBuffer helpers
 *   - Native PublicKeyCredential JSON helpers with fallback normalizers
 *   - CSRF header (X-CSRF-TOKEN) for POSTs
 *   - Step-by-step alert/confirm messages with cancel support
 *   - Button wiring for #btn-register-passkey, #btn-login-passkey, #btn-clear-log
 */

(function () {
  // Configuration
  const ORIGIN = window.location.origin; // auto: http://localhost:8080 or https://yourhost
  const PATHS = {
    csrfToken: '/api/csrf-token',
    regOptions: '/api/webauthn/register/options',
    regFinish: '/api/webauthn/register/finish',
    loginOptions: '/api/webauthn/login/options',
    loginFinish: '/api/webauthn/login/finish'
  };

  // Logging helpers
  const log = (...a) => console.log('[WebAuthn]', ...a);
  const warn = (...a) => console.warn('[WebAuthn]', ...a);
  const err = (...a) => console.error('[WebAuthn]', ...a);

  function stamp(label) {
    const t = performance.now();
    log(`${label} at ${t.toFixed(2)} ms`);
  }

  // Minimal UI feedback
  function showInfo(message) {
    alert(message);
  }
  async function askConfirm(message) {
    return confirm(message); // true to proceed, false to cancel
  }
  function toast(message) {
    const boxId = 'alerts';
    let box = document.getElementById(boxId);
    if (!box) {
      box = document.createElement('div');
      box.id = boxId;
      box.style.cssText =
        'position:fixed;right:16px;bottom:16px;max-width:380px;' +
        'background:orange;padding:10px 12px;border-radius:8px;' +
        'box-shadow:2px 16px 8px rgba(0,0,0,.25);font:14px/1.3 system-ui;z-index:9999;';
      document.body.appendChild(box);
    }
    const item = document.createElement('div');
    item.textContent = message;
    item.style.marginTop = '8px';
    box.appendChild(item);
    setTimeout(() => item.remove(), 5000);
  }

  // Optional logs element support
  function appendLogLine(text) {
    const logs = document.getElementById('logs');
    if (logs) {
      const line = document.createElement('div');
      line.textContent = text;
      logs.appendChild(line);
    }
  }

  // Snapshot helper (for debugging typed options, buffers)
  function snapshotBuffers(obj) {
    try {
      return JSON.parse(JSON.stringify(obj, (k, v) =>
        (v instanceof ArrayBuffer) ? { arrayBuffer: v.byteLength } :
        (ArrayBuffer.isView(v)) ? { view: v.constructor.name, byteLength: v.byteLength } :
        v
      ));
    } catch {
      return obj;
    }
  }

  // Base64URL and ArrayBuffer helpers
  function bufToB64Url(buf) {
    const bin = String.fromCharCode(...new Uint8Array(buf));
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function b64ToUint8Array(b64) {
    const pad = '='.repeat((4 - (b64.length % 4)) % 4);
    const s = (b64 + pad).replace(/-/g, '+').replace(/_/g, '/');
    const raw = atob(s);
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
  }
  function b64UrlToBuf(b64url) {
    const pad = '='.repeat((4 - (b64url.length % 4)) % 4);
    const b64 = (b64url + pad).replace(/-/g, '+').replace(/_/g, '/');
    const raw = atob(b64);
    const arr = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) arr[i] = raw.charCodeAt(i);
    return arr.buffer;
  }
  function toArrayBuffer(value, fieldName = 'unknown') {
    if (value == null) throw new Error(`${fieldName} is null/undefined`);
    if (value instanceof ArrayBuffer) return value;
    if (ArrayBuffer.isView(value)) return value.buffer;
    if (Array.isArray(value)) return new Uint8Array(value).buffer;
    if (typeof value === 'object') {
      if (typeof value.base64 === 'string') return b64UrlToBuf(value.base64);
      if (typeof value.bytes === 'string') return b64UrlToBuf(value.bytes);
      if (Array.isArray(value.data)) return new Uint8Array(value.data).buffer;
      if (typeof value.value === 'string') {
        // Assume base64url for server-provided envelope values
        return b64UrlToBuf(value.value);
      }
      // heuristic fallback
      try { return b64UrlToBuf(JSON.stringify(value)); } catch {}
    }
    if (typeof value === 'string') {
      // Accept base64url strings directly
      return b64UrlToBuf(value);
    }
    throw new Error(`${fieldName} has unsupported shape: ${JSON.stringify(value)}`);
  }

  // Duration helpers
  function isoDurationToMs(iso) {
    if (typeof iso !== 'string') return typeof iso === 'number' ? iso : 300000;
    const m = String(iso).match(/^PT(?:(\d+)M)?(?:(\d+)S)?$/);
    if (!m) return 300000; // default 5 minutes
    const minutes = Number(m[1] || 0);
    const seconds = Number(m[2] || 0);
    return (minutes * 60 + seconds) * 1000;
  }

  // Native JSON helpers with fallback
  const hasNativeJson = (
    window.PublicKeyCredential &&
    PublicKeyCredential.parseCreationOptionsFromJSON &&
    PublicKeyCredential.parseRequestOptionsFromJSON &&
    PublicKeyCredential.prototype &&
    PublicKeyCredential.prototype.toJSON
  );

  // Normalizers: server options → navigator.* options (Registration)
  function normalizeCreationOptions(raw) {
    const out = {};
    out.challenge = toArrayBuffer(raw.challenge, 'challenge');

    // RP & User
    out.rp = {
      id: raw.rp?.id ?? 'localhost',
      name: raw.rp?.name ?? 'ESFB Bank POC'
    };
    if (!raw.user) throw new Error('user missing in creation options');
    out.user = {
      id: toArrayBuffer(raw.user.id, 'user.id'),
      name: raw.user.username ?? raw.user.name ?? raw.user.displayName ?? raw.user.name ?? 'user',
      displayName: raw.user.displayName ?? raw.user.name ?? raw.user.username ?? raw.user.name ?? 'User'
    };

    // Params (ensure type & add common algs)
    const params = (raw.pubKeyCredParams ?? []).map(p => ({
      type: 'public-key',
      alg: (p?.alg == null) ? -7 : (typeof p.alg === 'object' ? p.alg.value : p.alg) // ES256 (-7)
    }));
    const have = new Set(params.map(p => p.alg));
    if (!have.has(-7)) params.push({ type: 'public-key', alg: -7 });   // ES256
    if (!have.has(-8)) params.push({ type: 'public-key', alg: -8 });   // EdDSA
    if (!have.has(-257)) params.push({ type: 'public-key', alg: -257 });// RS256
    out.pubKeyCredParams = params;

    const sel = raw.authenticatorSelection ?? {};
    out.authenticatorSelection = {
      authenticatorAttachment: sel.authenticatorAttachment ?? undefined,
      residentKey: typeof sel.residentKey === 'object' ? sel.residentKey.value : (sel.residentKey ?? 'preferred'),
      requireResidentKey: sel.requireResidentKey ?? false,
      userVerification: typeof sel.userVerification === 'object'
        ? sel.userVerification.value
        : (sel.userVerification ?? 'required')
    };

    out.attestation = raw.attestation?.value ?? raw.attestation ?? 'none';
    out.timeout = typeof raw.timeout === 'number' ? raw.timeout : 300000;

    // Exclude credentials
    out.excludeCredentials = (raw.excludeCredentials ?? []).map(c => ({
      id: toArrayBuffer(c.id, 'excludeCredentials.id'),
      type: c.type ?? 'public-key',
      transports: c.transports
    }));
    return out;
  }

  // Normalizers: server options → navigator.* options (Login)
  function normalizeRequestOptions(raw) {
    const out = {};
    out.challenge = toArrayBuffer(raw.challenge, 'challenge');

    if (Array.isArray(raw.allowCredentials)) {
      out.allowCredentials = raw.allowCredentials.map(d => ({
        type: d.type ?? 'public-key',
        id: toArrayBuffer(d.id, 'allowCredentials.id'),
        transports: d.transports
      }));
    }

    // rpid (RP ID) may be optional or value-wrapped
    out.rpId = raw.rpid ?? raw.rpId ?? undefined;

    out.userVerification = typeof raw.userVerification === 'object'
      ? raw.userVerification.value
      : (raw.userVerification ?? 'required');

    // Default to 30 seconds for login
    out.timeout = typeof raw.timeout === 'number' ? raw.timeout : 30000;

    if (raw.extensions) out.extensions = raw.extensions;
    return out;
  }

  // Variant: Convert server envelope → typed creation options (strict)
  function toCreationOptionsTypedFromEnvelope(optsJson) {
    if (!optsJson) throw new Error('Missing options in envelope');

    let extensions = {};
    if (optsJson.extensions && Array.isArray(optsJson.extensions.inputs)) {
      extensions = {};
      for (const e of optsJson.extensions.inputs) {
        extensions[e.extensionId] = e.input;
      }
    } else if (optsJson.extensions) {
      extensions = optsJson.extensions;
    }

    const publicKey = {
      rp: optsJson.rp,
      user: {
        id: b64ToUint8Array(optsJson.user?.id?.bytes),
        name: optsJson.user?.name,
        displayName: optsJson.user?.displayName
      },
      challenge: b64ToUint8Array(optsJson.challenge?.bytes),
      pubKeyCredParams: (optsJson.pubKeyCredParams ?? []).map(p => ({
        type: p.type?.value ?? p.type ?? 'public-key',
        alg: typeof p.alg === 'object' ? p.alg.value : p.alg
      })),
      authenticatorSelection: {
        authenticatorAttachment:
          optsJson.authenticatorSelection?.authenticatorAttachment?.value ??
          optsJson.authenticatorSelection?.authenticatorAttachment,
        residentKey:
          optsJson.authenticatorSelection?.residentKey?.value ??
          optsJson.authenticatorSelection?.residentKey,
        userVerification:
          optsJson.authenticatorSelection?.userVerification?.value ??
          optsJson.authenticatorSelection?.userVerification
      },
      attestation: typeof optsJson.attestation === 'object'
        ? optsJson.attestation.value
        : (optsJson.attestation ?? 'none'),
      timeout: typeof optsJson.timeout === 'string'
        ? isoDurationToMs(optsJson.timeout)
        : optsJson.timeout,
      extensions
    };
    return publicKey;
  }

  // Typed parser with native JSON fallback (Registration)
  function toCreationOptionsTyped(raw) {
    stamp('STEP 1 (reg): parse options start');
    if (hasNativeJson) {
      try {
        const pk = PublicKeyCredential.parseCreationOptionsFromJSON(raw);
        stamp('STEP 2 (reg): parse options done (native)');
        return pk;
      } catch (e) {
        err('Native parseCreationOptionsFromJSON FAILED:', e);
        warn('Falling back to robust normalizer.');
      }
    }
    const pk = normalizeCreationOptions(raw);
    stamp('STEP 2 (reg): parse options done (fallback)');
    return pk;
  }

  // Typed parser with native JSON fallback (Login)
  function toRequestOptionsTyped(raw) {
    stamp('STEP 1 (login): parse options start');
    if (hasNativeJson) {
      try {
        const pk = PublicKeyCredential.parseRequestOptionsFromJSON(raw);
        stamp('STEP 2 (login): parse options done (native)');
        return pk;
      } catch (e) {
        err('Native parseRequestOptionsFromJSON FAILED:', e);
        warn('Falling back to robust normalizer.');
      }
    }
    const pk = normalizeRequestOptions(raw);
    stamp('STEP 2 (login): parse options done (fallback)');
    return pk;
  }

  // HTTP helpers (GET JSON, POST JSON with CSRF)
  async function getJson(path) {
    const url = `${ORIGIN}${path}`;
    const resp = await fetch(url, {
      method: 'GET',
      credentials: 'include',
      headers: { 'accept': 'application/json' }
    });
    const txt = await resp.text().catch(() => '');
    if (!txt) {
      if (!resp.ok) throw new Error(`GET ${path} failed: ${resp.status}`);
      return {};
    }
    try {
      return JSON.parse(txt);
    } catch (e) {
      err(`GET ${path} failed: ${resp.status}`, txt);
      throw new Error(`Invalid JSON for ${path}: ${e}`);
    }
  }

  async function getCsrf() {
    const url = `${ORIGIN}${PATHS.csrfToken}`;
    stamp('Fetch CSRF start');
    const r = await fetch(url, { method: 'GET', credentials: 'include' });
    const txt = await r.clone().text().catch(() => '');
    if (!r.ok) throw new Error(`CSRF failed: ${r.status} ${txt}`);
    const { token } = JSON.parse(txt || '{}');
    if (!token) throw new Error('No CSRF token in response');
    stamp('Fetch CSRF done');
    return token;
  }

  async function postJson(path, body, csrf) {
    const url = `${ORIGIN}${path}`;
    stamp('POST', 'start');
    const r = await fetch(url, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': csrf },
      body: JSON.stringify(body)
    });
    const txt = await r.text().catch(() => '');
    stamp('POST', 'done');
    return { ok: r.ok, status: r.status, txt };
  }

  // QR handshake polling
  async function waitForQRHandshake(pollUrl, timeouts = 30000, intervalMs = 1500) {
    if (!pollUrl) return false;
    const start = Date.now();
    showInfo('Waiting for remote device to scan QR...');
    while (Date.now() - start < timeouts) {
      const { scanned, message } = await getJson(pollUrl);
      if (scanned) {
        showInfo('Remote device scanned QR. Proceeding...');
        return true;
      }
      if (message) log('[QR poll]', message);
      await new Promise(r => setTimeout(r, intervalMs));
    }
    showInfo('No scan detected. You can retry, or continue on this device.');
    return false;
  }

  // QR UI helpers
  function ensureQrElements() {
    let section = document.getElementById('qr-section');
    let img = document.getElementById('qr-img');
    let errEl = document.getElementById('qr-error');

    if (!section) {
      console.warn('[QR] #qr-section not found. Creating dynamically.');
      section = document.createElement('section');
      section.id = 'qr-section';
      section.hidden = true;
      section.setAttribute('aria-hidden', 'true');
      section.style.marginTop = '1rem';

      const title = document.createElement('div');
      title.textContent = 'Scan to enroll from another device';
      title.style.fontWeight = 600;
      title.style.marginBottom = '0.5rem';
      section.appendChild(title);

      img = document.createElement('img');
      img.id = 'qr-img';
      img.alt = 'Passkey enrollment QR';
      img.style.display = 'none';
      img.style.width = '200px';
      img.style.maxWidth = '100%';
      img.style.height = 'auto';
      img.style.border = '1px solid #ddd';
      img.style.borderRadius = '8px';
      section.appendChild(img);

      errEl = document.createElement('div');
      errEl.id = 'qr-error';
      errEl.style.color = '#be002e';
      errEl.style.display = 'none';
      section.appendChild(errEl);

      document.body.appendChild(section);
    }
    return { section, img, errEl };
  }

  function setQrVisible(visible) {
    const { section, img } = ensureQrElements();
    section.hidden = !visible;
    section.setAttribute('aria-hidden', visible ? 'false' : 'true');
    if (!visible) img.style.display = 'none';
  }

  function setQrImage(qrValue) {
    const { img, errEl } = ensureQrElements();
    console.debug('[QR] setQrImage() input:', qrValue ? String(qrValue).slice(0, 64) + '...' : '(null)');
    if (!qrValue) {
      img.style.display = 'none';
      errEl.textContent = 'QR data not provided by server.';
      errEl.style.display = 'block';
      return;
    }

    const src = String(qrValue).startsWith('data:') ? qrValue : 'data:image/png;base64,' + qrValue;
    errEl.style.display = 'none';
    img.style.display = 'none';
    img.onload = () => {
      console.debug('[QR] Image loaded, showing.');
      img.style.display = 'block';
    };
    img.onerror = (ev) => {
      console.error('[QR] Image failed to load.', ev);
      img.style.display = 'none';
      errEl.textContent = 'Failed to load QR image. Check data format or CSP (img-src).';
      errEl.style.display = 'block';
    };
    img.src = src;
  }

  function waitForQrDecode(timeoutMS = 2000) {
    const img = document.getElementById('qr-img');
    if (!img) return Promise.resolve(false);
    if (!img.naturalWidth) return Promise.resolve(true);
    const onDecode = img.decode ? img.decode() : Promise.resolve();
    const timeout = new Promise((res) => setTimeout(() => res(false), timeoutMS));
    return Promise.race([
      onDecode.then(() => img.naturalWidth > 0),
      timeout
    ]);
  }

  // Registration flow with alerts & cancel checkpoints
  window.registerPasskey = async function registerPasskey(label = '') {
    try {
      // Secure-context advisory
      if (location.protocol !== 'https:' && location.hostname !== 'localhost') {
        showInfo('WebAuthn requires a secure context. Use HTTPS or localhost.');
        return { ok: false, error: 'insecure context' };
      }

      // 0) Require label or prompt
      if (!label || !label.trim()) {
        const input = prompt('Enter a label for this passkey (e.g., ESFB-Bank-POC, Work Laptop):', '');
        label = (input || '').trim();
        if (!label) {
          showInfo('✘ Registration cancelled: No label.');
          return { ok: false, cancelled: true, message: 'No label' };
        }
      }

      // 1) Start confirmation
      if (!(await askConfirm(`Start passkey registration with label:\n"${label}"`))) {
        showInfo('✘ Registration cancelled at start.');
        return { ok: false, cancelled: true, message: 'user cancelled at start' };
      }

      toast(`Starting registration for "${label}"`);

      // 2) GET options (envelope)
      showInfo('Step 1/6: Fetching registration options from server...');
      const envelope = await getJson(PATHS.regOptions); // { options, qrUrl?, qDataUrl?, expiresAt?, ... }
      window._lastEnvelope = envelope; // expose for DevTools
      log('Reg RAW envelope', envelope);

      // 3) Flow: default show QR if provided, ask consent to skip
      const qval = envelope.qDataUrl || envelope.qrUrl || null;
      const hasQr = !!qval;
      let useQrOnly = false;

      if (hasQr) {
        setQrVisible(true);
        setQrImage(qval);
        const decoded = await waitForQrDecode(2000);
        log('QR decoded?', decoded);

        if (await askConfirm('Show QR for cross-device enroll? Click "OK" to keep QR, "Cancel" to skip.')) {
          useQrOnly = true;
        } else {
          setQrVisible(false);
        }
      }

      // Optional: wait for remote device scan
      if (useQrOnly && envelope.pollUrl) {
        const scanned = await waitForQRHandshake(envelope.pollUrl, envelope.pollTimeoutMs ?? 30000, envelope.pollIntervalMs ?? 1500);
        if (!scanned) {
          if (!(await askConfirm('No scan detected. Continue on this device?'))) {
            showInfo('Registration cancelled after QR wait.');
            return { ok: false, cancelled: true, message: 'Cancelled after QR wait' };
          }
        }
      }

      // 4) Parse options
      showInfo('Step 2/6: Parsing registration options...');
      const snapshot = snapshotBuffers(envelope.options);
      log('REG RAW options snapshot', snapshot);

      let publicKey;
      try {
        publicKey = hasNativeJson
          ? PublicKeyCredential.parseCreationOptionsFromJSON(envelope.options)
          : normalizeCreationOptions(envelope.options);
      } catch (e) {
        warn('Strict typed parse failed; falling back to envelope normalizer.');
        publicKey = toCreationOptionsTypedFromEnvelope(envelope.options);
      }
      toast('Options parsed.');

      if (!(await askConfirm('Proceed to create a new credential on the authenticator (Step 3/6)?'))) {
        showInfo('✘ Registration cancelled before calling navigator.credentials.create.');
        return { ok: false, cancelled: true, message: 'cancelled before create' };
      }

      // 5) navigator.credentials.create
      showInfo('Step 3/6: Asking authenticator to create a credential...');
      stamp('STEP 3 (reg): navigator.credentials.create start');
      const cred = await navigator.credentials.create({ publicKey });
      stamp('STEP 3 (reg): navigator.credentials.create done');
      if (!cred) {
        toast('Credential creation ERROR: navigator.credentials.create returned null');
        return { ok: false, cancelled: true, message: 'Credential rejected by authenticator' };
      }
      toast('Credential created.');

      if (!(await askConfirm('Credential created.\nProceed to serialize and send to server (Step 4-6)?'))) {
        showInfo('✘ Registration cancelled before POST finish.');
        return { ok: false, cancelled: true, message: 'Cancelled before POST finish' };
      }

      // 6) Serialize to JSON
      showInfo('Step 4/6: Serializing registration result...');
      const hasJson = hasNativeJson && PublicKeyCredential.prototype.toJSON;
      const credJson = hasJson ? cred.toJSON() : {
        id: cred.id,
        rawId: bufToB64Url(cred.rawId),
        type: cred.type,
        response: {
          clientDataJSON: bufToB64Url(cred.response.clientDataJSON),
          attestationObject: bufToB64Url(cred.response.attestationObject)
        }
      };
      log('Reg credential JSON:', credJson);

      // 7) CSRF
      showInfo('Step 5/6: Fetching CSRF token...');
      const csrf = await getCsrf();

      // 8) POST finish
      showInfo('Step 6/6: Sending registration result to server...');
      const body = { publicKey: { credential: credJson, label } };
      const { ok, status, txt } = await postJson(PATHS.regFinish, body, csrf);
      if (!ok) throw new Error(`Registration finish failed: ${status} - ${txt}`);

      // Done
      showInfo('✓ Registration completed successfully.');
      toast(`Registered passkey "${label}".`);
      return { ok: true, label };
    } catch (e) {
      err('✘ Registration error:', e);
      if (e.name === 'NotAllowedError') {
        showInfo('✘ Registration failed: User cancelled or timed out in authenticator.');
      } else if (e.name === 'SecurityError') {
        showInfo('✘ Registration failed: RP ID / origin mismatch or insecure context.');
      } else {
        showInfo(`✘ Registration error: ${String(e)}`);
      }
      return { ok: false, error: String(e) };
    } finally {
      setQrVisible(false);
    }
  };

  // Login flow with alerts & cancel checkpoints
  window.loginPasskey = async function loginPasskey() {
    try {
      // Secure-context advisory
      if (location.protocol !== 'https:' && location.hostname !== 'localhost') {
        showInfo('WebAuthn requires a secure context. Use HTTPS or localhost.');
        return { ok: false, error: 'insecure context' };
      }

      if (!(await askConfirm('Start passkey login'))) {
        showInfo('Login cancelled at start.');
        return { ok: false, cancelled: true, message: 'User cancelled at start' };
      }

      toast('Starting login...');

      // STEP 1: GET OPTIONS
      showInfo('Step 1/6: Fetching login options from server...');
      const optionsJson = await getJson(PATHS.loginOptions);
      if (!optionsJson || !optionsJson.challenge) {
        showInfo('No options received. Cannot proceed.');
        return { ok: false, cancelled: true, message: 'Options missing' };
      }

      // STEP 2: Parse
      showInfo('Step 2/6: Parsing login options...');
      const options = toRequestOptionsTyped(optionsJson);
      log('Login PARSE', snapshotBuffers(options));
      toast('Login options parsed.');
      if (!(await askConfirm('Proceed to request assertion from authenticator (Step 3/6)?'))) {
        showInfo('Login cancelled before calling navigator.credentials.get.');
        return { ok: false, cancelled: true, message: 'Cancelled before get()' };
      }

      // STEP 3: navigator.credentials.get
      showInfo('Step 3/6: Asking authenticator for assertion...');
      stamp('STEP 3 (login): navigator.credentials.get start');
      const cred = await navigator.credentials.get({ publicKey: options });
      stamp('STEP 3 (login): navigator.credentials.get done');
      if (!cred) throw new Error('navigator.credentials.get returned null');
      toast('Assertion received from authenticator');
      if (!(await askConfirm('Assertion created. Proceed to send it to server (Step 4-6)?'))) {
        showInfo('Login cancelled before sending to server.');
        return { ok: false, cancelled: true, message: 'Cancelled before POST finish' };
      }

      // STEP 4: serialize JSON
      showInfo('Step 4/6: Serializing login assertion...');
      const resp = cred.response;
      const credJson = hasNativeJson && PublicKeyCredential.prototype.toJSON ? cred.toJSON() : {
        id: cred.id,
        rawId: bufToB64Url(cred.rawId),
        type: cred.type,
        response: {
          clientDataJSON: bufToB64Url(resp.clientDataJSON),
          authenticatorData: bufToB64Url(resp.authenticatorData),
          signature: bufToB64Url(resp.signature),
          userHandle: resp.userHandle ? bufToB64Url(resp.userHandle) : null
        }
      };
      log('Login credential JSON', credJson);

      // STEP 5: CSRF
      showInfo('Step 5/6: Fetching CSRF token...');
      const csrf = await getCsrf();

      // STEP 6: POST finish
      showInfo('Step 6/6: Sending login result to server.');
      const body = { publicKey:  { credential: credJson } }; // tolerate shapes
      const r = await postJson(PATHS.loginFinish, body, csrf);
      if (!r.ok) throw new Error(`Login finish failed: ${r.status} ${r.txt}`);

      showInfo('✅ Login completed successfully.');
      toast('Logged in with passkey.');
      return { ok: true };
    } catch (e) {
      err('❌ Login error:', e);
      if (e.name === 'NotAllowedError') {
        showInfo('❌ Login failed: user cancelled or timed out in authenticator.');
      } else if (e.name === 'SecurityError') {
        showInfo('❌ Login failed: RP ID / origin mismatch or insecure context.');
      } else {
        showInfo(`❌ Login error: ${String(e)}`);
      }
      return { ok: false, error: String(e) };
    }
  };

  // Button wiring for HTML
  window.addEventListener('DOMContentLoaded', () => {
    // wire existing buttons by ID, create only if missing
    const regBtn = document.getElementById('btn-register-passkey');
    const loginBtn = document.getElementById('btn-login-passkey');
    const clearBtn = document.getElementById('btn-clear-log');
    const logs = document.getElementById('logs');

    if (regBtn) {
      regBtn.addEventListener('click', async () => {
        // prefer input field if available
        const input = document.getElementById('label');
        const label = (input?.value?.trim() || '').trim();
        const effective = label || (prompt('Enter a label for this passkey:', '') || '').trim();
        log('Button clicked - registerPasskey', effective || '(empty)');
        const res = await registerPasskey(effective);
        log('Register result:', res);
        appendLogLine(`Register result: ${JSON.stringify(res)}`);
      });
    } else {
      // fallback: create button if missing
      const b = document.createElement('button');
      b.id = 'btn-register-passkey';
      b.textContent = 'Register Passkey';
      b.style.cssText = 'padding:8px 12px;margin:8px;';
      b.addEventListener('click', async () => {
        const label = (prompt('Enter a label for this passkey:', '') || '').trim();
        const res = await registerPasskey(label);
        log('Register result:', res);
        appendLogLine(`Register result: ${JSON.stringify(res)}`);
      });
      document.body.appendChild(b);
    }

    if (loginBtn) {
      loginBtn.addEventListener('click', async () => {
        log('Button clicked - loginPasskey');
        const res = await loginPasskey();
        log('Login result:', res);
        appendLogLine(`Login result: ${JSON.stringify(res)}`);
      });
    } else {
      const b = document.createElement('button');
      b.id = 'btn-login-passkey';
      b.textContent = 'Login with Passkey';
      b.style.cssText = 'padding:8px 12px;margin:8px;';
      b.addEventListener('click', async () => {
        log('Button clicked - loginPasskey');
        const res = await loginPasskey();
        log('Login result:', res);
        appendLogLine(`Login result: ${JSON.stringify(res)}`);
      });
      document.body.appendChild(b);
    }

    if (clearBtn && logs) {
      clearBtn.addEventListener('click', () => { logs.textContent = ''; });
    }

    // Expose QR helpers for DevTools debugging
    window.setQrVisible = setQrVisible;
    window.setQrImage = setQrImage;
    window.waitForQrDecode = waitForQrDecode;

    log('Ready. Buttons wired with alerts & cancel checkpoints.');
    if (location.protocol !== 'https:' && location.hostname !== 'localhost') {
      warn('WebAuthn requires secure context: use HTTPS or localhost.');
    }
  });
})();