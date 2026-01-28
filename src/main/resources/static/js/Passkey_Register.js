/**
 * WebAuthn (Passkeys) driver: production-ready alerts, strict verification, robust QR.
 * Endpoints:
 *   GET  /api/csrf-token
 *   GET  /api/webauthn/register/options
 *   POST /api/webauthn/register/finish
 *   GET  /api/webauthn/login/options
 *   POST /api/webauthn/login/finish
 *
 * Exposes:
 *   - registerPasskey(label?: string)
 *   - loginPasskey()
 *   - setQrVisible(visible: boolean), setQrImage(qrValue: string|dataURL|url), waitForQrDecode(timeoutMS?: number)
 */

(function() {
	// Configuration
	const ORIGIN = window.location.origin;
	const PATHS = {
		csrfToken: '/api/csrf-token',
		regOptions: '/api/webauthn/register/options',
		regFinish: '/api/webauthn/register/finish',
		loginOptions: '/api/webauthn/login/options',
		loginFinish: '/api/webauthn/login/finish'
	};

	// Logging
	const log = (...a) => console.log('[WebAuthn]', ...a);
	const warn = (...a) => console.warn('[WebAuthn]', ...a);
	const err = (...a) => console.error('[WebAuthn]', ...a);
	const stamp = (label) => log(`${label} at ${performance.now().toFixed(2)} ms`);

	// ===== Alerts: Toast + Modal (non-blocking, accessible) =====
	const showInfo = (m) => toast(m, 'info');
	const showError = (m) => toast(m, 'error');
	const showSuccess = (m) => toast(m, 'success');

	// Optional logs element support
	function appendLogLine(text) {
		const logs = document.getElementById('logs');
		if (logs) {
			const line = document.createElement('div');
			line.textContent = text;
			logs.appendChild(line);
		}
	}

	// ===== Base64URL and ArrayBuffer helpers =====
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
			if (typeof value.value === 'string') return b64UrlToBuf(value.value);
			try { return b64UrlToBuf(JSON.stringify(value)); } catch { }
		}
		if (typeof value === 'string') return b64UrlToBuf(value);
		throw new Error(`${fieldName} has unsupported shape: ${JSON.stringify(value)}`);
	}

	// Duration helper
	function isoDurationToMs(iso) {
		if (typeof iso !== 'string') return typeof iso === 'number' ? iso : 300000;
		const m = String(iso).match(/^PT(?:(\d+)M)?(?:(\d+)S)?$/);
		if (!m) return 300000;
		const minutes = Number(m[1] || 0);
		const seconds = Number(m[2] || 0);
		return (minutes * 60 + seconds) * 1000;
	}

	// Native JSON helpers
	const hasNativeJson = (
		window.PublicKeyCredential &&
		PublicKeyCredential.parseCreationOptionsFromJSON &&
		PublicKeyCredential.parseRequestOptionsFromJSON &&
		PublicKeyCredential.prototype &&
		PublicKeyCredential.prototype.toJSON
	);

	// ===== Normalizers (force strict verification + resident key) =====
	function normalizeCreationOptions(raw) {
		const out = {};
		out.challenge = toArrayBuffer(raw.challenge, 'challenge');

		out.rp = {
			id: raw.rp?.id ?? 'localhost',
			name: raw.rp?.name ?? 'Passkey POC'
		};
		if (!raw.user) throw new Error('user missing in creation options');
		out.user = {
			id: toArrayBuffer(raw.user.id, 'user.id'),
			name: raw.user.username ?? raw.user.name ?? raw.user.displayName ?? 'user',
			displayName: raw.user.displayName ?? raw.user.name ?? raw.user.username ?? 'User'
		};

		const params = (raw.pubKeyCredParams ?? []).map(p => ({
			type: 'public-key',
			alg: (p?.alg == null) ? -7 : (typeof p.alg === 'object' ? p.alg.value : p.alg)
		}));
		const have = new Set(params.map(p => p.alg));
		if (!have.has(-7)) params.push({ type: 'public-key', alg: -7 });
		if (!have.has(-8)) params.push({ type: 'public-key', alg: -8 });
		if (!have.has(-257)) params.push({ type: 'public-key', alg: -257 });
		out.pubKeyCredParams = params;

		const selIn = raw.authenticatorSelection ?? {};
		out.authenticatorSelection = {
			authenticatorAttachment: selIn.authenticatorAttachment ?? undefined,
			residentKey: 'required',
			requireResidentKey: true,
			userVerification: 'required'
		};

		out.attestation = raw.attestation?.value ?? raw.attestation ?? 'none';
		out.timeout = typeof raw.timeout === 'number' ? raw.timeout : 300000;

		out.excludeCredentials = (raw.excludeCredentials ?? []).map(c => ({
			id: toArrayBuffer(c.id, 'excludeCredentials.id'),
			type: c.type ?? 'public-key',
			transports: c.transports
		}));
		return out;
	}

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

		out.rpId = raw.rpid ?? raw.rpId ?? undefined;
		out.userVerification = 'required';
		out.timeout = typeof raw.timeout === 'number' ? raw.timeout : 30000;
		if (raw.extensions) out.extensions = raw.extensions;
		return out;
	}

	// Envelope variant for typed creation options (strict)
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
				residentKey: 'required',
				requireResidentKey: true,
				userVerification: 'required'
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

	function toRequestOptionsTyped(raw) {
		stamp('STEP 1 (login): parse options start');
		if (hasNativeJson) {
			try {
				const pk = PublicKeyCredential.parseRequestOptionsFromJSON(raw);
				pk.userVerification = 'required';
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

	// ===== HTTP helpers (with minimal error logging) =====
	async function getJson(path) {
		try {
			const url = `${ORIGIN}${path}`;
			const resp = await fetch(url, {
				method: 'GET',
				credentials: 'include',
				headers: { 'accept': 'application/json' }
			});
			const txt = await resp.text().catch(() => '');
			if (!resp.ok) {
				err(`GET ${path} failed: ${resp.status}`, txt);
				throw new Error(`GET ${path} failed: ${resp.status}`);
			}
			return txt ? JSON.parse(txt) : {};
		} catch (e) {
			err(`GET ${path} error:`, e);
			throw e;
		}
	}

	async function getCsrf() {
		const url = `${ORIGIN}${PATHS.csrfToken}`;
		stamp('Fetch CSRF start');
		const r = await fetch(url, { method: 'GET', credentials: 'include' });
		const txt = await r.clone().text().catch(() => '');
		if (!r.ok) {
			err('CSRF fetch failed:', r.status, txt);
			throw new Error(`CSRF failed: ${r.status} ${txt}`);
		}
		const { token } = JSON.parse(txt || '{}');
		if (!token) throw new Error('No CSRF token in response');
		stamp('Fetch CSRF done');
		return token;
	}

	async function postJson(path, body, csrf) {
		const url = `${ORIGIN}${path}`;
		stamp('POST start');
		const r = await fetch(url, {
			method: 'POST',
			credentials: 'include',
			headers: { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': csrf },
			body: JSON.stringify(body)
		});
		const txt = await r.text().catch(() => '');
		stamp('POST done');
		return { ok: r.ok, status: r.status, txt };
	}

	async function waitForQrDecode(timeoutMS = 2000) {
		const img = document.getElementById('qr-img');
		if (!img) return false;
		const deadline = Date.now() + timeoutMS;
		while (Date.now() < deadline) {
			if (img.naturalWidth && img.naturalHeight) return true;
			if (img.decode) {
				try { await img.decode(); } catch { /* ignore */ }
			}
			await new Promise(r => setTimeout(r, 100));
		}
		return !!(img.naturalWidth && img.naturalHeight);
	}


	// ===== One-user-one-device guard (client-side; backend must enforce too) =====
	function setLocalRegisteredLock(userKey) {
		try { localStorage.setItem(`webauthn.lock.${userKey}`, '1'); } catch { }
	}
	function hasLocalRegisteredLock(userKey) {
		try { return localStorage.getItem(`webauthn.lock.${userKey}`) === '1'; } catch { return false; }
	}

	function ensureAlertUI() {
		// Toast box
		if (!document.getElementById('alerts')) {
			const toastBox = document.createElement('div');
			toastBox.id = 'alerts';
			toastBox.className = 'alerts';
			document.body.appendChild(toastBox);
		}
		// Confirm modal
		if (!document.getElementById('confirm-modal')) {
			const modalEl = document.createElement('div');
			modalEl.id = 'confirm-modal';
			modalEl.className = 'confirm-modal';
			modalEl.innerHTML =
				'<div role="dialog" aria-modal="true" aria-labelledby="cm-title" ' +
				'style="background:#fff;padding:16px 20px;border-radius:10px;min-width:300px;max-width:480px;' +
				'box-shadow:0 10px 24px rgba(0,0,0,0.3);font:14px/1.5 system-ui;">' +
				'<div id="cm-title" style="font-weight:600;margin-bottom:8px;">Confirm</div>' +
				'<div id="cm-message" style="margin-bottom:16px;"></div>' +
				'<div class="confirm-actions">' +
				'<button id="cm-cancel" class="btn-cancel">Cancel</button>' +
				'<button id="cm-ok" class="btn-ok">OK</button>' +
				'</div>' +
				'</div>';
			document.body.appendChild(modalEl);
			modalEl.querySelector('#cm-ok').addEventListener('click', () => closeModal(true));
			modalEl.querySelector('#cm-cancel').addEventListener('click', () => closeModal(false));
			modalEl.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeModal(false); });
		}
	}

	function toast(message, type = 'info', timeout = 5000) {
		ensureAlertUI();
		const box = document.getElementById('alerts');
		const item = document.createElement('div');
		item.className = 'toast ' + (type === 'success' ? 'toast-success' : type === 'error' ? 'toast-error' : 'toast-info');
		item.setAttribute('role', 'status');
		item.textContent = message;
		box.appendChild(item);
		const t = setTimeout(() => item.remove(), timeout);
		item.addEventListener('click', () => { clearTimeout(t); item.remove(); });
	}

	function askConfirm(message, title = 'Confirm') {
		ensureAlertUI();
		const modalEl = document.getElementById('confirm-modal');
		modalEl.querySelector('#cm-title').textContent = title;
		modalEl.querySelector('#cm-message').textContent = message;
		modalEl.style.display = 'flex';
		return new Promise(res => { window._modalResolve = res; });
	}
	function closeModal(result) {
		const modalEl = document.getElementById('confirm-modal');
		modalEl.style.display = 'none';
		if (window._modalResolve) { window._modalResolve(result); window._modalResolve = null; }
	}

	/*function setQrVisible(visible) {
	  const section = document.getElementById('qr-section');
	  const img = document.getElementById('qr-img');
	  const errEl = document.getElementById('qr-error');
	  section.hidden = !visible;
	  section.setAttribute('aria-hidden', visible ? 'false' : 'true');
	  // Show/hide via CSS class: qr-img starts with display:none; we only show it after load
	  if (!visible) {
		img.classList.remove('show'); // optional if you add a .qr-img.show { display:block; } rule
		errEl.style.display = 'none';
	  }
	}
  
	function setQrImage(qrValue) {
	  const img = document.getElementById('qr-img');
	  const errEl = document.getElementById('qr-error');
  
	  if (!qrValue) {
		errEl.textContent = 'QR data not provided.';
		errEl.style.display = 'block';
		return;
	  }
	  let src = String(qrValue);
	  if (!src.startsWith('data:image/')) {
		src = 'data:image/png;base64,' + src;
	  }
	  errEl.style.display = 'none';
	  img.onload = () => { img.style.display = 'block'; }; // minimal, could also use a CSS class toggle
	  img.onerror = () => {
		img.style.display = 'none';
		errEl.textContent = 'Failed to load QR image.';
		errEl.style.display = 'block';
	  };
	  img.src = src;
	}*/

	// ===== Registration flow =====
	/*window.registerPasskey = async function registerPasskey(label = '') {
	  try {
		if (location.protocol !== 'https:' && location.hostname !== 'localhost') {
		  showError('WebAuthn requires a secure context. Use HTTPS or localhost.');
		  return { ok: false, error: 'insecure context' };
		}
  
		// Require label
		if (!label || !label.trim()) {
		  const input = prompt('Enter a label for this passkey (e.g., ESFB-Bank-POC, Work Laptop):', '');
		  label = (input || '').trim();
		  if (!label) {
			showInfo('Registration cancelled: No label.');
			return { ok: false, cancelled: true, message: 'No label' };
		  }
		}
  
		// Fetch options envelope
		showInfo('Step 1/6: Fetching registration options...');
		const envelope = await getJson(PATHS.regOptions); // { options, qrDataUrl?, pollUrl?, alreadyRegistered?, userKey? }
		window._lastEnvelope = envelope;
		log('Reg RAW envelope', envelope);
	    
		// One-user-one-device client guard
		const userKey = envelope.userKey || envelope?.options?.user?.name || envelope?.options?.user?.username || '';
		if (envelope.alreadyRegistered || (userKey && hasLocalRegisteredLock(userKey))) {
		  showError('Registration blocked: A passkey already exists for this user on this device.');
		  return { ok: false, blocked: true };
		}
  
		// QR display (data URL only)
	   // const qval = envelope.qDataUrl || null;
	   
	   if (envelope.qrDataUrl) {
		 const keep = await askConfirm('Use cross-device enroll via QR?\nClick OK to show QR, Cancel to continue on this device.', 'Cross-device enroll');
		 if (keep) {
		   setQrVisible(true);
		   setQrImage(envelope.qrDataUrl);
		 } else {
		   setQrVisible(false);
		 }
	   }
  
		// Parse options (force strict flags)
		showInfo('Step 2/6: Parsing registration options...');
		let publicKey;
		try {
		  publicKey = hasNativeJson
			? PublicKeyCredential.parseCreationOptionsFromJSON(envelope.options)
			: normalizeCreationOptions(envelope.options);
		  publicKey.authenticatorSelection = publicKey.authenticatorSelection || {};
		  publicKey.authenticatorSelection.residentKey = 'required';
		  publicKey.authenticatorSelection.requireResidentKey = true;
		  publicKey.authenticatorSelection.userVerification = 'required';
		} catch (e) {
		  warn('Strict typed parse failed; falling back to envelope normalizer.');
		  publicKey = toCreationOptionsTypedFromEnvelope(envelope.options);
		}
		toast('Options parsed.');
  
		const proceedCreate = await askConfirm('Proceed to create a new credential on the authenticator?', 'Create credential');
		if (!proceedCreate) {
		  showInfo('Registration cancelled before invoking authenticator.');
		  return { ok: false, cancelled: true, message: 'cancelled before create' };
		}
  
		// navigator.credentials.create
		showInfo('Step 3/6: Asking authenticator to create a credential...');
		stamp('navigator.credentials.create start');
		const cred = await navigator.credentials.create({ publicKey });
		stamp('navigator.credentials.create done');
		if (!cred) {
		  showError('Credential creation error: authenticator returned null.');
		  return { ok: false, cancelled: true, message: 'Credential rejected by authenticator' };
		}
		showSuccess('Credential created.');
  
		const proceedPost = await askConfirm('Credential created. Proceed to send to server?', 'Send to server');
		if (!proceedPost) {
		  showInfo('Registration cancelled before POST finish.');
		  return { ok: false, cancelled: true, message: 'Cancelled before POST finish' };
		}
  
		// Serialize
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
  
		// CSRF
		showInfo('Step 5/6: Fetching CSRF token...');
		const csrf = await getCsrf();
  
		// POST finish
		showInfo('Step 6/6: Sending registration result to server...');
		const body = { publicKey: { credential: credJson, label } };
		const { ok, status, txt } = await postJson(PATHS.regFinish, body, csrf);
		if (!ok) throw new Error(`Registration finish failed: ${status} - ${txt}`);
  
		// Local lock set (client guard)
		if (userKey) setLocalRegisteredLock(userKey);
  
		showSuccess(`Registration completed. Passkey "${label}" saved.`);
		toast('Registered passkey.', 'success');
		return { ok: true, label };
	  } catch (e) {
		err('Registration error:', e);
		if (e.name === 'NotAllowedError') {
		  showError('Registration failed: user cancelled or timed out in authenticator.');
		} else if (e.name === 'SecurityError') {
		  showError('Registration failed: RP ID / origin mismatch or insecure context.');
		} else {
		  showError(`Registration error: ${String(e)}`);
		}
		return { ok: false, error: String(e) };
	  } finally {
		setQrVisible(false);
	  }
	};*/

	// ===== Registration flow =====
	window.registerPasskey = async function registerPasskey(label = '') {
		try {
			if (location.protocol !== 'https:' && location.hostname !== 'localhost') {
				showError('WebAuthn requires a secure context. Use HTTPS or localhost.');
				return { ok: false, error: 'insecure context' };
			}

			// Require label
			if (!label || !label.trim()) {
				const input = prompt('Enter a label for this passkey (e.g., ESFB-Bank-POC, Work Laptop):', '');
				label = (input || '').trim();
				if (!label) {
					showInfo('Registration cancelled: No label.');
					return { ok: false, cancelled: true, message: 'No label' };
				}
			}

			// Step 1: Fetch options envelope
			//showInfo('Step 1/6: Fetching registration options...');
			const envelope = await getJson(PATHS.regOptions);
			window._lastEnvelope = envelope;
			log('Reg RAW envelope', envelope);

			// One-user-one-device guard
			const userKey = envelope.userKey || envelope?.options?.user?.name || envelope?.options?.user?.username || '';
			if (envelope.alreadyRegistered || (userKey && hasLocalRegisteredLock(userKey))) {
				showError('Registration blocked: A passkey already exists for this user on this device.');
				return { ok: false, blocked: true };
			}

			// Branch: Cross-device QR flow
			if (envelope.qrDataUrl) {
				const useQr = await askConfirm(
					'Use cross-device enroll via QR?\nClick OK to show QR, Cancel to continue on this device.',
					'Cross-device enroll'
				);
				
				const regBtn = document.getElementById('btn-register-passkey');
				
				if (useQr) {
					setQrVisible(true);
					setQrImage(envelope.qrDataUrl);
					
					regBtn.style.display = "none";

					// Poll until mobile finishes
					if (envelope.pollUrl) {
						showInfo('Waiting for mobile device to complete registration...');
						const result = await pollForCompletion(envelope.pollUrl);
						if (result.ok) {
							showSuccess('Cross-device registration completed.');
							if (userKey) setLocalRegisteredLock(userKey);
							toast('Registered passkey via cross-device.', 'success');
							return { ok: true, label: result.data?.label || label };
						} else {
							showError('Cross-device registration failed or timed out.');
							return { ok: false, error: result.error };
						}
					}
					return { ok: true, qr: true };
				} else {
					setQrVisible(false);
					// fall through to same-device flow
					regBtn.style.display = "block";
				}
			}

			// Step 2: Parse options
			//showInfo('Step 2/6: Parsing registration options...');
			let publicKey;
			try {
				publicKey = hasNativeJson
					? PublicKeyCredential.parseCreationOptionsFromJSON(envelope.options)
					: normalizeCreationOptions(envelope.options);
				publicKey.authenticatorSelection = publicKey.authenticatorSelection || {};
				publicKey.authenticatorSelection.residentKey = 'required';
				publicKey.authenticatorSelection.requireResidentKey = true;
				publicKey.authenticatorSelection.userVerification = 'required';
			} catch (e) {
				warn('Strict typed parse failed; falling back to envelope normalizer.');
				publicKey = toCreationOptionsTypedFromEnvelope(envelope.options);
			}
			toast('Options parsed.');

			const proceedCreate = await askConfirm('Proceed to create a new credential on the authenticator?', 'Create credential');
			if (!proceedCreate) {
				showInfo('Registration cancelled before invoking authenticator.');
				return { ok: false, cancelled: true, message: 'cancelled before create' };
			}

			// Step 3: navigator.credentials.create
			//showInfo('Step 3/6: Asking authenticator to create a credential...');
			stamp('navigator.credentials.create start');
			const cred = await navigator.credentials.create({ publicKey });
			stamp('navigator.credentials.create done');
			if (!cred) {
				showError('Credential creation error: authenticator returned null.');
				return { ok: false, cancelled: true, message: 'Credential rejected by authenticator' };
			}
			//showSuccess('Credential created.');

			const proceedPost = await askConfirm('Credential created. Proceed to send to server?', 'Send to server');
			if (!proceedPost) {
				showInfo('Registration cancelled before POST finish.');
				return { ok: false, cancelled: true, message: 'Cancelled before POST finish' };
			}

			// Step 4: Serialize
			//showInfo('Step 4/6: Serializing registration result...');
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

			// Step 5: CSRF
			//showInfo('Step 5/6: Fetching CSRF token...');
			const csrf = await getCsrf();

			// Step 6: POST finish
			//showInfo('Step 6/6: Sending registration result to server...');
			const body = { publicKey: { credential: credJson, label } };
			const { ok, status, txt } = await postJson(PATHS.regFinish, body, csrf);
			if (!ok) throw new Error(`Registration finish failed: ${status} - ${txt}`);

			if (userKey) setLocalRegisteredLock(userKey);

			//showSuccess(`Registration completed. Passkey "${label}" saved.`);
			//toast('Registered passkey.', 'success');
			return { ok: true, label };
		} catch (e) {
			err('Registration error:', e);
			if (e.name === 'NotAllowedError') {
				showError('Registration failed: user cancelled or timed out in authenticator.');
			} else if (e.name === 'SecurityError') {
				showError('Registration failed: RP ID / origin mismatch or insecure context.');
			} else {
				showError(`Registration error: ${String(e)}`);
			}
			return { ok: false, error: String(e) };
		} finally {
			if (!window._lastEnvelope?.qrDataUrl) {
				setQrVisible(false);
			}
		}
	};

	// ===== Poll helper =====
	async function pollForCompletion(pollUrl, timeoutMs = 120000) {
		const start = Date.now();
		while (Date.now() - start < timeoutMs) {
			try {
				const res = await getJson(pollUrl);
				if (res && res.finished) {
					return { ok: true, data: res };
				}
			} catch (err) {
				console.warn('Polling error:', err);
			}
			await new Promise(r => setTimeout(r, 3000));
		}
		return { ok: false, error: 'timeout' };
	}



	// ===== QR helpers =====
	function setQrVisible(visible) {
		const section = document.getElementById('qr-section');
		if (visible) {
			section.removeAttribute('hidden');       // remove hidden completely
			section.setAttribute('aria-hidden', 'false');
		} else {
			section.setAttribute('hidden', '');      // reapply hidden
			section.setAttribute('aria-hidden', 'true');
		}
	}

	function setQrImage(qrValue) {
		const img = document.getElementById('qr-img');
		const errEl = document.getElementById('qr-error');

		if (!qrValue) {
			errEl.textContent = 'QR data not provided.';
			errEl.style.display = 'block';
			return;
		}

		let src = String(qrValue);
		if (!src.startsWith('data:image/')) {
			src = 'data:image/png;base64,' + src;
		}

		errEl.textContent = '';
		img.src = src;
		img.style.display = 'block'; // force visible
	}

	// ===== Login flow =====
	window.loginPasskey = async function loginPasskey() {
		try {
			if (location.protocol !== 'https:' && location.hostname !== 'localhost') {
				showError('WebAuthn requires a secure context. Use HTTPS or localhost.');
				return { ok: false, error: 'insecure context' };
			}

			const proceed = await askConfirm('Start passkey login?', 'Login');
			if (!proceed) {
				showInfo('Login cancelled at start.');
				return { ok: false, cancelled: true, message: 'User cancelled at start' };
			}

			//toast('Starting login...');

			// Options
			//showInfo('Step 1/6: Fetching login options...');
			const optionsJson = await getJson(PATHS.loginOptions);
			if (!optionsJson || !optionsJson.challenge) {
				showError('No login options received.');
				return { ok: false, cancelled: true, message: 'Options missing' };
			}

			// One-user-one-device visibility check (client-side)
			if (Array.isArray(optionsJson.allowCredentials) && optionsJson.allowCredentials.length > 1) {
				warn('Multiple credentials returned for user; server policy may allow multi-device.');
				showInfo('Multiple credentials found. Using strict verification.');
			}

			// Parse (force strict)
			//showInfo('Step 2/6: Parsing login options...');
			const options = toRequestOptionsTyped(optionsJson);
			options.userVerification = 'required';
			log('Login PARSE', { userVerification: options.userVerification, al: (options.allowCredentials || []).length });
			//toast('Login options parsed.');

			const proceedGet = await askConfirm('Proceed to request assertion from authenticator?', 'Authenticate');
			if (!proceedGet) {
				showInfo('Login cancelled before authenticator.');
				return { ok: false, cancelled: true, message: 'Cancelled before get()' };
			}

			// navigator.credentials.get
			//showInfo('Step 3/6: Asking authenticator for assertion...');
			stamp('navigator.credentials.get start');
			const cred = await navigator.credentials.get({ publicKey: options });
			stamp('navigator.credentials.get done');
			if (!cred) throw new Error('navigator.credentials.get returned null');
			//showSuccess('Assertion received from authenticator.');

			const proceedPost = await askConfirm('Assertion ready. Send to server?', 'Send to server');
			if (!proceedPost) {
				showInfo('Login cancelled before sending to server.');
				return { ok: false, cancelled: true, message: 'Cancelled before POST finish' };
			}

			// Serialize
			//showInfo('Step 4/6: Serializing login assertion...');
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

			// CSRF
			//showInfo('Step 5/6: Fetching CSRF token...');
			const csrf = await getCsrf();

			// POST finish
			//showInfo('Step 6/6: Sending login result to server...');
			const r = await postJson(PATHS.loginFinish, { publicKey: { credential: credJson } }, csrf);
			if (!r.ok) throw new Error(`Login finish failed: ${r.status} ${r.txt}`);

			//showSuccess('Login completed successfully.');
			//toast('Logged in with passkey.', 'success');
			window.location.href = '/';
			return { ok: true };
		} catch (e) {
			err('Login error:', e);
			if (e.name === 'NotAllowedError') {
				showError('Login failed: user cancelled or timed out in authenticator.');
			} else if (e.name === 'SecurityError') {
				showError('Login failed: RP ID / origin mismatch or insecure context.');
			} else {
				showError(`Login error: ${String(e)}`);
			}
			return { ok: false, error: String(e) };
		}
	};

	
	window.registerPasskeyCrossDevice = async function registerPasskeyCrossDevice() {
	  const status = document.getElementById('status');
	  try {
	    status.textContent = "Fetching registration options…";

	    // Step 1: Fetch envelope (already bound to session via QR scan)
	    //const envelope = await getJson(PATHS.regOptions);
		const sessionId = document.getElementById("session-token").value;
		window.SESSION_TOKEN = sessionId;

		console.log("Session token:", window.SESSION_TOKEN);

		const envelope = await getJson(`${PATHS.regOptions}?session=${encodeURIComponent(window.SESSION_TOKEN)}`);
	    log('Cross-device envelope', envelope);

	    // Label comes from server/session
	    const label = envelope.label || "Cross-device Passkey";

	    // Step 2: Parse options
	    let publicKey;
	    try {
	      publicKey = hasNativeJson
	        ? PublicKeyCredential.parseCreationOptionsFromJSON(envelope.options)
	        : normalizeCreationOptions(envelope.options);
	    } catch (e) {
	      warn('Strict typed parse failed; falling back to envelope normalizer.');
	      publicKey = toCreationOptionsTypedFromEnvelope(envelope.options);
	    }

	    // Step 3: navigator.credentials.create
	    status.textContent = "Opening authenticator…";
	    const cred = await navigator.credentials.create({ publicKey });
	    if (!cred) {
	      status.textContent = "❌ Credential creation failed.";
	      return { ok: false, cancelled: true };
	    }

	    // Step 4: Serialize
	    const credJson = PublicKeyCredential.prototype.toJSON
	      ? cred.toJSON()
	      : {
	          id: cred.id,
	          rawId: bufToB64Url(cred.rawId),
	          type: cred.type,
	          response: {
	            clientDataJSON: bufToB64Url(cred.response.clientDataJSON),
	            attestationObject: bufToB64Url(cred.response.attestationObject)
	          }
	        };

	    // Step 5: CSRF
	    const csrf = await getCsrf();

	    // Step 6: POST finish
	    status.textContent = "Sending credential to server…";
	    const body = { publicKey: { credential: credJson, label } };
	    const { ok, status: st, txt } = await postJson(PATHS.regFinish, body, csrf);

	    if (!ok) throw new Error(`Registration finish failed: ${st} - ${txt}`);

	    status.textContent = `✅ Registration complete! Passkey "${label}" saved.`;
	    return { ok: true, label };
	  } catch (e) {
	    err('Cross-device registration error:', e);
	    status.textContent = "❌ Error: " + e.message;
	    return { ok: false, error: e.message };
	  }
	};
	
	// ===== Button wiring for HTML =====
	window.addEventListener('DOMContentLoaded', () => {
		// ensureAlertUI(); // initialize alert UI early

		const regBtn = document.getElementById('btn-register-passkey');
		const loginBtn = document.getElementById('btn-login-passkey');
		//const clearBtn = document.getElementById('btn-clear-log');
		//const logs = document.getElementById('logs');

		if (regBtn) {
			regBtn.addEventListener('click', async () => {
				const input = document.getElementById('label');
				const label = (input?.value?.trim() || '').trim();
				const effective = label || (prompt('Enter a label for this passkey:', '') || '').trim();
				log('Button clicked - registerPasskey', effective || '(empty)');
				const res = await registerPasskey(effective);
				log('Register result:', res);
				appendLogLine(`Register result: ${JSON.stringify(res)}`);
			});
		} else {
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

		/*if (clearBtn && logs) {
		  clearBtn.addEventListener('click', () => { logs.textContent = ''; });
		}
	*/
		// Expose QR helpers for DevTools debugging
		window.setQrVisible = setQrVisible;
		window.setQrImage = setQrImage;
		window.waitForQrDecode = waitForQrDecode;

		log('Ready. Alerts initialized. Buttons wired.');
		if (location.protocol !== 'https:' && location.hostname !== 'localhost') {
			warn('WebAuthn requires secure context: use HTTPS or localhost.');
		}
	});
})();