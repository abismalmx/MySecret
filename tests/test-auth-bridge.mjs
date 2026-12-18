// Unit tests with simulated credential-provider responses; not a physical Android compatibility test.
import assert from 'node:assert/strict';
import test from 'node:test';
import vm from 'node:vm';
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';

const firefox = 'Mozilla/5.0 (Android 14; Mobile; rv:162.0) Gecko/162.0 Firefox/162.0';
const chromium = 'Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/142.0 Mobile Safari/537.36';
const id = new Uint8Array([1, 2, 3, 4]);
const challenge = new Uint8Array(32).fill(5);
const salt = new Uint8Array(32).fill(6);
const secret = new Uint8Array(32).fill(7);
const hex = bytes => Buffer.from(bytes).toString('hex');
const b64url = bytes => Buffer.from(bytes).toString('base64url');

function assertion({ prf = false, credentialId = id, verified = true } = {}) {
  const authData = new Uint8Array(37);
  authData[32] = verified ? 0x05 : 0x01;
  return {
    rawId: credentialId.buffer,
    response: {
      authenticatorData: authData.buffer,
      clientDataJSON: new TextEncoder().encode('client data').buffer,
      signature: new Uint8Array([8, 9]).buffer
    },
    getClientExtensionResults: () => prf ? { prf: { results: { first: secret.buffer } } } : {}
  };
}

function page(get, { userAgent = firefox, hash = '', create } = {}) {
  const elements = new Map();
  const redirects = [];
  const element = () => ({
    style: {}, href: '', textContent: '',
    classList: { values: new Set(['hidden']), add(c) { this.values.add(c); }, remove(c) { this.values.delete(c); }, contains(c) { return this.values.has(c); } },
    removeAttribute(name) { delete this[name]; }
  });
  const location = {
    href: 'https://vault.example.com/auth/?locale=es' + hash,
    hostname: 'vault.example.com', pathname: '/auth/', search: '?locale=es', hash,
    replace(url) { redirects.push(url); }
  };
  const context = {
    navigator: { userAgent, credentials: { get, create } },
    document: { getElementById(name) { if (!elements.has(name)) elements.set(name, element()); return elements.get(name); } },
    history: { replaceState() { location.hash = ''; location.href = 'https://vault.example.com/auth/?locale=es'; } },
    window: { location, crypto: webcrypto, PublicKeyCredential: function () {}, addEventListener() {} },
    URL, URLSearchParams, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, btoa, atob,
    setTimeout(fn) { fn(); }, console: { error() {}, warn() {} }
  };
  vm.createContext(context);
  vm.runInContext(readFileSync(new URL('../auth-bridge/auth.js', import.meta.url), 'utf8') +
    '\nglobalThis.api = { main, requestPrfAssertion, buildBraveIntent, resetPendingState }; pinnedRpId = "vault.example.com";', context);
  return { ...context.api, elements, redirects, location };
}

test('Firefox Android recovers missing PRF using discovery, preserving challenge, RP, salt and UV', async () => {
  const calls = [];
  const recovered = assertion({ prf: true });
  const p = page(async options => { calls.push(options); return calls.length === 1 ? assertion() : recovered; });
  assert.equal(await p.requestPrfAssertion(challenge, id, salt), recovered);
  assert.equal(calls.length, 2);
  assert.deepEqual(new Uint8Array(calls[0].publicKey.allowCredentials[0].id), id);
  assert.equal('allowCredentials' in calls[1].publicKey, false);
  assert.equal('evalByCredential' in calls[1].publicKey.extensions.prf, false);
  assert.equal(calls[0].publicKey.extensions.prf.evalByCredential[b64url(id)].first, salt);
  for (const { publicKey } of calls) {
    assert.equal(publicKey.challenge, challenge);
    assert.equal(publicKey.rpId, 'vault.example.com');
    assert.equal(publicKey.userVerification, 'required');
    const input = publicKey.extensions.prf.eval || publicKey.extensions.prf.evalByCredential?.[b64url(id)];
    assert.equal(input.first, salt);
    assert.ok(publicKey.timeout > 0 && publicKey.timeout <= 60000);
  }
});

test('Successful Firefox and Brave requests finish with one fingerprint prompt', async () => {
  for (const userAgent of [firefox, chromium]) {
    let calls = 0;
    const p = page(async () => { calls++; return assertion({ prf: true }); }, { userAgent });
    await p.requestPrfAssertion(challenge, id, salt);
    assert.equal(calls, 1);
  }
});

test('Discovery rejects a different credential even when it supplies a PRF secret', async () => {
  let calls = 0;
  const p = page(async () => ++calls === 1 ? assertion() : assertion({ prf: true, credentialId: new Uint8Array([9, 9, 9, 9]) }));
  await assert.rejects(p.requestPrfAssertion(challenge, id, salt), /no corresponde/);
  assert.equal(calls, 2);
});

test('Neither request accepts user presence without user verification', async () => {
  for (const failingRequest of [1, 2]) {
    let calls = 0;
    const p = page(async () => assertion({ verified: ++calls !== failingRequest, prf: calls === 2 }));
    await assert.rejects(p.requestPrfAssertion(challenge, id, salt), /no confirmó/);
    assert.equal(calls, failingRequest);
  }
});

test('An initial cancellation is respected and does not trigger discovery', async () => {
  let calls = 0;
  const cancelled = Object.assign(new Error('Cancelled'), { name: 'NotAllowedError' });
  const p = page(async () => { calls++; throw cancelled; });
  await assert.rejects(p.requestPrfAssertion(challenge, id, salt), error => error === cancelled);
  assert.equal(calls, 1);
});

test('Firefox can use discovery when the provider explicitly rejects per-credential PRF input', async () => {
  let calls = 0;
  const p = page(async ({ publicKey }) => {
    if (++calls === 1) throw Object.assign(new Error('Unsupported input'), { name: 'NotSupportedError' });
    assert.equal(publicKey.allowCredentials, undefined);
    assert.equal(publicKey.extensions.prf.eval.first, salt);
    assert.equal(publicKey.extensions.prf.evalByCredential, undefined);
    return assertion({ prf: true });
  });
  const result = await p.requestPrfAssertion(challenge, id, salt);
  assert.equal(calls, 2);
  assert.deepEqual(new Uint8Array(result.rawId), id);
});

test('Missing PRF is never replaced with a public value, and retry never loops', async () => {
  for (const userAgent of [firefox, chromium]) {
    let calls = 0;
    const p = page(async () => { calls++; return assertion(); }, { userAgent });
    await assert.rejects(p.requestPrfAssertion(challenge, id, salt), error => error.code === 'PRF_UNAVAILABLE');
    assert.equal(calls, userAgent === firefox ? 2 : 1);
    assert.equal(p.redirects.length, 0);
  }
});

function params(pub) {
  return new URLSearchParams({ v: '2', action: 'verify', session: 'session-1', pub,
    vb: 'a'.repeat(64), rpId: 'vault.example.com', challenge: hex(challenge), salt: hex(salt), credentialId: b64url(id) });
}

test('A recovered assertion and PRF are encrypted for the original Obsidian session', async () => {
  const keys = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const pub = hex(new Uint8Array(await webcrypto.subtle.exportKey('raw', keys.publicKey)));
  let calls = 0;
  const p = page(async () => assertion({ prf: ++calls === 2 }), { hash: '#' + params(pub) });
  await p.main();
  await p.elements.get('action-btn').onclick();
  assert.equal(calls, 2);
  assert.equal(p.redirects.length, 1);
  const callback = new URL(p.redirects[0]);
  assert.equal(callback.searchParams.get('session'), 'session-1');
  assert.equal(callback.searchParams.has('error'), false);
  const bytes = key => Buffer.from(callback.searchParams.get(key), 'hex');
  const peer = await webcrypto.subtle.importKey('raw', bytes('pub'), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = await webcrypto.subtle.deriveBits({ name: 'ECDH', public: peer }, keys.privateKey, 256);
  const hkdf = await webcrypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
  const aad = new TextEncoder().encode('mysecret-bridge:v2:verify:session-1:' + 'a'.repeat(64));
  const keyBytes = await webcrypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256',
    salt: new TextEncoder().encode('mysecret-bridge:session-1'), info: aad }, hkdf, 256);
  const key = await webcrypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
  const clear = await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes('iv'), additionalData: aad },
    key, Buffer.concat([bytes('data'), bytes('tag')]));
  const payload = JSON.parse(new TextDecoder().decode(clear));
  assert.equal(payload.prfSecret, hex(secret));
  assert.equal(payload.credentialId, b64url(id));
  assert.equal(payload.assertion.challenge, b64url(challenge));
  assert.equal(payload.assertion.userVerified, true);
  assert.equal(payload.session, 'session-1');
  assert.equal(p.elements.get('manual-return-btn').textContent, 'Abrir Obsidian');
});

test('If discovery fails, Brave handoff preserves the wiped fragment without a server query leak', async () => {
  const original = params('04');
  original.set('session', 'session;#Intent;package=evil;end');
  let calls = 0;
  const p = page(async () => {
    if (++calls === 2) throw new Error('Credential Manager unavailable');
    return assertion();
  }, { hash: '#' + original });
  await p.main();
  await p.elements.get('action-btn').onclick();
  assert.equal(p.location.hash, '');
  assert.equal(p.redirects.length, 0);
  const button = p.elements.get('brave-return-btn');
  assert.equal(button.classList.contains('hidden'), false);
  assert.ok(button.href.endsWith('#Intent;scheme=https;package=com.brave.browser;end'));
  assert.equal(button.href.split('#Intent;').length, 2, 'fragment cannot inject Intent fields');
  const target = new URL(button.href.slice(0, button.href.lastIndexOf('#Intent;')).replace(/^intent:/, 'https:'));
  assert.equal(target.origin, 'https://vault.example.com');
  assert.equal(target.pathname, '/auth/');
  assert.equal(target.search, '?locale=es');
  assert.deepEqual([...new URLSearchParams(target.hash.slice(1))], [...original]);
  p.resetPendingState();
  assert.equal(button.classList.contains('hidden'), true);
  assert.equal(button.href, undefined, 'retry removes the stale session link');
});

test('Brave handoff refuses a non-HTTPS origin', () => {
  const p = page(async () => assertion());
  p.location.href = 'http://vault.example.com/auth/';
  assert.equal(p.buildBraveIntent(Object.fromEntries(params('04'))), null);
});

test('Enrollment requests discoverable credentials and recovers missing PRF before returning success', async () => {
  const keys = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const pub = hex(new Uint8Array(await webcrypto.subtle.exportKey('raw', keys.publicKey)));
  const original = params(pub);
  original.set('action', 'enroll');
  original.delete('credentialId');
  let creations = 0;
  let assertions = 0;
  const p = page(async () => assertion({ prf: ++assertions === 2 }), {
    hash: '#' + original,
    async create({ publicKey }) {
      creations++;
      assert.equal(publicKey.authenticatorSelection.residentKey, 'required');
      assert.equal(publicKey.extensions.credProps, true);
      return { rawId: id.buffer, response: { getPublicKey: () => new Uint8Array([1]).buffer },
        getClientExtensionResults: () => ({ prf: { enabled: true } }) };
    }
  });
  await p.main();
  await p.elements.get('action-btn').onclick();
  assert.equal(creations, 1, 'discovery must not create a replacement credential');
  assert.equal(assertions, 2);
  assert.equal(p.redirects.length, 1);
  assert.equal(new URL(p.redirects[0]).searchParams.get('action'), 'enroll');
});

test('Brave still stops immediately when the provider explicitly rejects PRF at enrollment', async () => {
  const original = params('04');
  original.set('action', 'enroll');
  let calls = 0;
  const p = page(async () => { calls++; return assertion(); }, {
    hash: '#' + original, userAgent: chromium,
    async create() {
      return { rawId: id.buffer, response: { getPublicKey: () => new Uint8Array([1]).buffer },
        getClientExtensionResults: () => ({ prf: { enabled: false } }) };
    }
  });
  await p.main();
  assert.equal(calls, 0);
  assert.equal(p.redirects.length, 0);
  assert.match(p.elements.get('status-text').textContent, /PRF_DISABLED_AT_CREATE/);
});

test('Brave is primary and Firefox is an explicit secondary choice, without an automatic redirect', async () => {
  let calls = 0;
  const p = page(async () => { calls++; return assertion({ prf: true }); }, { hash: '#' + params('04') });
  await p.main();
  assert.equal(calls, 0);
  assert.equal(p.redirects.length, 0);
  assert.equal(p.elements.get('brave-return-btn').classList.contains('hidden'), false);
  assert.equal(p.elements.get('action-btn').textContent, 'Continuar en Firefox');
  assert.equal(p.elements.get('action-btn').classList.contains('btn-secondary'), true);
});

test('Brave remains an optional handoff AFTER a native Firefox failure', async () => {
  const keys = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const pub = hex(new Uint8Array(await webcrypto.subtle.exportKey('raw', keys.publicKey)));
  let firefoxCalls = 0;
  const first = page(async () => { firefoxCalls++; return assertion(); }, { hash: '#' + params(pub) });
  await first.main();
  await first.elements.get('action-btn').onclick();
  assert.equal(firefoxCalls, 2, 'Firefox must try native authentication first');
  const intent = first.elements.get('brave-return-btn').href;
  const target = new URL(intent.slice(0, intent.lastIndexOf('#Intent;')).replace(/^intent:/, 'https:'));
  let calls = 0;
  const brave = page(async () => { calls++; return assertion({ prf: true }); }, { userAgent: chromium, hash: target.hash });
  await brave.main();
  assert.equal(calls, 1);
  assert.equal(brave.redirects.length, 1);
  const callback = new URL(brave.redirects[0]);
  assert.equal(callback.searchParams.get('session'), 'session-1');
  assert.equal(callback.searchParams.get('action'), 'verify');
  assert.ok(callback.searchParams.get('data'));
  assert.equal(callback.searchParams.has('error'), false);
});

test('Missing PRF reports the failing native stage without recording any secret or identifier', async () => {
  for (const mode of ['omitted', 'empty', 'request-failed', 'cancelled']) {
    let calls = 0;
    const p = page(async () => {
      calls++;
      if (calls === 2 && mode === 'request-failed') throw new Error('private provider text');
      if (calls === 2 && mode === 'cancelled') throw Object.assign(new Error('cancelled'), { name: 'NotAllowedError' });
      const value = assertion();
      if (mode === 'empty') value.getClientExtensionResults = () => ({ prf: {} });
      return value;
    });
    await assert.rejects(p.requestPrfAssertion(challenge, id, salt), error => {
      const expected = { omitted: 'PRF_DISCOVERY_EXTENSION_OMITTED', empty: 'PRF_DISCOVERY_NO_OUTPUT',
        'request-failed': 'PRF_DISCOVERY_REQUEST_FAILED', cancelled: 'PRF_DISCOVERY_CANCELLED_OR_EXPIRED' }[mode];
      assert.equal(error.stage, expected);
      assert.ok(error.message.includes(expected));
      assert.ok(!error.message.includes(hex(salt)));
      assert.ok(!error.message.includes(hex(secret)));
      assert.ok(!error.message.includes('private provider text'));
      return error.code === 'PRF_UNAVAILABLE';
    });
  }
});

test('Firefox enables PRF separately, then evaluates it for the registered key despite an incorrect create report', async () => {
  const keys = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const pub = hex(new Uint8Array(await webcrypto.subtle.exportKey('raw', keys.publicKey)));
  const original = params(pub);
  original.set('action', 'enroll');
  let gets = 0;
  const p = page(async ({ publicKey }) => {
    gets++;
    assert.equal(publicKey.extensions.prf.eval, undefined);
    assert.equal(publicKey.extensions.prf.evalByCredential[b64url(id)].first.length, 32);
    assert.equal(hex(publicKey.extensions.prf.evalByCredential[b64url(id)].first), hex(salt));
    return assertion({ prf: true });
  }, {
    hash: '#' + original,
    async create({ publicKey }) {
      assert.equal(Object.keys(publicKey.extensions.prf).length, 0, 'Firefox create enables PRF without requesting optional evaluation');
      return { rawId: id.buffer, response: { getPublicKey: () => new Uint8Array([1]).buffer },
        getClientExtensionResults: () => ({ prf: { enabled: false } }) };
    }
  });
  await p.main();
  await p.elements.get('action-btn').onclick();
  assert.equal(gets, 1, 'the result of an actual PRF evaluation is authoritative');
  assert.equal(p.redirects.length, 1);
  assert.equal(new URL(p.redirects[0]).searchParams.get('action'), 'enroll');
});

test('Brave retains create-time PRF evaluation and needs no extra assertion when it succeeds', async () => {
  const keys = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const pub = hex(new Uint8Array(await webcrypto.subtle.exportKey('raw', keys.publicKey)));
  const original = params(pub);
  original.set('action', 'enroll');
  let gets = 0;
  const p = page(async () => { gets++; throw new Error('Unnecessary assertion'); }, {
    userAgent: chromium, hash: '#' + original,
    async create({ publicKey }) {
      assert.equal(hex(publicKey.extensions.prf.eval.first), hex(salt));
      return { rawId: id.buffer, response: { getPublicKey: () => new Uint8Array([1]).buffer },
        getClientExtensionResults: () => ({ prf: { enabled: true, results: { first: secret.buffer } } }) };
    }
  });
  await p.main();
  assert.equal(gets, 0);
  assert.equal(p.redirects.length, 1);
});
