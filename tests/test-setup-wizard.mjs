/**
 * Regression tests for the mobile setup wizard failures.
 *
 * Each test below FAILS against the implementation before the fix:
 *   - weak password policy: "aaaaaaaaaaaa" scored 45 "fair" bits and was
 *     accepted by the wizard instead of being rejected as weak.
 *   - mobile layout: the modal content computed a wider-than-viewport
 *     intrinsic width, clipping titles, inputs and buttons off-screen.
 *   - step 3: "Comenzar a usar Obsidian" refused to advance unless the two
 *     challenge words were verified, contradicting USER_GUIDE.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

if (!globalThis.window) {
  globalThis.window = {
    setTimeout: globalThis.setTimeout.bind(globalThis),
    clearTimeout: globalThis.clearTimeout.bind(globalThis),
    localStorage: {
      getItem: () => null,
      setItem() {},
      removeItem() {}
    }
  };
}

import { SetupWizardModal, estimatePasswordEntropy } from '../src/ui/setup-wizard.ts';
import { createBridgeUrlField } from '../src/ui/bridge-url-field.ts';
import { validateBridgeUrl } from '../src/biometrics/bridge-url.ts';
import { initI18n } from '../src/i18n/index.ts';

// ---------------------------------------------------------------------------
// Minimal DOM for the wizard (the real UI relies on Obsidian's createEl helpers)
// ---------------------------------------------------------------------------

class FakeClassList {
  constructor() {
    this.set = new Set();
  }
  add(...names) {
    for (const name of names) if (name) this.set.add(name);
  }
  remove(...names) {
    for (const name of names) this.set.delete(name);
  }
  toggle(name, force) {
    const want = force === undefined ? !this.set.has(name) : Boolean(force);
    if (want) this.set.add(name);
    else this.set.delete(name);
    return want;
  }
  contains(name) {
    return this.set.has(name);
  }
}

class FakeEl {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.parent = null;
    this.attrs = new Map();
    this.listeners = new Map();
    this.style = {};
    this.classList = new FakeClassList();
    this._text = '';
    this.value = '';
    this.type = '';
    this.disabled = false;
  }
  get className() {
    return [...this.classList.set].join(' ');
  }
  set className(value) {
    this.classList.set = new Set(String(value).split(/\s+/).filter(Boolean));
  }
  get textContent() {
    if (this.children.length) return this.children.map((c) => c.textContent).join('');
    return this._text;
  }
  set textContent(value) {
    this.children = [];
    this._text = String(value);
  }
  get firstElementChild() {
    return this.children[0] || null;
  }
  createEl(tag, opts, cb) {
    const child = new FakeEl(tag);
    if (typeof opts === 'string') opts = { cls: opts };
    if (opts) {
      if (opts.cls) child.className = opts.cls;
      if (opts.text !== undefined) child.textContent = opts.text;
      if (opts.attr) {
        for (const [key, value] of Object.entries(opts.attr)) {
          child.setAttribute(key, String(value));
        }
      }
      for (const key of ['type', 'placeholder', 'value', 'title']) {
        if (opts[key] !== undefined) child[key] = opts[key];
      }
    }
    this.appendChild(child);
    if (cb) cb(child);
    return child;
  }
  createDiv(opts, cb) {
    return this.createEl('div', opts, cb);
  }
  createSpan(opts, cb) {
    return this.createEl('span', opts, cb);
  }
  appendChild(child) {
    child.parent = this;
    this.children.push(child);
    return child;
  }
  removeChild(child) {
    const index = this.children.indexOf(child);
    if (index >= 0) {
      this.children.splice(index, 1);
      child.parent = null;
    }
    return child;
  }
  remove() {
    if (this.parent) this.parent.removeChild(this);
  }
  insertAdjacentElement(_position, el) {
    if (!this.parent) return el;
    const index = this.parent.children.indexOf(this);
    el.parent = this.parent;
    this.parent.children.splice(index + 1, 0, el);
    return el;
  }
  empty() {
    this.children = [];
    this._text = '';
  }
  setText(value) {
    this.empty();
    this._text = String(value);
  }
  addClass(...names) {
    this.classList.add(...String(names.join(' ')).split(/\s+/).filter(Boolean));
  }
  removeClass(...names) {
    this.classList.remove(...String(names.join(' ')).split(/\s+/).filter(Boolean));
  }
  toggleClass(name, force) {
    this.classList.toggle(name, force);
  }
  hasClass(name) {
    return this.classList.contains(name);
  }
  setAttr(key, value) {
    this.setAttribute(key, String(value));
  }
  setAttribute(key, value) {
    this.attrs.set(key, String(value));
  }
  getAttribute(key) {
    return this.attrs.has(key) ? this.attrs.get(key) : null;
  }
  hide() {
    this.style.display = 'none';
  }
  show() {
    this.style.display = '';
  }
  focus() {}
  addEventListener(type, handler) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(handler);
  }
  dispatch(type, event = {}) {
    const ev = { type, target: this, preventDefault() {}, stopPropagation() {}, ...event };
    for (const handler of this.listeners.get(type) || []) handler(ev);
  }
  click() {
    this.dispatch('click');
  }
  matches(selector) {
    if (selector.startsWith('.')) return this.classList.contains(selector.slice(1));
    const attr = selector.match(/^\[([^=\]]+)(?:="([^"]*)")?\]$/);
    if (attr) {
      const value = this.getAttribute(attr[1]);
      return attr[2] === undefined ? value !== null : value === attr[2];
    }
    return this.tagName === selector.toUpperCase();
  }
  querySelectorAll(selector) {
    const out = [];
    const walk = (el) => {
      for (const child of el.children) {
        if (child.matches(selector)) out.push(child);
        walk(child);
      }
    };
    walk(this);
    return out;
  }
  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }
}

const MNEMONIC =
  'abandon ability able about above absent absorb abstract absurd abuse access ' +
  'accident account accuse achieve acid acoustic acquire across act action actor ' +
  'actress actual';

function createPlugin() {
  const state = { envelope: 0, unlocked: 0, migration: 0, initialized: false };
  return {
    state,
    keyManager: {
      get isInitialized() {
        return state.initialized;
      },
      getRawVaultKey() {
        return new Uint8Array(32).fill(7);
      },
      initializeVault() {
        // Step 2 key derivation is not the subject of these tests.
        return new Promise(() => {});
      }
    },
    async saveVaultEnvelope() {
      state.envelope++;
    },
    async saveSettings() {},
    biometricManager: {
      async checkBiometricAvailability() {
        return {
          supported: false,
          enrolled: false,
          providerType: 'external-bridge',
          label: 'Puente WebAuthn Móvil'
        };
      },
      async enrollBiometrics() {
        return true;
      }
    },
    getVaultId() {
      return 'vault-id-test';
    },
    unlockVaultSuccess() {
      state.unlocked++;
    },
    openMigrationModal() {
      state.migration++;
    },
    settings: { biometrics: { enabled: false, autoPrompt: true, bridgeUrl: '' } }
  };
}

function createWizard(plugin) {
  const wizard = new SetupWizardModal({}, plugin);
  wizard.contentEl = new FakeEl('div');
  wizard.modalEl = new FakeEl('div');
  wizard.modalEl.appendChild(wizard.contentEl);
  return wizard;
}

// ---------------------------------------------------------------------------
// Password strength
// ---------------------------------------------------------------------------

test('Password entropy: repeated-character and sequential passwords are weak', () => {
  initI18n('es');

  assert.equal(estimatePasswordEntropy('aaaaaaaaaaaa').tier, 'weak');
  assert.equal(estimatePasswordEntropy('abcdefghijkl').tier, 'weak');
  assert.equal(estimatePasswordEntropy('123456789012').tier, 'weak');
  assert.equal(estimatePasswordEntropy('aaaaaaaaaaaB1!').tier, 'weak');

  // Legitimate passphrases recommended by USER_GUIDE must stay accepted.
  assert.notEqual(estimatePasswordEntropy('Coral-galaxia-2026!').tier, 'weak');
  assert.notEqual(estimatePasswordEntropy('correct-horse-battery-staple').tier, 'weak');
  assert.notEqual(estimatePasswordEntropy('coral-galaxia-roble-pantera-faro').tier, 'weak');
});

test('Setup wizard step 1 rejects a repeated-letter master password', () => {
  initI18n('es');
  const wizard = createWizard(createPlugin());
  wizard.onOpen();

  const password = wizard.contentEl.querySelector('[data-mysecret-testid="wizard-password-input"]');
  const confirm = wizard.contentEl.querySelector('[data-mysecret-testid="wizard-confirm-input"]');
  const next = wizard.contentEl.querySelector('[data-mysecret-testid="wizard-continue-button"]');
  assert.ok(password && confirm && next, 'step 1 controls must be rendered');

  password.value = 'aaaaaaaaaaaa';
  confirm.value = 'aaaaaaaaaaaa';
  next.click();

  assert.equal(wizard.currentStep, 1, 'a weak repeated password must not advance to step 2');
  const banner = wizard.contentEl.querySelector('.mysecret-error-banner');
  assert.equal(banner.style.display, '');
  assert.match(banner.textContent, /demasiado débil/i);
});

test('Setup wizard step 1 accepts a varied passphrase', () => {
  initI18n('es');
  const wizard = createWizard(createPlugin());
  wizard.onOpen();

  wizard.contentEl.querySelector('[data-mysecret-testid="wizard-password-input"]').value =
    'Coral-galaxia-2026!';
  wizard.contentEl.querySelector('[data-mysecret-testid="wizard-confirm-input"]').value =
    'Coral-galaxia-2026!';
  wizard.contentEl.querySelector('[data-mysecret-testid="wizard-continue-button"]').click();

  assert.equal(wizard.currentStep, 2);
});

// ---------------------------------------------------------------------------
// Step 3: optional verification must not block the flow
// ---------------------------------------------------------------------------

test('Step 3 finish button advances even when the word challenge was not verified', () => {
  initI18n('es');
  const wizard = createWizard(createPlugin());
  wizard.enableRecoveryPhrase = true;
  wizard.generatedMnemonic = MNEMONIC;
  wizard.challengeIndices = [0, 1];
  wizard.challengeAnswered = false;
  wizard.currentStep = 3;
  wizard.onOpen();

  const finish = wizard.contentEl.querySelector('[data-mysecret-testid="wizard-finish-button"]');
  assert.ok(finish, 'step 3 finish button must be rendered');

  finish.click();

  assert.equal(
    wizard.currentStep,
    4,
    'finish must continue to the biometric step even without verifying the words'
  );
  const banner = wizard.contentEl.querySelector('.mysecret-error-banner');
  assert.equal(banner, null, 'no blocking error banner should be shown on the biometric step');
});

// ---------------------------------------------------------------------------
// Mobile layout contract in styles.css
// ---------------------------------------------------------------------------

const css = fs.readFileSync(new URL('../styles.css', import.meta.url), 'utf8');

function findRule(selector, mustContain = '') {
  let from = 0;
  while (true) {
    const index = css.indexOf(selector, from);
    if (index === -1) return null;
    const open = css.indexOf('{', index);
    const close = css.indexOf('}', open);
    if (open === -1 || close === -1) return null;
    const block = css.slice(open + 1, close);
    if (!mustContain || block.includes(mustContain)) return block;
    from = close + 1;
  }
}

test('Mobile CSS: MySecret modal content is constrained to the viewport width', () => {
  const modalBlock = findRule(
    '.modal.mysecret-lock-modal .modal-content',
    'var(--mysecret-glass)'
  );
  assert.ok(modalBlock, 'shared modal-content rule must exist');
  assert.match(modalBlock, /width:\s*100%/);
  assert.match(modalBlock, /min-width:\s*0/);
  assert.match(modalBlock, /box-sizing:\s*border-box/);

  const containerBlock = findRule('.mysecret-wizard-container', 'flex-direction: column');
  assert.ok(containerBlock, 'wizard container rule must exist');
  assert.match(containerBlock, /min-width:\s*0/);
  assert.match(containerBlock, /width:\s*100%/);

  const buttonBlock = findRule('.mysecret-wizard-btn', 'padding: 12px 20px');
  assert.ok(buttonBlock, 'wizard button rule must exist');
  assert.match(buttonBlock, /white-space:\s*normal/);
  assert.match(buttonBlock, /min-width:\s*0/);

  const inputBlock = findRule('.mysecret-input-wrap .mysecret-password-input', 'padding-right: 48px');
  assert.ok(inputBlock, 'password input must reserve space for the visibility toggle');
});

// ---------------------------------------------------------------------------
// Android biometric bridge URL field
// ---------------------------------------------------------------------------

function createFieldHarness() {
  const persisted = [];
  const notices = [];
  const timers = new Map();
  let seq = 0;
  const field = createBridgeUrlField({
    persist: (url) => {
      persisted.push(url);
    },
    notify: (reason) => {
      notices.push(reason);
    },
    setTimer: (fn) => {
      const id = ++seq;
      timers.set(id, fn);
      return id;
    },
    clearTimer: (id) => {
      timers.delete(id);
    },
    delayMs: 400
  });
  return {
    field,
    persisted,
    notices,
    flushTimers() {
      const pending = [...timers.values()];
      timers.clear();
      for (const fn of pending) fn();
    },
    pendingCount() {
      return timers.size;
    }
  };
}

test('Bridge URL field: typing a URL shows no warnings and persists one normalized value', () => {
  const h = createFieldHarness();
  const target = 'https://mi-boveda.pages.dev/';
  for (let i = 1; i <= target.length; i++) h.field.onChange(target.slice(0, i));

  assert.equal(h.notices.length, 0, 'no warning while the user is still typing');
  assert.equal(h.persisted.length, 0, 'nothing is saved before the debounce fires');
  assert.equal(h.pendingCount(), 1, 'only the last keystroke keeps a pending timer');

  h.flushTimers();
  assert.deepEqual(h.persisted, ['https://mi-boveda.pages.dev']);
  assert.equal(h.notices.length, 0);
});

test('Bridge URL field: partial or invalid prefixes never persist', () => {
  const h = createFieldHarness();
  for (const prefix of ['h', 'ht', 'https', 'https:', 'https:/', 'https://', 'https://h']) {
    h.field.onChange(prefix);
  }
  h.flushTimers();
  assert.deepEqual(h.persisted, []);
  assert.deepEqual(h.notices, []);
  assert.equal(validateBridgeUrl('https://h').valid, false, 'single-label hosts are rejected');
});

test('Bridge URL field: invalid value warns exactly once on blur and keeps the previous URL', () => {
  const h = createFieldHarness();
  const result = h.field.onBlur('https://');
  assert.equal(result, null);
  assert.deepEqual(h.persisted, []);
  assert.equal(h.notices.length, 1);
  assert.match(h.notices[0], /URL|dominio|HTTPS/i);
});

test('Bridge URL field: blur normalizes a valid URL and empty blur clears it', () => {
  const h = createFieldHarness();
  assert.equal(h.field.onBlur(' mi-boveda.pages.dev/ '), 'https://mi-boveda.pages.dev');
  assert.deepEqual(h.persisted, ['https://mi-boveda.pages.dev']);
  assert.equal(h.notices.length, 0);

  assert.equal(h.field.onBlur(''), '');
  assert.deepEqual(h.persisted, ['https://mi-boveda.pages.dev', '']);
});
