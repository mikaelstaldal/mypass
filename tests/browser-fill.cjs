const { test } = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');

test('waits for a password field rendered after load', async () => {
  let listener, notify, field;
  let disconnected = false;
  class Input {}
  Object.defineProperty(Input.prototype, 'value', { set(value) { this.saved = value; } });
  const context = vm.createContext({
    browser: { runtime: { onMessage: { addListener(fn) { listener = fn; } } } },
    window: { HTMLInputElement: Input, getComputedStyle: () => ({}) },
    document: { documentElement: {}, querySelectorAll: () => field ? [field] : [] },
    location: { origin: 'https://example.com' },
    MutationObserver: class {
      constructor(fn) { notify = fn; }
      observe() {}
      disconnect() { disconnected = true; }
    },
    Event: class {}, setTimeout, clearTimeout,
  });
  vm.runInContext(fs.readFileSync('webextension/fill.js', 'utf8'), context);
  const response = listener({ type: 'mypass-fill', username: '', password: 'test',
    expectedOrigin: 'https://example.com' });
  field = { focus() {}, dispatchEvent() {}, getBoundingClientRect: () => ({ width: 100, height: 20 }) };
  notify();
  assert.equal((await response).filledPassword, true);
  assert.equal(field.saved, 'test');
  assert.equal(disconnected, true);
});
