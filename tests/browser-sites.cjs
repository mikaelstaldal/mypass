// Run with: node --test tests/browser-sites.cjs
const { test } = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');

async function scenario(destination, current = destination) {
  let updated;
  const fills = [];
  const browser = { tabs: {
    create: async () => ({ id: 7 }),
    update: async () => {},
    get: async () => ({ url: current }),
    onUpdated: { addListener: fn => { updated = fn; }, removeListener: () => {} },
    onRemoved: { addListener: () => {}, removeListener: () => {} },
  }};
  const context = vm.createContext({ browser, URL, setTimeout, clearTimeout,
    originForTab: tab => new URL(tab.url).origin,
    setBadge: () => {}, errorMessage: r => r.message,
    fillTab: async (id, entry, origin) => fills.push({ id, entry, origin }),
    send: async request => request.type === 'list-sites'
      ? { type: 'sites', entries: [{ name: 'chosen', username: 'alice', url: 'example.com/login' }] }
      : { type: 'logins', entries: [{ name: 'other' }, { name: 'chosen', password: 'secret' }] },
  });
  const source = fs.readFileSync('webextension/background.js', 'utf8');
  vm.runInContext(source.slice(source.indexOf('let browsableSites = []')), context);
  await context.listSites();
  assert.equal((await context.openSite('unknown', 'example.com/login')).error,
    'Selection expired; browse the vault again.');
  assert.equal((await context.openSite('chosen', 'example.com/login')).opened, true);
  await updated(7, { status: 'complete' }, { url: destination });
  return fills;
}

test('opens bare hostname and fills only the chosen entry', async () => {
  const fills = await scenario('https://example.com/login');
  assert.equal(fills.length, 1);
  assert.equal(fills[0].entry.name, 'chosen');
  assert.equal(fills[0].origin, 'https://example.com');
});
test('redirect to another origin cancels filling', async () => {
  assert.equal((await scenario('https://other.example/login')).length, 0);
});

test('navigation during host request cancels filling', async () => {
  assert.equal((await scenario('https://example.com/login', 'https://other.example/')).length, 0);
});

test('browse resumes after pinentry closes the popup without another host request', async () => {
  let release, calls = 0, opened = 0;
  const reply = new Promise(resolve => { release = resolve; });
  const context = vm.createContext({
    popupOpen: true,
    browser: { browserAction: { openPopup: async () => { opened++; } } },
    send: () => { calls++; return reply; },
    errorMessage: r => r.message,
  });
  const source = fs.readFileSync('webextension/background.js', 'utf8');
  vm.runInContext(source.slice(source.indexOf('let browsableSites = []')), context);
  const request = context.browseSites();
  context.popupOpen = false; // pinentry took focus
  release({ type: 'sites', entries: [{ name: 'chosen', url: 'example.com' }] });
  await request;
  assert.equal(opened, 1);
  const resumed = await vm.runInContext('browseResume', context);
  assert.equal(resumed.entries[0].name, 'chosen');
  assert.equal(calls, 1);
});
