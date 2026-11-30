// Local regression tests for evidence lifetime; no server, credentials or network.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');

const source = fs.readFileSync(path.join(__dirname, '../internal/control/web/aidecoy.js'), 'utf8');
function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return {promise, resolve, reject};
}
function fixture() {
  class Element {
    constructor() { this.children = []; this.textContent = ''; this.hidden = false; this.listeners = new Map(); this.dataset = {}; }
    append(...items) { this.children.push(...items); }
    replaceChildren(...items) { this.children = items; }
    setAttribute() {}
    before() {}
    addEventListener(type, handler) { const list = this.listeners.get(type) || []; list.push(handler); this.listeners.set(type, list); }
    dispatch(type) { for (const handler of this.listeners.get(type) || []) handler(); }
  }
  const nav = [new Element(), new Element()];
  nav[0].dataset.tab = 'aidecoy'; nav[1].dataset.tab = 'overview';
  const elements = {refresh: new Element(), logout: new Element()};
  const document = new Element(); document.hidden = false;
  document.querySelector = selector => selector.includes('data-tab') ? nav[0] : new Element();
  document.querySelectorAll = () => nav;
  const context = vm.createContext({
    workspaceTitles: {}, workspaceDescriptions: {}, document, window: new Element(),
    state: {token: 'test-session', tab: 'aidecoy'},
    $: id => elements[id], num: value => String(value), notify() {},
    node: (_tag, text) => { const element = new Element(); if (text !== undefined) element.textContent = text; return element; },
    actionButton: (_text, callback) => { const button = new Element(); button.callback = callback; return button; },
    json: async () => { throw Error('unexpected request'); },
  });
  vm.runInContext(source, context);
  const evaluate = code => vm.runInContext(code, context);
  const overview = {configured: true, stats: {events: 1, capacity: 100, remaining: 99}, items: [{event_id: 'test-event', placement_id: 'test-placement', credential_id: 'test-credential', operation: 'inference_requested', outcome: 'accepted', occurred_at: '2026-01-01T00:00:00Z', message_count: 1, tool_count: 0, tool_call_count: 0}]};
  const load = async (data = overview) => { context.json = async () => data; await evaluate('loadAIDecoy()'); };
  const reveal = () => evaluate('aiRows.children[0].children[4].children[0].callback()');
  const clear = () => { assert.equal(evaluate('aiEvidence.textContent'), ''); assert.equal(evaluate('aiEvidence.hidden'), true); };
  return {context, document, elements, evaluate, load, reveal, clear};
}

test('operational warnings are visible and cleared when deployment is absent', async () => {
  const f = fixture();
  await f.load({configured: true, stats: {events: 80, capacity: 100, remaining: 20}, items: [],
    warnings: ['journal_capacity_high', 'placements_without_active_credentials', 'unknown-code'],
    credentials: {active: 0, expired: 1, revoked: 0, uncovered_placements: 1, placements: [{placement_id: 'test-placement', active: 0}]}});
  assert.equal(f.evaluate('aiWarnings.children.length'), 2);
  assert.match(f.evaluate('aiScenario.children[1].textContent'), /配置文件/);
  assert.match(f.evaluate('aiScenario.children[2].textContent'), /无可用凭据/);
  await f.load({configured: false});
  assert.equal(f.evaluate('aiWarnings.children.length'), 0);
  assert.equal(f.evaluate('aiScenario.children.length'), 0);
});

test('refresh immediately clears evidence even when the refresh fails', async () => {
  const f = fixture(); await f.load();
  f.context.json = async () => ({peer_ip: '192.0.2.1', excerpt: 'private-one'});
  await f.reveal();
  const pending = deferred(); f.context.json = () => pending.promise;
  const refresh = f.evaluate('loadAIDecoy()');
  try { f.clear(); } finally { pending.reject(Error('offline')); await assert.rejects(refresh); }
  f.clear();
});

test('opening another event clears old evidence before failure', async () => {
  const f = fixture(); await f.load();
  f.context.json = async () => ({peer_ip: '192.0.2.1', excerpt: 'private-one'});
  await f.reveal();
  const pending = deferred(); f.context.json = () => pending.promise;
  const reveal = f.reveal();
  try { f.clear(); } finally { pending.reject(Error('offline')); await reveal; }
  f.clear();
});

test('hidden document clears evidence and invalidates a late response', async () => {
  const f = fixture(); await f.load();
  f.context.json = async () => ({peer_ip: '192.0.2.1', excerpt: 'private-one'});
  await f.reveal();
  f.document.hidden = true; f.document.dispatch('visibilitychange');
  f.clear();
  f.document.hidden = false;
  const pending = deferred(); f.context.json = () => pending.promise;
  const reveal = f.reveal();
  f.document.hidden = true; f.document.dispatch('visibilitychange');
  pending.resolve({peer_ip: '192.0.2.2', excerpt: 'late-private'});
  await reveal; f.clear();
});

test('pagehide and logout discard loaded evidence and pending reads', async () => {
  const f = fixture(); await f.load();
  f.context.json = async () => ({peer_ip: '192.0.2.1', excerpt: 'private-one'});
  await f.reveal();
  f.context.window.dispatch('pagehide'); f.clear();
  const pending = deferred(); f.context.json = () => pending.promise;
  const reveal = f.reveal();
  f.context.state.token = ''; f.elements.logout.dispatch('click');
  pending.resolve({peer_ip: '192.0.2.2', excerpt: 'late-private'});
  await reveal; f.clear();
  assert.equal(f.evaluate('aiRows.children.length'), 0);
});
