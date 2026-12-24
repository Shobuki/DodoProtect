const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const html = fs.readFileSync(path.join(__dirname, '../../apps/dodoprotect-ui/dist/index.html'), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];

async function createWindow(secondary = false, stored = null, connectionNumber = secondary ? 2 : 1) {
  const elements = new Map();
  function element() {
    return {
      value: '', checked: false, disabled: false, hidden: false, textContent: '', dataset: {},
      children: [], handlers: {}, classList: { add() {}, remove() {} },
      addEventListener(name, handler) { this.handlers[name] = handler; },
      replaceChildren(...items) { this.children = items; },
      append(...items) { this.children.push(...items); },
      setAttribute() {}, focus() {}, showModal() { this.open = true; }, close() { this.open = false; },
      querySelectorAll() { return []; },
    };
  }
  const calls = [];
  const events = new Map();
  let reject = false;
  const context = vm.createContext({
    console, setTimeout, clearTimeout,
    document: {
      getElementById(id) {
        if (!elements.has(id)) elements.set(id, element());
        return elements.get(id);
      },
      createElement: element, querySelectorAll() { return []; },
    },
    localStorage: { getItem() { return stored; }, setItem(key, value) { stored = value; } },
    window: { __TAURI__: {
      core: { async invoke(command, args) {
        calls.push({ command, args });
        if (command === 'connection_window_info') return { secondaryConnection: secondary, connectionNumber, proxyPort: 1079 + connectionNumber };
        if (command === 'list_saved_profiles') return [];
        if (command === 'update_tunnel_routing' && reject) throw new Error('Another VPN window owns portal routes and DNS');
      } },
      event: { listen(name, handler) { events.set(name, handler); return Promise.resolve(() => {}); } },
    } },
  });
  vm.runInContext(script, context);
  await new Promise(setImmediate);
  return { context, calls, events, elements, rejectUpdates() { reject = true; } };
}

test('startup preserves saved routing before the async window initialization completes', async () => {
  const { elements } = await createWindow(false, JSON.stringify({ routeMode: 'intermediate-host', hosts: ['10.0.0.1'] }));
  assert.equal(elements.get('route-mode-host').checked, true);
  assert.equal(elements.get('host-list').children[0].children[0].textContent, '10.0.0.1');
});

test('routing modes remain available during an active tunnel', async () => {
  const { context, elements } = await createWindow();
  vm.runInContext('setStatus("connected")', context);
  assert.equal(elements.get('route-mode-portal').disabled, false);
  assert.equal(elements.get('route-mode-host').disabled, false);
});

test('a secondary window may request portal routes and DNS', async () => {
  const { context, elements } = await createWindow(true);
  vm.runInContext('setStatus("connected")', context);
  assert.equal(elements.get('route-mode-portal').disabled, false);
});

test('later windows retain independent numbering and may request portal routing', async () => {
  const window = await createWindow(true, null, 3);
  vm.runInContext('setStatus("connected")', window.context);
  assert.equal(window.elements.get('window-badge').textContent, 'VPN 3');
  assert.equal(window.elements.get('route-mode-portal').disabled, false);
});

test('host to portal and portal to host changes use service acknowledgement without reconnect', async () => {
  const window = await createWindow(false, JSON.stringify({ routeMode: 'intermediate-host', hosts: ['10.0.0.1'] }));
  vm.runInContext('setStatus("connected"); routeHostRadio.checked = false; routePortalRadio.checked = true', window.context);
  await window.elements.get('route-mode-portal').handlers.change();
  assert.equal(window.elements.get('route-mode-host').disabled, true);
  assert.equal(window.calls.at(-1).command, 'update_tunnel_routing');
  assert.equal(window.calls.at(-1).args.routeMode, 'portal');
  window.events.get('gpclient-tunnel-hosts')({ payload: [] });
  assert.equal(window.elements.get('route-mode-host').disabled, false);
  vm.runInContext('routeHostRadio.checked = true; routePortalRadio.checked = false', window.context);
  await window.elements.get('route-mode-host').handlers.change();
  assert.equal(window.calls.at(-1).args.hosts[0], '10.0.0.1');
  window.events.get('gpclient-tunnel-hosts')({ payload: ['10.0.0.1'] });
  assert.equal(window.elements.get('route-mode-host').checked, true);
  assert.match(window.elements.get('host-sync-status').textContent, /applied/);
  assert.ok(!window.calls.some(({ command }) => command === 'stop_vpn' || command === 'start_vpn'));
});

test('service ownership conflict restores the previous routing mode', async () => {
  const window = await createWindow(false, JSON.stringify({ routeMode: 'intermediate-host', hosts: ['10.0.0.1'] }));
  vm.runInContext('setStatus("connected"); routeHostRadio.checked = false; routePortalRadio.checked = true', window.context);
  await window.elements.get('route-mode-portal').handlers.change();
  window.events.get('gpclient-tunnel-hosts-error')({ payload: 'Another VPN window owns portal routes and DNS' });
  assert.equal(window.elements.get('route-mode-host').checked, true);
  assert.equal(window.elements.get('route-mode-portal').disabled, false);
  assert.match(window.elements.get('host-sync-status').textContent, /Another VPN window/);
});

test('live changes wait for acknowledgement and restore applied routing on rejection', async () => {
  const window = await createWindow();
  vm.runInContext('hosts = ["10.0.0.1"]; routeHostRadio.checked = true; routePortalRadio.checked = false; setStatus("connected")', window.context);
  window.rejectUpdates();
  window.elements.get('route-mode-host').checked = false;
  window.elements.get('route-mode-portal').checked = true;
  await window.elements.get('route-mode-portal').handlers.change();
  assert.ok(window.calls.some(({ command }) => command === 'update_tunnel_routing'));
  assert.equal(window.elements.get('route-mode-host').checked, true);
  assert.match(window.elements.get('host-sync-status').textContent, /not applied|Could not/);
});
