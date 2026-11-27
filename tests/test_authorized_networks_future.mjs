/*
 * The "Your authorized networks" section on System is a future component:
 * shown, labeled, every control disabled, no listener, and no API call that
 * could change the allowlist. Run: node tests/test_authorized_networks_future.mjs
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const src = (p) => readFileSync(new URL(p, import.meta.url), 'utf8');
const system = src('../reconmind/web/static/js/views/system.js');
const server = src('../reconmind/web/server.py');

const start = system.indexOf('function authorizedNetworksFuture()');
assert.ok(start > 0, 'future component function exists');
const end = system.indexOf('export function mountSystem', start);
const block = system.slice(start, end);

assert.match(block, /'Future component'/, 'labeled as a future component');
assert.match(block, /Your authorized networks/, 'has its title');
assert.match(block, /I own this network or have written permission to test it/, 'permission checkbox text');
assert.equal((block.match(/disabled: true/g) || []).length, 3, 'input, checkbox and button are disabled');
assert.ok(!/on[A-Z]?[a-z]+:/.test(block) && !block.includes('addEventListener'), 'no event handlers');
assert.ok(!block.includes('api.'), 'never calls the server');
assert.match(system, /authorizedNetworksFuture\(\)\);/, 'rendered inside the Safety panel');

// No route on the server can write the allowlist.
for (const route of server.matchAll(/@app\.(post|put|patch|delete)\("([^"]+)"/g)) {
  assert.ok(!/allow|network|scope/i.test(route[2]), 'no write route for networks: ' + route[2]);
}
console.log('Authorized networks future component: all assertions passed.');
