import assert from 'node:assert/strict';
import * as js from './fixtures/javascript/behavior.js';
import * as ts from './fixtures/typescript/behavior.ts';

for (const api of [js, ts]) {
  assert.equal(api.unchanged('public'), 'public');
  assert.equal(api.unchanged('secret'), 'denied');
  assert.equal(api.reassigned('public'), 'secret');
  assert.equal(api.alias('public'), 'public');
  assert.equal(api.ignored('secret'), 'secret');
}
assert.equal(js.mutated({scope: 'public'}).scope, 'secret');
assert.equal(js.shadowed('public', 'secret'), 'secret');
assert.equal(js.conditional('secret', false), 'secret');
console.log('13 JavaScript/TypeScript runtime witness assertions passed');
