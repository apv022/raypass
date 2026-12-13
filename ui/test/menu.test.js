// Tests for the item menu model, keyboard focus and vault sessions in ui/lib.js (pure
// functions). Every item here is synthetic.
import { test, assert } from '/kit/testing.js';
import * as L from '../lib.js';

const login = { id: 'a1', type: 'login', name: 'Example login', user: 'sample-user', has_totp: true, fav: false };
const ids = (menu) => menu.map((m) => (m.separator ? '-' : m.id));

test('itemMenu: a login offers copy, edit, favourite and trash, in that order', () => {
  assert.deepEqual(ids(L.itemMenu(login)), ['copy-user', 'copy-pass', 'copy-code', '-', 'edit', 'fav', '-', 'trash']);
  assert.equal(L.itemMenu(login).find((m) => m.id === 'fav').label, 'Add to Favourites');
  assert.equal(L.itemMenu({ ...login, fav: true }).find((m) => m.id === 'fav').label, 'Remove from Favourites');
  assert.ok(L.itemMenu(login).find((m) => m.id === 'trash').danger);
});

test('itemMenu: copy entries follow what the row has', () => {
  assert.deepEqual(ids(L.itemMenu({ ...login, user: '', has_totp: false })), ['copy-pass', '-', 'edit', 'fav', '-', 'trash']);
  for (const type of ['note', 'card', 'identity', 'wallet']) {
    assert.deepEqual(ids(L.itemMenu({ id: 'b', type, name: 'Sample' })), ['edit', 'fav', '-', 'trash'], type);
  }
});

test('itemMenu: a trashed item offers restore and delete only', () => {
  assert.deepEqual(ids(L.itemMenu({ ...login, trashed: 1700000000000 })), ['restore', '-', 'purge']);
  assert.deepEqual(L.itemMenu(null), []);
  assert.deepEqual(L.itemMenu(undefined), []);
});

test('itemMenu: built from the list row alone (no secret field is read)', () => {
  // A row never has secrets; a proxy proves the menu does not look for them either.
  const seen = new Set();
  const row = new Proxy({ ...login, trashed: 0 }, { get(t, k) { seen.add(k); return t[k]; } });
  L.itemMenu(row);
  for (const k of ['pass', 'totp', 'number', 'cvv', 'seed', 'passphrase', 'privkey', 'notes', 'fields']) assert.ok(!seen.has(k), k);
});

test('itemMenu: no bulk entries (selection is single-item)', () => {
  for (const m of L.itemMenu(login)) if (!m.separator) assert.ok(!/all|selected|items/i.test(m.label), m.label);
});

test('opensMenu: the Menu key and Shift+F10 only', () => {
  assert.ok(L.opensMenu({ key: 'ContextMenu' }));
  assert.ok(L.opensMenu({ key: 'F10', shiftKey: true }));
  assert.ok(!L.opensMenu({ key: 'F10' }));
  assert.ok(!L.opensMenu({ key: 'F10', shiftKey: true, ctrlKey: true }));
  assert.ok(!L.opensMenu({ key: 'ContextMenu', altKey: true }));
  assert.ok(!L.opensMenu({ key: 'ContextMenu', metaKey: true }));
  assert.ok(!L.opensMenu({ key: 'Enter' }));
  assert.ok(!L.opensMenu(null));
});

test('focusAfter: keeps the focused row, else the one now in its place', () => {
  const before = ['a', 'b', 'c', 'd'];
  assert.equal(L.focusAfter(before, before, 'c'), 'c');
  assert.equal(L.focusAfter(before, ['a', 'b', 'd'], 'c'), 'd', 'deleted: the next row');
  assert.equal(L.focusAfter(before, ['a', 'b'], 'd'), 'b', 'last one deleted: the previous row');
  assert.equal(L.focusAfter(before, ['a', 'd'], 'b'), 'd', 'filtered: the next row still listed');
  assert.equal(L.focusAfter(before, ['x', 'y'], 'b'), 'y', 'nothing of the old list left: the row at its position');
  assert.equal(L.focusAfter(before, ['x'], 'd'), 'x', 'nothing left, shorter list: the last row');
  assert.equal(L.focusAfter(before, [], 'b'), null, 'empty list');
  assert.equal(L.focusAfter([], ['a'], 'zz'), 'a', 'unknown id: the first row');
  assert.equal(L.focusAfter(before, ['b', 'a'], ''), 'b', 'no id: the first row');
});

test('session: a guard turns false at the next bump and stays false', () => {
  const s = L.makeSession();
  const g1 = s.guard();
  assert.ok(g1());
  assert.equal(s.bump(), 1);
  assert.ok(!g1());
  const g2 = s.guard();
  assert.ok(g2());
  s.bump(); s.bump();
  assert.ok(!g1() && !g2());
  assert.equal(s.epoch, 3);
  assert.ok(s.guard()());
});
