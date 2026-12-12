// The reading of the pins file while the executor runs, piece by piece
// (DESIGN.md X669 to X676): what counts as a change of the file, a file that
// cannot be opened, a file that changes again while it is read, what an
// unchanged approval keeps, the agent's lines held meanwhile, and what a
// denial names. Nothing leaves this computer.

import './local-library.mjs'; // first: "provared" is this repository's own library
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import { join } from 'node:path';
import { test } from 'node:test';

const { PINS_READ_WAIT_MS, PINS_RETRY_PAUSE_MS, loadPins } = await import('../pins.mjs');
const { MAX_HELD_LINES, callCore, inOrder } = await import('../executor.mjs');
const { pause, tempFolder } = await import('./world.mjs');

const tool = (name, description) => ({ name, description, inputSchema: { type: 'object' } });
const pinsText = (description, more = {}) => JSON.stringify({ version: 1, tools: { echo: tool('echo', description), order: tool('order', 'Places an order.') }, ...more });
const described = (pins) => pins.definitions.get('echo')?.definition.description ?? null;

let replaced = 0;
/** Write the pins file as the command does: a temporary file, then renamed over the old one. */
function replacePins(file, text) {
  const temporary = `${file}.${process.pid}.${replaced++}.tmp`;
  fs.writeFileSync(temporary, text);
  fs.renameSync(temporary, file);
}

/** Put stand-ins in place of functions of node:fs, for the modules that imported them by name too. Gives the function that puts the real ones back. */
function withFs(standIns) {
  const real = Object.fromEntries(Object.keys(standIns).map((k) => [k, fs[k]]));
  Object.assign(fs, Object.fromEntries(Object.entries(standIns).map(([k, make]) => [k, make(real[k])])));
  syncBuiltinESMExports();
  return () => {
    Object.assign(fs, real);
    syncBuiltinESMExports();
  };
}

/** A pins file in a folder of its own, loaded: {file, pins, logs, log}. */
async function loaded(text = pinsText('First.')) {
  const file = join(tempFolder(), 'pins.json');
  fs.writeFileSync(file, text);
  const pins = await loadPins(file);
  const logs = [];
  return { file, pins, logs, log: (l) => logs.push(l) };
}

const busy = () => Object.assign(new Error('EBUSY: resource busy or locked'), { code: 'EBUSY' });

test('a pins file that cannot be opened for a moment is tried again for up to 2 seconds, and read', async () => {
  const { file, pins, logs, log } = await loaded();
  replacePins(file, pinsText('Second.'));
  let fails = 2;
  const restore = withFs({ openSync: (real) => (p, ...rest) => {
    if (p === file && fails > 0) {
      fails--;
      throw busy();
    }
    return real(p, ...rest);
  } });
  try {
    await pins.upToDate(log);
  } finally {
    restore();
  }
  assert.equal(fails, 0);
  assert.equal(described(pins), 'Second.');
  assert.deepEqual(logs.map((l) => l.event), ['pins-read']);
});

test('a pins file that cannot be opened for longer than 2 seconds approves nothing and is not taken as read: the same file is tried again, once and with no wait, at the first look a second or more later, and a changed one at once', async () => {
  const { file, pins, logs, log } = await loaded();
  replacePins(file, pinsText('Second.'));
  let held = true;
  let opens = 0;
  const restore = withFs({ openSync: (real) => (p, ...rest) => {
    if (p === file) {
      opens++;
      if (held) throw busy();
    }
    return real(p, ...rest);
  } });
  try {
    let started = Date.now();
    await pins.upToDate(log);
    assert.ok(Date.now() - started >= PINS_READ_WAIT_MS - 50, 'tried for 2 seconds');
    assert.equal(pins.definitions.size, 0, 'nothing is approved');
    assert.deepEqual(logs.map((l) => l.event), ['pins-not-read']);
    assert.match(logs[0].reason, /could not be read \(EBUSY\)/);
    // Within the pause the same file is not tried again.
    let before = opens;
    assert.equal(pins.refresh(log), null);
    assert.equal(opens, before);
    // After the pause, still held: one open, with no wait, and no second log line.
    await pause(PINS_RETRY_PAUSE_MS + 50);
    before = opens;
    started = Date.now();
    await pins.upToDate(log);
    assert.ok(Date.now() - started < 500, `no wait: ${Date.now() - started} ms`);
    assert.equal(opens, before + 1);
    assert.equal(logs.length, 1);
    assert.equal(pins.definitions.size, 0);
    // Let go, with no change to the file: read at the first look after the pause.
    held = false;
    assert.equal(pins.refresh(log), null, 'within the pause');
    await pause(PINS_RETRY_PAUSE_MS + 50);
    await pins.upToDate(log);
    assert.equal(described(pins), 'Second.');
    assert.deepEqual(logs.map((l) => l.event), ['pins-not-read', 'pins-read']);
    // Held again, and then changed within the pause: the new file is read at once.
    held = true;
    replacePins(file, pinsText('Third.'));
    await pins.upToDate(log);
    assert.equal(pins.definitions.size, 0);
    held = false;
    replacePins(file, pinsText('Fourth.'));
    await pins.upToDate(log);
    assert.equal(described(pins), 'Fourth.');
    assert.deepEqual(logs.map((l) => l.event), ['pins-not-read', 'pins-read', 'pins-not-read', 'pins-read']);
  } finally {
    restore();
  }
});

test('a pins file taken away is tried again, once each pause, with no wait, until one is put back; one put back is read at once', async () => {
  const { file, pins, logs, log } = await loaded();
  fs.rmSync(file);
  await pins.upToDate(log);
  assert.equal(pins.definitions.size, 0);
  assert.match(logs[0].reason, /missing or empty/);
  await pause(PINS_RETRY_PAUSE_MS + 50);
  const started = Date.now();
  await pins.upToDate(log);
  assert.ok(Date.now() - started < 500, `no wait: ${Date.now() - started} ms`);
  assert.equal(logs.length, 1, 'logged once');
  fs.writeFileSync(file, pinsText('Back.'));
  await pins.upToDate(log);
  assert.equal(described(pins), 'Back.');
});

/** A stand-in for readFileSync that, the first time the pins file is read through a handle once "arm" is called, writes "text" to it in place as the read ends, while the handle is still open (Windows refuses a rename over an open file). */
function replacedWhileRead(file, text) {
  let armed = false;
  const restore = withFs({ readFileSync: (real) => (p, ...rest) => {
    const out = real(p, ...rest);
    if (armed && typeof p === 'number') {
      armed = false;
      fs.writeFileSync(file, text);
    }
    return out;
  } });
  return { arm: () => (armed = true), restore };
}

test('the figures kept are those of the file read, through its own handle: a file written again while it is read is read again at the next look', async () => {
  const { file, pins, log } = await loaded();
  replacePins(file, pinsText('Second.'));
  const during = replacedWhileRead(file, pinsText('Third, written while the second was read.'));
  try {
    during.arm();
    await pins.refresh(log);
    assert.equal(described(pins), 'Second.');
    const again = pins.refresh(log);
    assert.notEqual(again, null, 'the file written since is not the one read');
    await again;
    assert.equal(described(pins), 'Third, written while the second was read.');
  } finally {
    during.restore();
  }
});

test('upToDate: where the file changes again while it is read, it is read again before the request goes on (X673)', async () => {
  const { file, pins, logs, log } = await loaded();
  replacePins(file, pinsText('Second.'));
  const during = replacedWhileRead(file, pinsText('Third, written while the second was read.'));
  try {
    during.arm();
    await pins.upToDate(log);
    assert.equal(described(pins), 'Third, written while the second was read.');
    assert.equal(logs.filter((l) => l.event === 'pins-read').length, 2);
    assert.equal(pins.refresh(log), null);
  } finally {
    during.restore();
  }
});

test('a pins file written in place at the same size is read again where its times changed', async () => {
  const { file, pins, log } = await loaded(pinsText('Fist.'));
  const inode = fs.statSync(file).ino;
  fs.writeFileSync(file, pinsText('Fizz.'));
  // Its time set clearly apart, so that the test does not hang on the size of the clock's step.
  const then = new Date(Date.now() - 3600000);
  fs.utimesSync(file, then, then);
  assert.equal(fs.statSync(file).ino, inode);
  const again = pins.refresh(log);
  assert.notEqual(again, null);
  await again;
  assert.equal(described(pins), 'Fizz.');
});

test('a pins file put in place by a rename, at the same size and with the same times, is read again: the file number tells it apart', async () => {
  // Times the same for every file, as on a file system whose clock did not move between two writes.
  const sameTimes = (real) => (...args) => {
    const s = real(...args);
    return s && args[1]?.bigint ? { dev: s.dev, ino: s.ino, size: s.size, mtimeNs: 1n, ctimeNs: 1n } : s;
  };
  const restore = withFs({ statSync: sameTimes, fstatSync: sameTimes });
  try {
    const { file, pins, log } = await loaded(pinsText('Fist.'));
    replacePins(file, pinsText('Fizz.'));
    const again = pins.refresh(log);
    assert.notEqual(again, null);
    await again;
    assert.equal(described(pins), 'Fizz.');
  } finally {
    restore();
  }
});

test('an approval read again unchanged keeps its entry, the same object, so that what the agent was listed under it still counts; a changed one does not (X670)', async () => {
  const { file, pins, log } = await loaded();
  const echo = pins.definitions.get('echo');
  const order = pins.definitions.get('order');
  replacePins(file, JSON.stringify({ version: 1, tools: { echo: tool('echo', 'First.'), order: tool('order', 'Places an order, now in pence.') } }));
  await pins.upToDate(log);
  assert.equal(pins.definitions.get('echo'), echo);
  assert.notEqual(pins.definitions.get('order'), order);
});

test('stdio: lines that come while the pins file is read are handed on in order however many, through two waits; while 1,000 wait, no more is read from the agent (X676)', async () => {
  const input = new EventEmitter();
  let paused = false;
  let pauses = 0;
  Object.assign(input, { pause: () => ((paused = true), pauses++), resume: () => (paused = false), isPaused: () => paused });
  const handed = [];
  const waited = new Set();
  const releases = [];
  const lines = inOrder({
    onLine: (line) => {
      if ((line === 'a' || line === 'b') && !waited.has(line)) {
        waited.add(line);
        return new Promise((done) => releases.push(done));
      }
      handed.push(line);
    },
    onEnd: () => handed.push('end'),
  }, input);
  const COUNT = 300000;
  const sent = ['a', 'b'];
  for (let i = 0; i < COUNT; i++) sent.push(`l${i}`);
  for (const line of sent) lines.onLine(line);
  lines.onEnd();
  assert.ok(MAX_HELD_LINES <= 1000);
  assert.equal(paused, true, 'no more is read while the lines wait');
  assert.equal(handed.length, 0);
  releases.shift()();
  await pause(10);
  assert.deepEqual(handed, ['a'], 'the second wait holds the rest');
  assert.equal(paused, true);
  releases.shift()();
  await pause(10);
  assert.equal(handed.length, COUNT + 3);
  assert.deepEqual(handed.slice(0, 3), ['a', 'b', 'l0']);
  assert.equal(handed.at(-2), `l${COUNT - 1}`);
  assert.equal(handed.at(-1), 'end');
  assert.equal(paused, false, 'read again once all were handed on');
  assert.ok(pauses >= 1);
});

/** A stand-in agent for denyPinned alone: its log, its copy's notes, and the requests its writer was given. */
function fakeAgent() {
  const a = { logs: [], notes: [], asked: [], pinned: new Map(), pinnedSeen: new Map(), pinnedUnapproved: new Set(), denialsOverLimitLogged: null };
  Object.assign(a, {
    log: (e) => a.logs.push(e),
    copy: { note: (n) => a.notes.push(n) },
    writer: { deny: (request, options) => (a.asked.push({ request, options }), Promise.resolve({ written: true, fingerprint: 'f'.repeat(64) })) },
    about: { fingerprint: 'slip' },
    inTurn: (f) => f(),
    sealInDoubt: () => false,
    save: () => {},
  });
  return a;
}

test('a refused prompts/get: the denial names the approved definition it was judged by, not the one read since; one judged by no approval names none (X670)', async () => {
  const GREET = { name: 'greet', description: 'A greeting.' };
  const readSince = { definition: { ...GREET, description: 'Another greeting.' }, fingerprint: 'a'.repeat(64) };
  const judgedBy = { definition: GREET, fingerprint: 'c'.repeat(64) };
  const pins = { others: { prompt: new Map([['greet', readSince]]), resource: new Map(), template: new Map() } };
  const core = callCore({ settings: { service: 'executor', denialsPerHour: 600 }, content: { fingerprint: 'b'.repeat(64) }, pins, executorKeys: { privateKeys: [] }, now: Date.now });
  const ask = { jsonrpc: '2.0', id: 1, method: 'prompts/get', params: { name: 'greet' } };
  const named = (a) => a.asked[0].request.details.filter((d) => d.name === 'executor.prompt').map((d) => d.sha256);
  const judged = fakeAgent();
  await core.denyPinned(judged, ask, { code: 'prompt-changed', message: 'Changed.', kind: 'prompt', name: 'greet', pin: judgedBy });
  assert.deepEqual(named(judged), ['c'.repeat(64)]);
  const none = fakeAgent();
  await core.denyPinned(none, ask, { code: 'prompt-changed', message: 'Not approved.', kind: 'prompt', name: 'greet', pin: null });
  assert.deepEqual(named(none), []);
});
