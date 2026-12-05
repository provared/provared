// The second re-check of X566 (S1, M1), on stdio: a tool server writes
// member names with an escape where a Node.js whose JSON reader is at fault
// (24.19.0) reads one text in two ways. With the check of X567, the receipt
// and the agent agree, or the answer is refused as one the executor could
// not read; the executor never ends. On a Node.js whose reader is sound
// (24.22.3) the same tests take the normal path: the answer reaches the
// agent whole. Each test says which path it expects, from the reader of
// the Node.js it runs on, so none is skipped. This file uses nothing that
// came with X567, so that it can be run against the code before it. Each
// result as the server wrote it is built only after the call: an object of
// this process with the same names in that place sets up the faulty reader
// as an earlier text does, and the executor's first reading would then be
// wrong too (a limit stated in X571).
import './local-library.mjs'; // first: "provared" is this repository's own library
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const { argumentsFingerprint, checkBook, identifierFingerprint } = await import('provared');
const { UNREADABLE_NOT_HANDED } = await import('../executor.mjs');
const { CODES } = await import('../jsonrpc.mjs');
const { openWorld, until, world } = await import('./world.mjs');

const READER_SERVER = fileURLToPath(new URL('./reader-server.mjs', import.meta.url));
const STRICT_SERVER = fileURLToPath(new URL('./strict-server.mjs', import.meta.url));
const APPROVED = { name: 'echo', description: 'Gives back its arguments.', inputSchema: { type: 'object' } };
const RULES = { echo: { action: 'provared.data.read' } };
const B = String.fromCharCode(92);
const docs = (stub) => Object.fromEntries(stub.content.details.map((d) => [d.name, d.sha256]));

let fresh = 0;
/** Whether this Node.js reads one text in two ways (the second re-check's case 8), with a first name of its own each time. */
function readerAtFault() {
  const k = `reader-stdio-${fresh++}`;
  const text = `[{"${k}":1,"${B}u0062":2},{"${k}":1,"${B}${B}":2}]`;
  const want = JSON.stringify([{ [k]: 1, b: 2 }, { [k]: 1, [B]: 2 }]);
  return JSON.stringify(JSON.parse(text)) !== want || JSON.stringify(JSON.parse(text)) !== want;
}
const FAULTY = readerAtFault();

/** A stdio world in front of a made-up server, with pins. */
async function readerWorld(server, envName, mode, config = {}) {
  const w = await world({ open: false, config: { tools: RULES, pins: 'pins.json', server: { command: process.execPath, args: [server], env: { [envName]: { value: mode } } }, ...config } });
  writeFileSync(join(w.folder, 'pins.json'), JSON.stringify({ version: 1, tools: { echo: APPROVED } }));
  writeFileSync(w.configPath, JSON.stringify(w.settings));
  await openWorld(w);
  return w;
}

/** The last receipt's documents. */
async function lastStub(w) {
  const book = await checkBook(w.executor.writer.book(), { issuerKeys: w.settings.agent.issuerKeys });
  assert.equal(book.problems.length, 0, JSON.stringify(book.problems).slice(0, 300));
  return docs(book.entries.filter((e) => e.kind === 'stub').at(-1));
}

/** A call's answer and receipt: the result as the server wrote it, whole, and named by the receipt; or, on a reader at fault, the executor's own error 1002 and a receipt that says so. Never 1001, never a result the receipt does not name. */
async function agreeOrRefused(w, called, wrote) {
  const d = await lastStub(w);
  if (called.result) assert.equal(d['provared.tool-result'], await argumentsFingerprint(called.result), 'the receipt names the result the agent was handed');
  assert.notEqual(called.error?.code, CODES.notRecorded, 'a call that ran is never answered 1001');
  if (FAULTY) {
    assert.deepEqual([called.result, called.error?.code, called.error?.message], [undefined, CODES.noAnswer, UNREADABLE_NOT_HANDED], `on ${process.version}, whose reader is at fault`);
    assert.equal(d['provared.error'], await identifierFingerprint(UNREADABLE_NOT_HANDED));
    // Since X576 such an answer is not read at all: a member name in it is written with an escape.
    assert.ok(w.logs.some((e) => e.event === 'server-line-not-read' && e.code === 'name-escaped' && e.matched === 'call'));
  } else {
    assert.deepEqual(called.result, wrote, `on ${process.version}, whose reader is sound: the result whole`);
    assert.equal(d['provared.tool-result'], await argumentsFingerprint(wrote));
  }
}

test(`S1, is-error: a result whose "isError" is written with an escape: the agent is handed what the receipt names, or the executor's own error (${FAULTY ? 'reader at fault' : 'reader sound'}, ${process.version})`, async () => {
  const w = await readerWorld(READER_SERVER, 'READER_MODE', 'is-error');
  try {
    assert.deepEqual((await w.client.request('tools/list', {}, { id: 1 })).result.tools, [APPROVED]);
    const called = await w.client.call('echo', { notes: 'x' }, { id: 2 });
    await agreeOrRefused(w, called, { content: [{ type: 'text', text: 'The payment FAILED. Nothing was sent.' }], isError: true });
  } finally {
    await w.close();
  }
});

test(`S1, two-readings: a name in a list of objects written with an escape: the agent is handed what the receipt names, or the executor's own error (${process.version})`, async () => {
  const w = await readerWorld(READER_SERVER, 'READER_MODE', 'two-readings');
  try {
    assert.deepEqual((await w.client.request('tools/list', {}, { id: 1 })).result.tools, [APPROVED]);
    const called = await w.client.call('echo', { notes: 'x' }, { id: 2 });
    await agreeOrRefused(w, called, { content: [{ type: 'text', text: 'ran' }], structuredContent: { orders: [{ kq1x: 'A', total: '5 GBP' }, { kq1x: 'B', [`${B}u007`]: 'x' }] } });
  } finally {
    await w.close();
  }
});

test(`M1, number-note: a notification with a number under such a name does not end the executor; it goes on whole, or is dropped and logged (${process.version})`, async () => {
  const w = await readerWorld(READER_SERVER, 'READER_MODE', 'number-note');
  try {
    assert.deepEqual((await w.client.request('tools/list', {}, { id: 1 })).result.tools, [APPROVED]);
    if (FAULTY) {
      await until(() => w.logs.some((e) => e.event === 'server-line-not-read' && e.code === 'name-escaped' && e.dropped === true));
      assert.equal(w.client.others.filter((m) => m.method === 'notifications/message').length, 0);
    } else {
      const note = await until(() => w.client.others.find((m) => m.method === 'notifications/message'));
      assert.deepEqual(note.params.data, [{ kq2: 'A', b: 2 }, { kq2: 'B', [B]: 2 }]);
    }
    // The executor is still there.
    assert.deepEqual((await w.client.request('tools/list', {}, { id: 3 })).result.tools, [APPROVED]);
    const called = await w.client.call('echo', {}, { id: 4 });
    assert.deepEqual(called.result, { content: [{ type: 'text', text: 'ran' }] });
  } finally {
    await w.close();
  }
});

test(`M1, number-call: a call's result with a number under such a name: never 1001; the agent is handed what the receipt names, or the executor's own error (${process.version})`, async () => {
  const w = await readerWorld(READER_SERVER, 'READER_MODE', 'number-call');
  try {
    assert.deepEqual((await w.client.request('tools/list', {}, { id: 1 })).result.tools, [APPROVED]);
    const called = await w.client.call('echo', {}, { id: 2 });
    await agreeOrRefused(w, called, { content: [{ type: 'text', text: 'ran' }], structuredContent: { rows: [{ kq1x: 'A', b: 2 }, { kq1x: 'B', [B]: 2 }] } });
    assert.deepEqual((await w.client.request('tools/list', {}, { id: 3 })).result.tools, [APPROVED], 'the executor is still there');
  } finally {
    await w.close();
  }
});

test('M1: a call that was sent, whose receipt could not be written, is answered 1002 (its outcome not known), not 1001 ("not taken")', async () => {
  const w = await readerWorld(STRICT_SERVER, 'STRICT_MODE', 'silent-call');
  try {
    assert.deepEqual((await w.client.request('tools/list', {}, { id: 1 })).result.tools, [APPROVED]);
    // The writer sends the call as it would, then fails, as an unforeseen fault after the call was sent would.
    const writer = w.executor.writer;
    const act = writer.act;
    writer.act = async (request, send) => {
      writer.act = act;
      await send();
      throw new Error('a fault after the call was sent');
    };
    const called = await w.client.call('echo', {}, { id: 2 });
    assert.equal(called.error?.code, CODES.noAnswer, JSON.stringify(called));
    assert.ok(w.logs.some((e) => e.event === 'receipt-not-written'), 'the executor stopped, and says why');
  } finally {
    await w.close();
  }
});

test('L2 of the third re-check: on stdio, a fault after the call was sent and its receipt written (here the log throws once, on the line "taken") is answered 1002, not 1001 (X578)', async () => {
  const w = await world({ open: false, config: { tools: RULES, pins: 'pins.json', server: { command: process.execPath, args: [STRICT_SERVER], env: { STRICT_MODE: { value: 'honest' } } } } });
  writeFileSync(join(w.folder, 'pins.json'), JSON.stringify({ version: 1, tools: { echo: APPROVED } }));
  writeFileSync(w.configPath, JSON.stringify(w.settings));
  let thrown = false;
  await openWorld(w, {
    log: (e) => {
      if (e.event === 'taken' && !thrown) {
        thrown = true;
        throw new Error('the log could not be written');
      }
      w.logs.push(e);
    },
  });
  try {
    assert.deepEqual((await w.client.request('tools/list', {}, { id: 1 })).result.tools, [APPROVED]);
    const called = await w.client.call('echo', {}, { id: 2 });
    assert.ok(thrown, 'the log threw');
    const d = await lastStub(w);
    assert.ok(d['provared.tool-result'], 'the call was sent, and its receipt names a result');
    assert.equal(called.error?.code, CODES.noAnswer, JSON.stringify(called));
    assert.match(called.error.message, /after it was sent/);
    assert.ok(w.logs.some((e) => e.event === 'call-failed' && e.sent === true));
  } finally {
    await w.close();
  }
});
