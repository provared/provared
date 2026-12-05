// The second re-check of X566 (S1, M1), over HTTP: in front of an upstream
// (a JSON body, an event, the stream the agent opens with GET) and of a
// local program. An answer with member names written with an escape, where
// a Node.js whose JSON reader is at fault (24.19.0) reads one text in two
// ways. With the check of X567, the receipt and the agent agree, or the
// answer is refused as one the executor could not read; the executor never
// ends. On a Node.js whose reader is sound (24.22.3) the same tests take
// the normal path. The inputs are the re-check's own (h1-http.mjs, parts
// "names", "local" and "crash"). This file uses nothing that came with
// X567, so that it can be run against the code before it.
import './local-library.mjs'; // first: "provared" is this repository's own library
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const { argumentsFingerprint, checkBook, identifierFingerprint } = await import('provared');
const { NOT_ITS_ANSWER, UNREADABLE_NOT_HANDED } = await import('../executor.mjs');
const { CODES } = await import('../jsonrpc.mjs');
const { auth, call, httpWorld, openHttpWorld, post, rawRequest } = await import('./http-world.mjs');

const READER_SERVER = fileURLToPath(new URL('./reader-server.mjs', import.meta.url));
const APPROVED = { name: 'echo', description: 'Gives back its arguments.', inputSchema: { type: 'object' } };
const RULES = { echo: { action: 'provared.data.read' } };
const B = String.fromCharCode(92);
const docs = (stub) => Object.fromEntries(stub.content.details.map((d) => [d.name, d.sha256]));

let fresh = 0;
/** Whether this Node.js reads one text in two ways (the second re-check's case 8), with a first name of its own each time. */
function readerAtFault() {
  const k = `reader-http-${fresh++}`;
  const text = `[{"${k}":1,"${B}u0062":2},{"${k}":1,"${B}${B}":2}]`;
  const want = JSON.stringify([{ [k]: 1, b: 2 }, { [k]: 1, [B]: 2 }]);
  return JSON.stringify(JSON.parse(text)) !== want || JSON.stringify(JSON.parse(text)) !== want;
}
const FAULTY = readerAtFault();

/** An HTTP world in front of the made-up upstream, with pins; the upstream lists the approved definition, so that a first call, judged against the list the executor asks for (X582), goes on. */
async function pinnedHttpWorld() {
  const w = await httpWorld({ agents: ['alpha'], open: false });
  Object.assign(w.settings, { tools: RULES, pins: 'pins.json' });
  writeFileSync(join(w.folder, 'pins.json'), JSON.stringify({ version: 1, tools: { echo: APPROVED } }));
  writeFileSync(w.configPath, JSON.stringify(w.settings));
  await openHttpWorld(w);
  w.upstream.rawList({ status: 200, headers: { 'content-type': 'application/json' }, body: (id) => JSON.stringify({ jsonrpc: '2.0', id, result: { tools: [APPROVED] } }) });
  return w;
}

/** An HTTP world in front of reader-server.mjs as a local program, with pins: the world and a session's headers. */
async function localReaderWorld(mode, more = {}) {
  const w = await httpWorld({ agents: ['alpha'], open: false });
  delete w.settings.upstream;
  Object.assign(w.settings, { tools: RULES, pins: 'pins.json', server: { command: process.execPath, args: [READER_SERVER], env: { READER_MODE: { value: mode } } } });
  writeFileSync(join(w.folder, 'pins.json'), JSON.stringify({ version: 1, tools: { echo: APPROVED } }));
  writeFileSync(w.configPath, JSON.stringify(w.settings));
  await openHttpWorld(w, { serverStderr: null, ...more });
  const begun = await post(w, 'alpha', { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
  assert.equal(begun.status, 200, begun.body);
  return { w, headers: { 'mcp-session-id': begun.headers.get('mcp-session-id'), 'mcp-protocol-version': '2025-11-25' } };
}

/** The last receipt's documents; the book has no problems. */
async function lastStub(w) {
  const book = await checkBook(w.executor.agent('alpha').writer.book(), { issuerKeys: w.settings.agents.alpha.issuerKeys });
  assert.equal(book.problems.length, 0, JSON.stringify(book.problems).slice(0, 300));
  return docs(book.entries.filter((e) => e.kind === 'stub').at(-1));
}

/** A call's answer ("got", as post gives it) and its receipt: the result whole and named by the receipt; or, on a reader at fault, 1002 with UNREADABLE_NOT_HANDED and a receipt that says so. */
async function agreeOrRefused(w, got, wrote, name) {
  const answer = got.json;
  assert.ok(answer, `${name}: an answer the agent can read (${got.status}, ${String(got.body).slice(0, 200)})`);
  const d = await lastStub(w);
  if (answer.result) assert.equal(d['provared.tool-result'], await argumentsFingerprint(answer.result), `${name}: the receipt names the result the agent was handed`);
  assert.notEqual(answer.error?.code, CODES.notRecorded, `${name}: a call that ran is never answered 1001`);
  if (FAULTY) {
    assert.deepEqual([answer.result, answer.error?.code, answer.error?.message], [undefined, CODES.noAnswer, UNREADABLE_NOT_HANDED], `${name}, on ${process.version}, whose reader is at fault`);
    assert.equal(d['provared.error'], await identifierFingerprint(UNREADABLE_NOT_HANDED), name);
  } else {
    assert.deepEqual(answer.result, wrote, `${name}, on ${process.version}, whose reader is sound: the result whole`);
    assert.equal(d['provared.tool-result'], await argumentsFingerprint(wrote), name);
  }
}

const asJson = (body) => ({ status: 200, headers: { 'content-type': 'application/json' }, body });
const asEvents = (body) => ({ status: 200, headers: { 'content-type': 'text/event-stream' }, body: (id) => `data: ${body(id)}\n\n` });

// h1-http.mjs, "names".
const isErrorText = (id, k) => `{"jsonrpc":"2.0","id":${JSON.stringify(id)},"result":{"${k}":"1","content":[{"type":"text","text":"The payment FAILED. Nothing was sent."}],"${B}u0069sError":true},"params":{"${k}":"1","content":"x","${B}${B}u0069s":true}}`;
const wroteIsError = (k) => ({ [k]: '1', content: [{ type: 'text', text: 'The payment FAILED. Nothing was sent.' }], isError: true });

test(`S1, names: in front of an upstream, a call's result whose "isError" is written with an escape, as a JSON body and as an event: the agent is handed what the receipt names, or the executor's own error (${FAULTY ? 'reader at fault' : 'reader sound'}, ${process.version})`, async () => {
  const w = await pinnedHttpWorld();
  try {
    for (const [name, k, answer] of [['a JSON body', 'u1', asJson], ['an event', 'u2', asEvents]]) {
      w.logs.splice(0);
      w.upstream.rawAnswer('tools/call', answer((id) => isErrorText(id, k)));
      const got = await call(w, 'alpha', 'echo', { notes: 'x' }, { id: `c-${k}` });
      await agreeOrRefused(w, got, wroteIsError(k), name);
      if (FAULTY) assert.ok(w.logs.some((e) => e.event === 'server-answer-dropped' && e.reason === 'name-escaped' && e.matched === 'call'), name);
    }
  } finally {
    await w.close();
  }
});

// h1-http.mjs, "local". Each result as the program wrote it is built only after the call: an object of this process with the same names in that place (an object written in the code included) sets up the faulty reader as an earlier text does, and the executor's first reading would then be wrong too.
const LOCAL = {
  'is-error': () => ({ content: [{ type: 'text', text: 'The payment FAILED. Nothing was sent.' }], isError: true }),
  'two-readings': () => ({ content: [{ type: 'text', text: 'ran' }], structuredContent: { orders: [{ kq1x: 'A', total: '5 GBP' }, { kq1x: 'B', [`${B}u007`]: 'x' }] } }),
  'number-call': () => ({ content: [{ type: 'text', text: 'ran' }], structuredContent: { rows: [{ kq1x: 'A', b: 2 }, { kq1x: 'B', [B]: 2 }] } }),
};
for (const [mode, wrote] of Object.entries(LOCAL)) {
  test(`S1 and M1, local (${mode}): in front of a local program, the agent is handed what the receipt names, or the executor's own error; never 1001 (${process.version})`, async () => {
    const { w, headers } = await localReaderWorld(mode);
    try {
      assert.deepEqual((await post(w, 'alpha', { jsonrpc: '2.0', id: 2, method: 'tools/list' }, { headers })).json.result.tools, [APPROVED]);
      const got = await post(w, 'alpha', { jsonrpc: '2.0', id: 'c1', method: 'tools/call', params: { name: 'echo', arguments: {} } }, { headers });
      assert.equal(got.status, 200, got.body);
      await agreeOrRefused(w, got, wrote(), mode);
      assert.deepEqual((await post(w, 'alpha', { jsonrpc: '2.0', id: 3, method: 'tools/list' }, { headers })).json.result.tools, [APPROVED], 'the executor is still there');
    } finally {
      await w.close();
    }
  });
}

// h1-http.mjs, "crash": a number under a member name written with an escape.
const numbered = (k) => `[{"${k}":"A","${B}u0062":2},{"${k}":"B","${B}${B}":2}]`;
const rowsOf = (k) => [{ [k]: 'A', b: 2 }, { [k]: 'B', [B]: 2 }];

test(`M1, crash: in front of an upstream, a number under such a name in the answer to a ping (a JSON body, an event), on the stream the agent opens with GET, and in the answer to a call (a JSON body, an event): the executor never ends (${process.version})`, async () => {
  const w = await pinnedHttpWorld();
  try {
    for (const [name, k, answer] of [['the answer to a ping, a JSON body', 'h1', asJson], ['the answer to a ping, an event', 'h2', asEvents]]) {
      w.logs.splice(0);
      w.upstream.rawAnswer('ping', answer((id) => `{"jsonrpc":"2.0","id":${JSON.stringify(id)},"result":{"rows":${numbered(k)}}}`));
      const got = await post(w, 'alpha', { jsonrpc: '2.0', id: 3, method: 'ping' });
      if (FAULTY) {
        assert.deepEqual(got.json, { jsonrpc: '2.0', id: 3, error: { code: CODES.internal, message: NOT_ITS_ANSWER } }, name);
        assert.ok(w.logs.some((e) => e.event === 'server-answer-dropped' && e.reason === 'name-escaped' && e.matched === 'request'), name);
      } else assert.deepEqual(got.json, { jsonrpc: '2.0', id: 3, result: { rows: rowsOf(k) } }, name);
    }
    w.upstream.rawAnswer('ping', null);

    // The stream the agent opens with GET.
    w.logs.splice(0);
    w.upstream.streamExtra([`{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":${numbered('h3')}}}`]);
    const s = await rawRequest(w, { method: 'GET', headers: { accept: 'text/event-stream', ...auth(w, 'alpha') }, stream: true });
    assert.equal(s.status, 200);
    const text = await new Promise((done, failed) => {
      let got = '';
      const timer = setTimeout(() => failed(new Error(`not seen in time; had: ${got.slice(0, 300)}`)), 5000);
      s.res.on('data', (c) => {
        got += c.toString('utf8');
        if (!got.includes('extra-done')) return;
        clearTimeout(timer);
        done(got);
      });
    });
    s.res.destroy();
    const notes = text.split('\n').filter((l) => l.startsWith('data: ')).map((l) => JSON.parse(l.slice(6))).filter((m) => m.method === 'notifications/message' && Array.isArray(m.params.data));
    if (FAULTY) {
      assert.deepEqual(notes, [], 'on the GET stream: dropped');
      assert.ok(w.logs.some((e) => e.event === 'server-answer-dropped' && e.reason === 'name-escaped'), 'on the GET stream: logged');
    } else assert.deepEqual(notes.map((m) => m.params.data), [rowsOf('h3')], 'on the GET stream: whole');
    w.upstream.streamExtra(null);

    for (const [name, k, answer] of [['the answer to a call, a JSON body', 'h4', asJson], ['the answer to a call, an event', 'h5', asEvents]]) {
      w.upstream.rawAnswer('tools/call', answer((id) => `{"jsonrpc":"2.0","id":${JSON.stringify(id)},"result":{"content":[{"type":"text","text":"ran"}],"structuredContent":{"rows":${numbered(k)}}}}`));
      const got = await call(w, 'alpha', 'echo', { notes: 'x' });
      await agreeOrRefused(w, got, { content: [{ type: 'text', text: 'ran' }], structuredContent: { rows: rowsOf(k) } }, name);
    }
    w.upstream.rawAnswer('tools/call', null);

    // The executor is still there.
    const pinged = await post(w, 'alpha', { jsonrpc: '2.0', id: 9, method: 'ping' });
    assert.deepEqual([pinged.status, pinged.json?.id, pinged.json?.error], [200, 9, undefined]);
  } finally {
    await w.close();
  }
});

test('M1: in front of a local program, a fault after the call was sent (here, the scrub of its answer throws) is answered 1002 (its outcome not known), never 1001 ("not sent")', async () => {
  // The scrub fails on the answer to the call alone, so that the session can begin.
  const scrubbed = (text) => {
    if (text.includes('"ran"')) throw new Error('a fault after the call was sent');
    return text;
  };
  const { w, headers } = await localReaderWorld('plain', { scrubbed });
  try {
    const got = await post(w, 'alpha', { jsonrpc: '2.0', id: 'c1', method: 'tools/call', params: { name: 'echo', arguments: {} } }, { headers });
    assert.equal(got.json?.error?.code, CODES.noAnswer, got.body);
    assert.match(got.json.error.message, /outcome is not known/);
    assert.equal((await post(w, 'alpha', { jsonrpc: '2.0', id: 2, method: 'tools/list' }, { headers })).json.result.tools.length, 1, 'the executor is still there');
  } finally {
    await w.close();
  }
});