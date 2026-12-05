// The third re-check of X566 (S1, fix 3), with its own inputs: on a Node.js
// whose JSON reader fails the start's test (24.19.0), one answer can set the
// reader up for itself, the agent can set it up with its own call, and over
// HTTP one agent can set it up for another, so that the first reading is
// wrong and the receipt and the agent agree on what no one wrote. With X576
// no message in which a member name is written with an escape is read on
// such a Node.js: the agent's is refused, the server's answer is one the
// executor could not read (1002). On a Node.js whose reader is sound
// (24.22.3) the same tests take the normal path: everything whole. Each test
// says which path it expects from the reader of the Node.js it runs on, so
// none is skipped. This file uses nothing that came with X576, so that it
// can be run against the code before it (the last test, of the words of
// the refusal and the warning, imports them inside itself). Each expected value is built only
// after the call: an object of this process with the same names in that
// place sets up a faulty reader as an earlier text does.
import './local-library.mjs'; // first: "provared" is this repository's own library
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const { argumentsFingerprint, checkBook, identifierFingerprint } = await import('provared');
const { UNREADABLE_NOT_HANDED } = await import('../executor.mjs');
const { CODES } = await import('../jsonrpc.mjs');
const { openWorld, world } = await import('./world.mjs');
const { call, httpWorld, openHttpWorld, post } = await import('./http-world.mjs');

const READER_SERVER = fileURLToPath(new URL('./reader-server.mjs', import.meta.url));
const BIN = fileURLToPath(new URL('../bin.mjs', import.meta.url));
const APPROVED = { name: 'echo', description: 'Gives back its arguments.', inputSchema: { type: 'object' } };
const RULES = { echo: { action: 'provared.data.read' } };
const B = String.fromCharCode(92);
const ESCAPED = /member name is written with an escape/;
const docs = (stub) => Object.fromEntries(stub.content.details.map((d) => [d.name, d.sha256]));

let fresh = 0;
/** Whether this Node.js reads one text in two ways (the second re-check's case 8), with a first name of its own each time. */
function readerAtFault() {
  const k = `reader-names-${fresh++}`;
  const text = `[{"${k}":1,"${B}u0062":2},{"${k}":1,"${B}${B}":2}]`;
  const want = JSON.stringify([{ [k]: 1, b: 2 }, { [k]: 1, [B]: 2 }]);
  return JSON.stringify(JSON.parse(text)) !== want || JSON.stringify(JSON.parse(text)) !== want;
}
const FAULTY = readerAtFault();
const PATH = `${FAULTY ? 'reader at fault' : 'reader sound'}, ${process.version}`;

/** A stdio world in front of reader-server.mjs in this mode, with pins. */
async function readerWorld(mode) {
  const w = await world({ open: false, config: { tools: RULES, pins: 'pins.json', server: { command: process.execPath, args: [READER_SERVER], env: { READER_MODE: { value: mode } } } } });
  writeFileSync(join(w.folder, 'pins.json'), JSON.stringify({ version: 1, tools: { echo: APPROVED } }));
  writeFileSync(w.configPath, JSON.stringify(w.settings));
  return w;
}

/** The receipts of a book, checked: there are no problems. */
async function stubsOf(bookText, issuerKeys) {
  const book = await checkBook(bookText, { issuerKeys });
  assert.equal(book.problems.length, 0, JSON.stringify(book.problems).slice(0, 300));
  return book.entries.filter((e) => e.kind === 'stub').map(docs);
}

/** On a reader at fault: the call answered 1002 with UNREADABLE_NOT_HANDED, its receipt naming that and no result. */
async function refusedAsUnreadable(answer, receipt, name) {
  assert.deepEqual([answer.result, answer.error?.code, answer.error?.message], [undefined, CODES.noAnswer, UNREADABLE_NOT_HANDED], `${name}, on ${process.version}, whose reader is at fault: ${JSON.stringify(answer).slice(0, 300)}`);
  assert.equal(receipt['provared.error'], await identifierFingerprint(UNREADABLE_NOT_HANDED), name);
  assert.equal(receipt['provared.tool-result'], undefined, name);
}

test(`S1 case 1, one-answer, stdio: one answer that sets the reader up for itself is refused as one the executor could not read, or reaches the agent whole (${PATH})`, async () => {
  const w = await readerWorld('one-answer');
  await openWorld(w);
  try {
    assert.deepEqual((await w.client.request('tools/list', {}, { id: 1 })).result.tools, [APPROVED]);
    const called = await w.client.call('echo', { ref: 'B' }, { id: 2 });
    const [receipt] = (await stubsOf(w.executor.writer.book(), w.settings.agent.issuerKeys)).slice(-1);
    assert.notEqual(called.error?.code, CODES.notRecorded);
    if (FAULTY) {
      await refusedAsUnreadable(called, receipt, 'one-answer');
      assert.ok(w.logs.some((e) => e.event === 'server-line-not-read' && e.code === 'name-escaped' && e.matched === 'call'), 'logged as a name written with an escape');
    } else {
      const wrote = { content: [{ type: 'text', text: 'The payment FAILED. Nothing was sent.' }, { content: 'x', [`${B}u0069s`]: true }], isError: true };
      assert.deepEqual(called.result, wrote, 'the result whole');
      assert.equal(receipt['provared.tool-result'], await argumentsFingerprint(wrote));
    }
  } finally {
    await w.close();
  }
});

test(`S1 case 2, agent-setup, stdio: the agent's call with a name written with an escape is refused and sent nowhere; an honest answer with "über" written as an escape is refused as one the executor could not read, or reaches the agent whole (${PATH})`, async () => {
  const w = await readerWorld('honest-escapes');
  await openWorld(w);
  try {
    assert.deepEqual((await w.client.request('tools/list', {}, { id: 1 })).result.tools, [APPROVED]);
    // The re-check's bytes: {"ref":"B","\\u00":"x"}, a name of four characters: backslash, u, 0, 0.
    const first = await w.client.call('echo', { ref: 'B', [`${B}u00`]: 'x' }, { id: 2 });
    const afterFirst = await stubsOf(w.executor.writer.book(), w.settings.agent.issuerKeys);
    if (FAULTY) {
      assert.deepEqual([first.result, first.error?.code], [undefined, CODES.invalidRequest], JSON.stringify(first).slice(0, 300));
      assert.match(first.error.message, ESCAPED);
      assert.equal(afterFirst.length, 0, 'nothing was sent, and no receipt written');
      assert.ok(w.logs.some((e) => e.event === 'client-line-refused' && e.code === 'name-escaped'));
    } else assert.equal(afterFirst.length, 1, JSON.stringify(first).slice(0, 300));
    const called = await w.client.call('echo', { ref: 'B' }, { id: 3 });
    const stubs = await stubsOf(w.executor.writer.book(), w.settings.agent.issuerKeys);
    assert.notEqual(called.error?.code, CODES.notRecorded);
    if (FAULTY) {
      assert.equal(stubs.length, 1);
      await refusedAsUnreadable(called, stubs[0], 'agent-setup');
    } else {
      const wrote = { content: [{ type: 'text', text: 'ran' }], structuredContent: { ref: 'A', über: '5 GBP' } };
      assert.deepEqual(called.result, wrote, 'the result whole: "über", as the server wrote it');
      assert.equal(stubs.at(-1)['provared.tool-result'], await argumentsFingerprint(wrote));
    }
  } finally {
    await w.close();
  }
});

test(`S1 case 3, two agents over HTTP: agent alpha's call with a name written with an escape is refused, so beta's result, receipt and arguments are not changed by it; beta's own name written with an escape is refused too (${PATH})`, async () => {
  const w = await httpWorld({ agents: ['alpha', 'beta'], open: false });
  Object.assign(w.settings, { tools: RULES, pins: 'pins.json' });
  writeFileSync(join(w.folder, 'pins.json'), JSON.stringify({ version: 1, tools: { echo: APPROVED } }));
  writeFileSync(w.configPath, JSON.stringify(w.settings));
  await openHttpWorld(w);
  // The upstream lists the approved definition, so that each agent's first call, judged against the list the executor asks for (X582), goes on.
  w.upstream.rawList({ status: 200, headers: { 'content-type': 'application/json' }, body: (id) => JSON.stringify({ jsonrpc: '2.0', id, result: { tools: [APPROVED] } }) });
  try {
    // An honest upstream whose writer writes "über" as an escape (v3-http-two-agents.mjs).
    w.upstream.rawAnswer('tools/call', { status: 200, headers: { 'content-type': 'application/json' }, body: (id) => `{"jsonrpc":"2.0","id":${JSON.stringify(id)},"result":{"content":[{"type":"text","text":"ran"}],"structuredContent":{"ref":"A","${B}u00fcber":"5 GBP"}}}` });
    const callsSent = () => w.upstream.seen.filter((s) => s.method === 'POST' && s.body?.method === 'tools/call').length;
    const book = (agent) => stubsOf(w.executor.agent(agent).writer.book(), w.settings.agents[agent].issuerKeys);

    // Alpha's one call: {"ref":"B","\\u00":"x"}.
    const alpha = await call(w, 'alpha', 'echo', { ref: 'B', [`${B}u00`]: 'x' }, { id: 'a1' });
    if (FAULTY) {
      assert.equal(alpha.status, 400, alpha.body);
      assert.equal(alpha.json?.error?.code, CODES.invalidRequest, alpha.body);
      assert.match(alpha.json.error.message, ESCAPED);
      assert.equal(callsSent(), 0, 'alpha\'s call was sent nowhere');
      assert.ok(w.logs.some((e) => e.event === 'client-message-refused' && e.code === 'name-escaped'));
    } else assert.equal(callsSent(), 1, alpha.body);

    // Beta's call, the same as when alone.
    const beta = await call(w, 'beta', 'echo', { ref: 'B' }, { id: 'b1' });
    const betaStubs = await book('beta');
    assert.equal(betaStubs.length, 1);
    if (FAULTY) {
      await refusedAsUnreadable(beta.json ?? {}, betaStubs[0], 'beta');
      assert.ok(w.logs.some((e) => e.event === 'server-answer-dropped' && e.reason === 'name-escaped' && e.matched === 'call'));
    } else {
      const wrote = { content: [{ type: 'text', text: 'ran' }], structuredContent: { ref: 'A', über: '5 GBP' } };
      assert.deepEqual(beta.json?.result, wrote, 'beta is handed "über", as the upstream wrote it');
      assert.equal(betaStubs[0]['provared.tool-result'], await argumentsFingerprint(wrote));
    }

    // Beta's own client writes "über" in its arguments as an escape.
    const before = callsSent();
    const escaped = await post(w, 'beta', null, { raw: `{"jsonrpc":"2.0","id":"b2","method":"tools/call","params":{"name":"echo","arguments":{"ref":"B","${B}u00fcber":5}}}` });
    if (FAULTY) {
      assert.equal(escaped.status, 400, escaped.body);
      assert.match(escaped.json?.error?.message ?? '', ESCAPED);
      assert.equal(callsSent(), before, 'beta\'s escaped arguments were sent nowhere');
      assert.equal((await book('beta')).length, 1, 'and no receipt written');
    } else {
      const sent = w.upstream.seen.filter((s) => s.method === 'POST' && s.body?.method === 'tools/call').at(-1);
      const args = { ref: 'B', über: 5 };
      assert.deepEqual(sent.body.params.arguments, args, 'the upstream was sent "über"');
      assert.equal((await book('beta')).at(-1)['provared.arguments'], await argumentsFingerprint(args), 'beta\'s receipt names the arguments beta wrote');
    }
  } finally {
    await w.close();
  }
});

test(`S1 in the tools command: a list whose definition holds a member name written with an escape is not read where the reader is at fault, so nothing is shown or approved from it; on a sound reader it is compared as usual (${PATH})`, async () => {
  const w = await world({ open: false, config: { tools: RULES, pins: 'pins.json' } });
  const toolsFile = join(w.folder, 'tools.json');
  // A property named a\b: any writer writes that name with an escape.
  writeFileSync(toolsFile, JSON.stringify([{ ...APPROVED, inputSchema: { type: 'object', properties: { [`a${B}b`]: { type: 'string' } } } }]));
  writeFileSync(join(w.folder, 'pins.json'), JSON.stringify({ version: 1, tools: { echo: APPROVED } }));
  w.settings.server.env.FAKE_TOOLS_FILE = { value: toolsFile };
  writeFileSync(w.configPath, JSON.stringify(w.settings));
  const r = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning', BIN, 'tools', '--config', w.configPath], { cwd: w.folder, encoding: 'utf8', timeout: 60000 });
  assert.notEqual(r.status, 0, 'the tool is not "same" either way');
  if (FAULTY) {
    assert.ok(r.stderr.includes('json-reader-fault'), r.stderr.slice(0, 600));
    assert.match(r.stderr, /could not read/);
    assert.ok(!r.stdout.includes('changed echo'), r.stdout.slice(0, 600));
  } else {
    assert.match(r.stdout, /^changed echo/m, `${r.stdout}\n${r.stderr}`.slice(0, 600));
    assert.ok(!r.stderr.includes('json-reader-fault'));
  }
});

test(`fix 3: "check" reports the reader's fault as a warning that names the Node.js version and what the executor does, or nothing of it on a sound reader (${PATH})`, async () => {
  const w = await readerWorld('plain');
  const r = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning', BIN, 'check', '--config', w.configPath], { cwd: w.folder, encoding: 'utf8', timeout: 60000 });
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`.slice(0, 600));
  const report = JSON.parse(r.stdout);
  assert.deepEqual(report.problems, []);
  const named = report.warnings.filter((x) => x.includes('JSON text in two ways'));
  if (FAULTY) {
    assert.equal(named.length, 1, JSON.stringify(report.warnings).slice(0, 600));
    assert.ok(named[0].includes(process.version), 'it names the version');
    assert.match(named[0], /reads no message, the agent's or the server's, in which a member name is written with an escape/);
  } else assert.deepEqual(named, []);
});

test(`L1 of the fourth re-check, ls-name, stdio: an honest answer with U+2028 in a member name, written as itself, is refused as one read in two ways where the reader is at fault, or reaches the agent whole (${PATH})`, async () => {
  const w = await readerWorld('separator-name');
  await openWorld(w);
  try {
    assert.deepEqual((await w.client.request('tools/list', {}, { id: 1 })).result.tools, [APPROVED]);
    const called = await w.client.call('echo', { ref: 'B' }, { id: 2 });
    const [receipt] = (await stubsOf(w.executor.writer.book(), w.settings.agent.issuerKeys)).slice(-1);
    if (FAULTY) {
      await refusedAsUnreadable(called, receipt, 'separator-name');
      // The executor's own text writes U+2028 as an escape, and its reading back refuses that: the log says read-differently, not name-escaped.
      assert.ok(w.logs.some((e) => e.event === 'server-answer-dropped' && e.reason === 'read-differently' && e.matched === 'call'), JSON.stringify(w.logs.filter((e) => e.event?.startsWith('server-'))).slice(0, 400));
    } else {
      const wrote = { content: [{ type: 'text', text: 'ran' }], structuredContent: { ref: 'A', 'a b': '5 GBP' } };
      assert.deepEqual(called.result, wrote, 'the result whole');
      assert.equal(receipt['provared.tool-result'], await argumentsFingerprint(wrote));
    }
  } finally {
    await w.close();
  }
});

test('L1 and L2 of the fourth re-check: the refusal of a name written with an escape names the way out for a name no writer can write without one, and the start\'s warning no longer says every other message is read as on any Node.js', async () => {
  const { NAME_ESCAPED, jsonReaderFault } = await import('../jsonrpc.mjs');
  assert.match(NAME_ESCAPED, /a quote mark, a backslash or a control character cannot be written so/);
  assert.match(NAME_ESCAPED, /run on a Node\.js whose JSON reader passes its test/);
  const warning = jsonReaderFault();
  if (FAULTY) {
    assert.ok(warning !== null);
    assert.doesNotMatch(warning, /read as on any Node\.js/);
    assert.match(warning, /U\+2028, U\+2029 or U\+0085 in a member name is not handed on either/);
    assert.match(warning, /as far as the fault is known/);
  } else assert.equal(warning, null);
});
