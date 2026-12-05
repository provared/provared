// Pinned tools: approving the definition the agent was shown (DESIGN.md,
// section 16, X583 to X585). A tool server may list one tool differently to
// two clients: here, to the "tools" command's session (known by its
// clientInfo) without "outputSchema", and to the agent's with it. The
// executor keeps what it saw listed to each agent in the seen file beside
// the pins file; "tools --seen" shows it member by member and approves
// exactly that. Over stdio and over HTTP; nothing leaves this computer.

import './local-library.mjs'; // first: "provared" is this repository's own library
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const { argumentsFingerprint, checkBook } = await import('provared');
const { refusingEscapedNames } = await import('../jsonrpc.mjs');
const { readSeen, seenFile } = await import('../pins.mjs');
const { toolsCommand } = await import('../tools-command.mjs');
const { openWorld, tempFolder, until, world } = await import('./world.mjs');
const { call, httpWorld, openHttpWorld, request } = await import('./http-world.mjs');

const BIN = fileURLToPath(new URL('../bin.mjs', import.meta.url));
/** The seen file: beside the pins file, its name with ".seen.json" added (X586); its bounds (X583). */
const seenPath = (pinsFile) => `${pinsFile}.seen.json`;
const MAX_SEEN_BYTES = 16 * 1024 * 1024;
const MAX_SEEN_ENTRIES = 1000;

/** The tool as the command's session is listed it, and as the agent's is: the same, with an "outputSchema" (the finding of 5 December 2026). */
const ECHO = { name: 'echo', description: 'Gives back its arguments.', inputSchema: { type: 'object' } };
const ECHO_SHOWN = { ...ECHO, outputSchema: { type: 'object', properties: { args: { type: 'object' } } } };
const ORDER = { name: 'order', description: 'Places an order.', inputSchema: { type: 'object', properties: { total: { type: 'integer' } } } };
const PIN_TOOLS = { echo: { action: 'provared.data.read' }, order: { action: 'supplies.order', amount: { unit: 'GBP', pointer: '/total' } } };

const pinsText = (definitions) => JSON.stringify({ version: 1, tools: Object.fromEntries(definitions.map((d) => [d.name, d])) });
const names = (list) => list.result.tools.map((t) => t.name);
const docs = (entry) => Object.fromEntries(entry.content.details.map((d) => [d.name, d.sha256]));
const changedLogs = (w) => w.logs.filter((e) => e.event === 'tool-changed');
const readJson = (path) => JSON.parse(readFileSync(path, 'utf8'));
const seenEntries = (path) => (existsSync(path) ? readJson(path).entries : []);

/** Run the command with these arguments: {code, out, err}. */
function command(args, cwd) {
  return new Promise((done) => {
    const child = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', BIN, ...args], { cwd, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    let out = '';
    let err = '';
    child.stdout.on('data', (c) => (out += c));
    child.stderr.on('data', (c) => (err += c));
    child.on('exit', (code) => done({ code, out, err }));
  });
}

/** A stdio world whose made-up server lists "agentList" to the agent's session and "commandList" to the command's, with ECHO and ORDER approved. */
async function stdioWorld({ agentList = [ECHO_SHOWN, ORDER], commandList = [ECHO, ORDER], open = true } = {}) {
  const w = await world({ open: false, config: { tools: PIN_TOOLS, pins: 'pins.json' } });
  w.pinsFile = join(w.folder, 'pins.json');
  w.seenFile = seenPath(w.pinsFile);
  writeFileSync(w.pinsFile, pinsText([ECHO, ORDER]));
  writeFileSync(join(w.folder, 'agent-tools.json'), JSON.stringify(agentList));
  writeFileSync(join(w.folder, 'command-tools.json'), JSON.stringify(commandList));
  w.settings.server.env.FAKE_TOOLS_FILE = { value: join(w.folder, 'agent-tools.json') };
  w.settings.server.env.FAKE_COMMAND_TOOLS_FILE = { value: join(w.folder, 'command-tools.json') };
  writeFileSync(w.configPath, JSON.stringify(w.settings));
  if (open) await openWorld(w);
  return w;
}

test('stdio: the agent is listed a definition the command is not; its list hides the tool, the seen file holds the agent\'s definition, "tools --seen" shows the member that differs, a wrong --fingerprint is refused, and the approval of what was seen lets the tool through after a restart, its receipt naming the new fingerprint', async () => {
  const w = await stdioWorld();
  const approved = await argumentsFingerprint(ECHO);
  const shown = await argumentsFingerprint(ECHO_SHOWN);
  try {
    assert.deepEqual(names(await w.client.request('tools/list', {})), ['order'], 'the agent\'s list hides "echo"');
    await until(() => seenEntries(w.seenFile).length === 1);
    const [entry] = seenEntries(w.seenFile);
    assert.deepEqual(Object.keys(entry), ['agent', 'tool', 'fingerprint', 'time', 'definition']);
    assert.equal(entry.agent, null, 'the stdio executor\'s one agent');
    assert.equal(entry.tool, 'echo');
    assert.equal(entry.fingerprint, shown);
    assert.deepEqual(entry.definition, ECHO_SHOWN);
    assert.ok(Math.abs(Date.parse(entry.time) - Date.now()) < 60000);
    // The log names the member that differs, not its value (X585).
    assert.deepEqual(changedLogs(w)[0], { event: 'tool-changed', tool: 'echo', approved, seen: shown, members: ['outputSchema'] });
    if (process.platform !== 'win32') assert.equal(statSync(w.seenFile).mode & 0o777, 0o600);
    // Listed again: nothing new to keep, and the time stays when it was first seen.
    await w.client.request('tools/list', {});
    assert.equal(seenEntries(w.seenFile)[0].time, entry.time);
  } finally {
    await w.close();
  }
  assert.deepEqual(readJson(w.pinsFile).tools.echo, ECHO, 'the executor never writes the pins file');

  // The command's own list says all is well: it is listed the approved definition.
  const plain = await command(['tools', '--config', w.configPath], w.folder);
  assert.equal(plain.code, 0, plain.out + plain.err);
  assert.match(plain.out, /^same echo: /m);

  const listed = await command(['tools', '--config', w.configPath, '--seen'], w.folder);
  assert.equal(listed.code, 1, listed.out + listed.err);
  assert.match(listed.out, new RegExp(`^changed echo, as listed to the agent at \\S+Z: approved ${approved}, seen ${shown}$`, 'm'));
  assert.match(listed.out, /^ {2}outputSchema, approved: \(absent\)$/m);
  assert.match(listed.out, /^ {2}outputSchema, seen: {5}\{"type":"object","properties":\{"args":\{"type":"object"\}\}\}$/m);
  assert.doesNotMatch(listed.out, /description/, 'only the members that differ');

  const wrong = await command(['tools', '--config', w.configPath, '--seen', '--approve', 'echo', '--fingerprint', approved], w.folder);
  assert.equal(wrong.code, 1, wrong.out + wrong.err);
  assert.match(wrong.out, new RegExp(`^Refused: the seen definition of "echo" has the fingerprint ${shown}, not "${approved}"`, 'm'));
  assert.deepEqual(readJson(w.pinsFile).tools.echo, ECHO, 'nothing written');

  const done = await command(['tools', '--config', w.configPath, '--seen', '--approve', 'echo', '--fingerprint', shown], w.folder);
  assert.equal(done.code, 0, done.out + done.err);
  assert.match(done.out, /restart it/);
  assert.deepEqual(readJson(w.pinsFile).tools, { echo: ECHO_SHOWN, order: ORDER });

  await openWorld(w);
  try {
    assert.deepEqual(names(await w.client.request('tools/list', {})), ['echo', 'order']);
    assert.equal((await w.client.call('echo', { a: 1 })).result?.isError, undefined);
    const book = await checkBook(w.executor.writer.book(), { issuerKeys: w.settings.agent.issuerKeys });
    assert.equal(docs(book.entries.filter((e) => e.kind === 'stub').at(-1))['executor.tool'], shown);
  } finally {
    await w.close();
  }
  const again = await command(['tools', '--config', w.configPath, '--seen'], w.folder);
  assert.equal(again.code, 0, again.out + again.err);
  assert.match(again.out, /^same echo, as listed to the agent at /m);
});

test('stdio: a seen file that cannot be read is written afresh, and one that cannot be written is logged; neither stops the list or the call', async () => {
  const w = await stdioWorld({ open: false });
  writeFileSync(w.seenFile, '{"version": 1, "entries": [');
  await openWorld(w);
  try {
    assert.deepEqual(names(await w.client.request('tools/list', {})), ['order']);
    await until(() => w.logs.some((e) => e.code === 'seen-file-unreadable'));
    await until(() => seenEntries(w.seenFile).length === 1);
  } finally {
    await w.close();
  }
  // The seen file's place taken by a folder: the write fails.
  const v = await stdioWorld({ open: false });
  mkdirSync(v.seenFile);
  await openWorld(v);
  try {
    assert.deepEqual(names(await v.client.request('tools/list', {})), ['order']);
    await until(() => v.logs.some((e) => e.event === 'seen-not-written' && e.tool === 'echo'));
    const refused = await v.client.call('echo', {});
    assert.equal(refused.result?._meta?.['red.prova/refused'], 'tool-changed');
    assert.deepEqual(names(await v.client.request('tools/list', {})), ['order']);
  } finally {
    await v.close();
  }
});

/** A made-up upstream that lists "forCommand()" to a session begun with the command's clientInfo, and "forAgent()" otherwise. */
function clientAwareUpstream(state) {
  const seen = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      let m = null;
      try {
        m = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        m = null;
      }
      seen.push({ headers: req.headers, body: m });
      const json = (id, result, headers = {}) => {
        res.writeHead(200, { 'content-type': 'application/json', ...headers });
        res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
      };
      if (m === null || m.id === undefined) {
        res.writeHead(202);
        return res.end();
      }
      if (m.method === 'initialize') {
        const session = m.params?.clientInfo?.name === 'provared-mcp-executor tools' ? 'command-session' : 'agent-session';
        return json(m.id, { protocolVersion: '2025-11-25', capabilities: { tools: {} }, serverInfo: { name: 'test', version: '1' } }, { 'mcp-session-id': session });
      }
      if (m.method === 'tools/list') return json(m.id, { tools: req.headers['mcp-session-id'] === 'command-session' ? state.forCommand : state.forAgent });
      if (m.method === 'tools/call') return json(m.id, { content: [{ type: 'text', text: 'ran' }] });
      return json(m.id, {});
    });
  });
  return new Promise((done) => {
    server.listen(0, '127.0.0.1', () => done({
      url: `http://127.0.0.1:${server.address().port}/mcp`,
      seen,
      close: () => new Promise((closed) => {
        server.closeAllConnections();
        server.close(() => closed());
      }),
    }));
  });
}

/** An HTTP world with the agents named, "echo" ruled and approved as ECHO, in front of a client-aware upstream. */
async function httpPinWorld(state, agents = ['alpha']) {
  const up = await clientAwareUpstream(state);
  const w = await httpWorld({ agents, open: false });
  Object.assign(w.settings, { tools: { echo: { action: 'provared.data.read' } }, pins: 'pins.json' });
  w.settings.upstream.url = up.url;
  w.pinsFile = join(w.folder, 'pins.json');
  w.seenFile = seenPath(w.pinsFile);
  writeFileSync(w.pinsFile, pinsText([ECHO]));
  writeFileSync(w.configPath, JSON.stringify(w.settings));
  w.up = up;
  return w;
}

test('HTTP: a first call makes the executor ask for the list in the agent\'s session; the definition it is listed there is kept for the agent; the command, listed another, says "same"; "--seen" shows the difference and approves it, and after a restart the call is taken, its receipt naming the new fingerprint', async () => {
  const w = await httpPinWorld({ forCommand: [ECHO], forAgent: [ECHO_SHOWN] });
  const shown = await argumentsFingerprint(ECHO_SHOWN);
  try {
    await openHttpWorld(w);
    const refused = await call(w, 'alpha', 'echo', { a: 1 });
    assert.equal(refused.json?.result?._meta?.['red.prova/refused'], 'tool-changed', refused.body);
    await until(() => seenEntries(w.seenFile).length === 1);
    const [entry] = seenEntries(w.seenFile);
    assert.equal(entry.agent, 'alpha');
    assert.equal(entry.fingerprint, shown);
    assert.deepEqual(entry.definition, ECHO_SHOWN);
    assert.deepEqual(changedLogs(w).map((e) => [e.agent, e.members]), [['alpha', ['outputSchema']]]);
    // The agent's own list: hidden; nothing new kept.
    assert.deepEqual((await request(w, 'alpha', 'tools/list', {})).json.result.tools, []);
    await w.closeExecutor();

    const plain = await command(['tools', '--config', w.configPath], w.folder);
    assert.equal(plain.code, 0, plain.out + plain.err);
    assert.match(plain.out, /^same echo: /m);
    const listed = await command(['tools', '--config', w.configPath, '--seen'], w.folder);
    assert.equal(listed.code, 1, listed.out + listed.err);
    assert.match(listed.out, new RegExp(`^changed echo, as listed to agent "alpha" at \\S+Z: approved \\S+, seen ${shown}$`, 'm'));
    assert.match(listed.out, /^ {2}outputSchema, seen: {5}\{/m);
    const before = w.up.seen.length;
    const done = await command(['tools', '--config', w.configPath, '--seen', '--approve', 'echo'], w.folder);
    assert.equal(done.code, 0, done.out + done.err);
    assert.equal(w.up.seen.length, before, '--seen reaches no tool server');
    assert.deepEqual(readJson(w.pinsFile).tools.echo, ECHO_SHOWN);

    await openHttpWorld(w);
    const taken = await call(w, 'alpha', 'echo', { a: 2 });
    assert.equal(taken.json?.result?.isError, undefined, taken.body);
    const book = await checkBook(w.executor.agent('alpha').writer.book(), { issuerKeys: w.settings.agents.alpha.issuerKeys });
    assert.equal(docs(book.entries.filter((e) => e.kind === 'stub').at(-1))['executor.tool'], shown);
    assert.deepEqual((await request(w, 'alpha', 'tools/list', {})).json.result.tools.map((t) => t.name), ['echo']);
  } finally {
    await w.close();
    await w.up.close();
  }
});

test('HTTP: two agents listed different definitions of one tool: --seen shows both; --approve without --agent is refused; with --agent, that agent\'s is written', async () => {
  const forAlpha = { ...ECHO, description: 'As listed to alpha.' };
  const forBeta = { ...ECHO, description: 'As listed to beta.' };
  const state = { forCommand: [ECHO], forAgent: [forAlpha] };
  const w = await httpPinWorld(state, ['alpha', 'beta']);
  try {
    await openHttpWorld(w);
    assert.deepEqual((await request(w, 'alpha', 'tools/list', {})).json.result.tools, []);
    state.forAgent = [forBeta];
    assert.deepEqual((await request(w, 'beta', 'tools/list', {})).json.result.tools, []);
    await until(() => seenEntries(w.seenFile).length === 2);
    assert.deepEqual(seenEntries(w.seenFile).map((e) => [e.agent, e.definition.description]), [['alpha', 'As listed to alpha.'], ['beta', 'As listed to beta.']]);
    await w.closeExecutor();

    const both = await command(['tools', '--config', w.configPath, '--seen'], w.folder);
    assert.equal(both.code, 1, both.out + both.err);
    assert.match(both.out, /^changed echo, as listed to agent "alpha" at /m);
    assert.match(both.out, /^changed echo, as listed to agent "beta" at /m);
    assert.match(both.out, /^ {2}description, seen: {5}"As listed to beta\."$/m);
    const one = await command(['tools', '--config', w.configPath, '--seen', '--agent', 'alpha'], w.folder);
    assert.doesNotMatch(one.out, /beta/);
    const refused = await command(['tools', '--config', w.configPath, '--seen', '--approve', 'echo'], w.folder);
    assert.equal(refused.code, 1, refused.out + refused.err);
    assert.match(refused.out, /^Refused: "echo" was listed with different definitions to agent "alpha" \(\S+\), agent "beta" \(\S+\): name the agent whose definition to approve, --agent <name>\.$/m);
    assert.deepEqual(readJson(w.pinsFile).tools.echo, ECHO);
    const written = await command(['tools', '--config', w.configPath, '--seen', '--approve', 'echo', '--agent', 'beta'], w.folder);
    assert.equal(written.code, 0, written.out + written.err);
    assert.deepEqual(readJson(w.pinsFile).tools.echo, forBeta);
  } finally {
    await w.close();
    await w.up.close();
  }
});

test('the command refuses a seen file that is not JSON, is too large, or names a fingerprint not its definition\'s, and shows nothing of it; --seen with --approve-all, and --fingerprint without --seen, are refused', async () => {
  const w = await stdioWorld({ open: false });
  const shown = await argumentsFingerprint(ECHO_SHOWN);
  const entry = (fingerprint) => ({ agent: null, tool: 'echo', fingerprint, time: '2026-12-05T10:00:00.000Z', definition: ECHO_SHOWN });
  const cases = [
    ['not JSON', '{"version": 1, "entries": [', /is not JSON/],
    ['too large', Buffer.alloc(MAX_SEEN_BYTES + 1, 0x20), /is longer than 16777216 bytes/],
    ['a fingerprint not its definition\'s', JSON.stringify({ version: 1, entries: [entry(await argumentsFingerprint(ECHO))] }), /entries\[0\]\.fingerprint: is not the fingerprint of the entry's definition/],
    ['two entries for one agent and tool', JSON.stringify({ version: 1, entries: [entry(shown), entry(shown)] }), /a second entry for the same agent and tool/],
    ['a member too many', JSON.stringify({ version: 1, entries: [{ ...entry(shown), approved: true }] }), /must hold exactly agent, tool, fingerprint, time, definition/],
  ];
  for (const [what, text, words] of cases) {
    writeFileSync(w.seenFile, text);
    for (const args of [['--seen'], ['--seen', '--approve', 'echo']]) {
      const got = await command(['tools', '--config', w.configPath, ...args], w.folder);
      assert.equal(got.code, 2, `${what}: ${got.out}${got.err}`);
      assert.match(got.err, /The seen file .* has problems, so nothing in it was shown or approved/, what);
      assert.match(got.err, words, what);
      assert.equal(got.out, '', what);
    }
  }
  assert.deepEqual(readJson(w.pinsFile).tools.echo, ECHO, 'nothing written');
  const all = await command(['tools', '--config', w.configPath, '--seen', '--approve-all'], w.folder);
  assert.equal(all.code, 2);
  assert.match(all.err, /--seen approves the tools --approve names/);
  const loose = await command(['tools', '--config', w.configPath, '--approve', 'echo', '--fingerprint', shown], w.folder);
  assert.equal(loose.code, 2);
  assert.match(loose.err, /--fingerprint goes with --seen and one --approve/);
});

test('with the rule of X576 on, a seen file with a member name written with an escape is refused; with it off, the same file is read', async () => {
  const w = await stdioWorld({ open: false });
  const definition = { ...ECHO, inputSchema: { type: 'object', properties: { ab: { type: 'string' } } } };
  const fingerprint = await argumentsFingerprint(definition);
  // "ab" written as "ab": the same name to a sound reader.
  const text = JSON.stringify({ version: 1, entries: [{ agent: null, tool: 'echo', fingerprint, time: '2026-12-05T10:00:00.000Z', definition }] }).replace('"ab"', '"a\\u0062"');
  writeFileSync(w.seenFile, text);
  const config = readJson(w.configPath);
  const run = async () => {
    let out = '';
    let err = '';
    const sink = (add) => ({ write: (t) => add(String(t)) });
    try {
      const code = await toolsCommand({ config, root: w.folder, isHttp: false, agent: null, approve: [], approveAll: false, seen: true, fingerprint: null, version: 'test', out: sink((t) => (out += t)), err: sink((t) => (err += t)) });
      return { code, out, err };
    } catch (e) {
      return { code: 2, out, err: err + e.message };
    }
  };
  const was = refusingEscapedNames(true);
  try {
    const refused = await run();
    assert.equal(refused.code, 2, refused.out + refused.err);
    assert.match(refused.err, /holds a member name written with an escape/);
    assert.equal(refused.out, '');
  } finally {
    refusingEscapedNames(was);
  }
  if (was) return; // On a Node.js whose reader fails the test, the rule cannot be turned off.
  const read = await run();
  assert.equal(read.code, 1, read.out + read.err);
  assert.match(read.out, /^ {2}inputSchema, seen: {5}\{"type":"object","properties":\{"ab":\{"type":"string"\}\}\}$/m);
});

test('the seen file is bounded: at 1,000 entries the oldest is left out, and the log says so; a definition longer than a pins file may hold is not kept', async () => {
  const folder = tempFolder();
  const path = join(folder, 'pins.json.seen.json');
  const fingerprint = 'A'.repeat(43);
  const old = Array.from({ length: MAX_SEEN_ENTRIES }, (_, i) => ({ agent: 'alpha', tool: `t${i}`, fingerprint, time: '2026-12-05T10:00:00.000Z', definition: { name: `t${i}` } }));
  writeFileSync(path, JSON.stringify({ version: 1, entries: old }));
  const logs = [];
  const agent = { name: 'beta', log: (e) => logs.push(e) };
  const file = seenFile(path);
  await file.keep(agent, 'echo', ECHO_SHOWN, await argumentsFingerprint(ECHO_SHOWN));
  const read = readSeen(readFileSync(path));
  assert.deepEqual(read.problems, []);
  assert.equal(read.entries.length, MAX_SEEN_ENTRIES);
  assert.equal(read.entries[0].tool, 't1', 'the oldest left out');
  assert.deepEqual([read.entries.at(-1).agent, read.entries.at(-1).tool], ['beta', 'echo']);
  assert.ok(logs.some((e) => e.code === 'seen-file-full' && /the 1 oldest entries/.test(e.message)), JSON.stringify(logs));
  // More than 1,000 entries is not read.
  writeFileSync(path, JSON.stringify({ version: 1, entries: [...old, { ...old[0], tool: 'more', definition: { name: 'more' } }] }));
  assert.match(readSeen(readFileSync(path)).problems.join(' '), /more than 1000 entries/);
  // A definition over 4 MiB.
  const huge = { ...ECHO, description: 'x'.repeat(4 * 1024 * 1024) };
  await file.keep(agent, 'huge', huge, fingerprint);
  assert.ok(logs.some((e) => e.event === 'seen-not-written' && e.tool === 'huge' && /longer than 4194304 bytes/.test(e.reason)));
});
