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
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const { argumentsFingerprint, checkBook } = await import('provared');
const { refusingEscapedNames } = await import('../jsonrpc.mjs');
const { pinnedTools, readSeen, seenFile } = await import('../pins.mjs');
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
  assert.match(listed.out, /^ {2}"outputSchema", approved: \(absent\)$/m);
  assert.match(listed.out, /^ {2}"outputSchema", seen: {5}\{"type":"object","properties":\{"args":\{"type":"object"\}\}\}$/m);
  assert.doesNotMatch(listed.out, /description/, 'only the members that differ');

  const wrong = await command(['tools', '--config', w.configPath, '--seen', '--approve', 'echo', '--fingerprint', approved], w.folder);
  assert.equal(wrong.code, 1, wrong.out + wrong.err);
  assert.match(wrong.out, new RegExp(`^Refused: the seen definition of "echo" has the fingerprint ${shown}, not "${approved}"`, 'm'));
  assert.deepEqual(readJson(w.pinsFile).tools.echo, ECHO, 'nothing written');

  // Given as --fingerprint=<value> (X587).
  const done = await command(['tools', '--config', w.configPath, '--seen', '--approve', 'echo', `--fingerprint=${shown}`], w.folder);
  assert.equal(done.code, 0, done.out + done.err);
  assert.match(done.out, /A running executor uses it from its next list or call\./);
  assert.deepEqual(readJson(w.pinsFile).tools, { echo: ECHO_SHOWN, order: ORDER });
  // Before the restart the entry stays, shown as "same", and is not written again.
  const same = await command(['tools', '--config', w.configPath, '--seen'], w.folder);
  assert.equal(same.code, 0, same.out + same.err);
  assert.match(same.out, /^same echo, as listed to the agent at /m);
  const twice = await command(['tools', '--config', w.configPath, '--seen', '--approve', 'echo', '--fingerprint', shown], w.folder);
  assert.equal(twice.code, 1, twice.out + twice.err);
  assert.match(twice.out, /^"echo" is approved already, as seen\.$/m);

  await openWorld(w);
  try {
    assert.deepEqual(names(await w.client.request('tools/list', {})), ['echo', 'order']);
    assert.equal((await w.client.call('echo', { a: 1 })).result?.isError, undefined);
    const book = await checkBook(w.executor.writer.book(), { issuerKeys: w.settings.agent.issuerKeys });
    assert.equal(docs(book.entries.filter((e) => e.kind === 'stub').at(-1))['executor.tool'], shown);
  } finally {
    await w.close();
  }
  // Listed to the agent as approved after the restart: its entry is taken out (X587).
  assert.deepEqual(seenEntries(w.seenFile), []);
  const again = await command(['tools', '--config', w.configPath, '--seen'], w.folder);
  assert.equal(again.code, 0, again.out + again.err);
  assert.match(again.out, /^No definition is in the seen file /m);
});

test('stdio: a seen file that cannot be read is written afresh, and one that cannot be written is logged; neither stops the list or the call', async () => {
  const w = await stdioWorld({ open: false });
  writeFileSync(w.seenFile, '{"version": 1, "entries": [');
  await openWorld(w);
  try {
    assert.deepEqual(names(await w.client.request('tools/list', {})), ['order']);
    await until(() => w.logs.some((e) => e.code === 'seen-file-unreadable'));
    // The write comes after the log, and does not hold the thread: until it does, the file is the one that cannot be read.
    await until(() => readFileSync(w.seenFile, 'utf8').endsWith('\n]}\n') && seenEntries(w.seenFile).length === 1);
  } finally {
    await w.close();
  }
  // The seen file's place taken by a folder: the write fails.
  const v = await stdioWorld({ open: false });
  mkdirSync(v.seenFile);
  await openWorld(v);
  try {
    assert.deepEqual(names(await v.client.request('tools/list', {})), ['order']);
    await until(() => v.logs.some((e) => e.event === 'seen-not-written' && e.tools?.includes('echo')));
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
    assert.match(listed.out, /^ {2}"outputSchema", seen: {5}\{/m);
    const before = w.up.seen.length;
    const done = await command(['tools', '--config', w.configPath, '--seen', '--approve', 'echo', '--fingerprint', shown], w.folder);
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
    assert.match(both.out, /^ {2}"description", seen: {5}"As listed to beta\."$/m);
    const one = await command(['tools', '--config', w.configPath, '--seen', '--agent', 'alpha'], w.folder);
    assert.doesNotMatch(one.out, /beta/);
    const betaPrint = await argumentsFingerprint(forBeta);
    const refused = await command(['tools', '--config', w.configPath, '--seen', '--approve', 'echo', '--fingerprint', betaPrint], w.folder);
    assert.equal(refused.code, 1, refused.out + refused.err);
    assert.match(refused.out, /^Refused: "echo" was listed with different definitions to agent "alpha" \(\S+\), agent "beta" \(\S+\): name the agent whose definition to approve, --agent <name>\.$/m);
    assert.deepEqual(readJson(w.pinsFile).tools.echo, ECHO);
    const written = await command(['tools', '--config', w.configPath, '--seen', '--approve', 'echo', '--agent', 'beta', '--fingerprint', betaPrint], w.folder);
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
    for (const args of [['--seen'], ['--seen', '--approve', 'echo', '--fingerprint', shown]]) {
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
  // --seen --approve without --fingerprint (X587): refused, so that only a definition read first is approved.
  writeFileSync(w.seenFile, JSON.stringify({ version: 1, entries: [entry(shown)] }));
  const unread = await command(['tools', '--config', w.configPath, '--seen', '--approve', 'echo'], w.folder);
  assert.equal(unread.code, 2, unread.out + unread.err);
  assert.match(unread.err, /--seen --approve <tool> needs --fingerprint <fingerprint>/);
  assert.equal(unread.out, '');
  assert.deepEqual(readJson(w.pinsFile).tools.echo, ECHO, 'nothing written');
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
  assert.match(read.out, /^ {2}"inputSchema", seen: {5}\{"type":"object","properties":\{"ab":\{"type":"string"\}\}\}$/m);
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

// --- Added at the review of round 6 (X587) ---

test('HTTP: after a list of 300 ruled tools of about 2 KB, none approved, another agent\'s request is answered at once: the seen file is written once for the list, and nothing holds the executor', async () => {
  const many = Array.from({ length: 300 }, (_, i) => ({ name: `t${i}`, description: `Tool ${i}. ${'d'.repeat(2000)}`, inputSchema: { type: 'object' } }));
  const w = await httpPinWorld({ forCommand: [ECHO], forAgent: many }, ['alpha', 'beta']);
  w.settings.tools = { echo: { action: 'provared.data.read' }, ...Object.fromEntries(many.map((t) => [t.name, { action: 'tool.run' }])) };
  writeFileSync(w.configPath, JSON.stringify(w.settings));
  try {
    await openHttpWorld(w);
    await request(w, 'alpha', 'ping', {});
    await request(w, 'beta', 'ping', {});
    // The client runs in the executor's process, so a hold of the thread delays the list's answer, or the ping after it.
    const started = performance.now();
    assert.deepEqual((await request(w, 'alpha', 'tools/list', {})).json.result.tools, []);
    const ping = await request(w, 'beta', 'ping', {});
    const took = performance.now() - started;
    assert.deepEqual(ping.json?.result, {}, ping.body);
    // Before the change: 15 seconds on Windows and 8 on Linux. The bound leaves room for a loaded computer.
    assert.ok(took < 4000, `the list and the other agent's ping took ${Math.round(took)} ms`);
    await w.closeExecutor();
    assert.equal(seenEntries(w.seenFile).length, 300);
  } finally {
    await w.close();
    await w.up.close();
  }
});

test('stdio: an entry is taken out when the tool is next listed to that agent as approved, and kept again when listed otherwise; "--seen" then has nothing to approve, and the old definition is not approved', async () => {
  const A = { ...ECHO, description: 'Listed once, otherwise.' };
  const fingerprintA = await argumentsFingerprint(A);
  const w = await stdioWorld({ agentList: [A, ORDER] });
  const agentList = (list) => writeFileSync(join(w.folder, 'agent-tools.json'), JSON.stringify(list));
  try {
    assert.deepEqual(names(await w.client.request('tools/list', {})), ['order']);
    await until(() => seenEntries(w.seenFile).length === 1);
    agentList([ECHO, ORDER]);
    assert.deepEqual(names(await w.client.request('tools/list', {})), ['echo', 'order']);
    await until(() => seenEntries(w.seenFile).length === 0);
    agentList([A, ORDER]);
    assert.deepEqual(names(await w.client.request('tools/list', {})), ['order']);
    await until(() => seenEntries(w.seenFile).length === 1);
    assert.equal(changedLogs(w).length, 2, 'logged again after the approved list');
    agentList([ECHO, ORDER]);
    assert.deepEqual(names(await w.client.request('tools/list', {})), ['echo', 'order']);
    await until(() => seenEntries(w.seenFile).length === 0);
  } finally {
    await w.close();
  }
  const listed = await command(['tools', '--config', w.configPath, '--seen'], w.folder);
  assert.equal(listed.code, 0, listed.out + listed.err);
  assert.match(listed.out, /^No definition is in the seen file /m);
  const refused = await command(['tools', '--config', w.configPath, '--seen', '--approve', 'echo', '--fingerprint', fingerprintA], w.folder);
  assert.equal(refused.code, 1, refused.out + refused.err);
  assert.match(refused.out, /^Refused: no definition of "echo" is in the seen file/m);
  assert.deepEqual(readJson(w.pinsFile).tools.echo, ECHO);
});

test('the seen file: an entry that holds the fingerprint already keeps its time, after a restart too, and the file is not written again; close() returns once the seen file holds what the last list kept', async () => {
  const folder = tempFolder();
  const path = join(folder, 'pins.json.seen.json');
  const agent = { name: null, log: () => {} };
  const fingerprint = await argumentsFingerprint(ECHO_SHOWN);
  await seenFile(path, () => Date.parse('2026-12-05T10:00:00.000Z')).keep(agent, 'echo', ECHO_SHOWN, fingerprint);
  const first = readFileSync(path, 'utf8');
  // Another start of the executor, listed the same definition a day later.
  await seenFile(path, () => Date.parse('2026-12-06T10:00:00.000Z')).keep(agent, 'echo', ECHO_SHOWN, fingerprint);
  assert.equal(readFileSync(path, 'utf8'), first);
  assert.equal(seenEntries(path)[0].time, '2026-12-05T10:00:00.000Z');

  const w = await stdioWorld();
  await w.client.request('tools/list', {});
  await w.close();
  assert.equal(seenEntries(w.seenFile).length, 1);
  assert.deepEqual(readdirSync(w.folder).filter((n) => n.endsWith('.tmp')), []);
});

test('the seen file is bounded in bytes and in elements as it is written: past either, the oldest entries are left out first, and the log says so', async () => {
  const folder = tempFolder();
  const logs = [];
  const agent = { name: 'alpha', log: (e) => logs.push(e) };
  const kept = async (file, definitions) => {
    for (const d of definitions) await file.keep(agent, d.name, d, await argumentsFingerprint(d));
    return readSeen(readFileSync(file.path)).entries.map((e) => e.tool);
  };
  // Five definitions of 3.5 MB: more than 16 MiB together.
  const large = Array.from({ length: 5 }, (_, i) => ({ name: `b${i}`, description: 'x'.repeat(3_500_000) }));
  assert.deepEqual(await kept(seenFile(join(folder, 'bytes.seen.json')), large), ['b1', 'b2', 'b3', 'b4']);
  assert.ok(logs.some((e) => e.code === 'seen-file-full' && /the 1 oldest entries/.test(e.message)), JSON.stringify(logs));
  // Three definitions of 40,000 elements: more than 100,000 together.
  logs.length = 0;
  const wide = Array.from({ length: 3 }, (_, i) => ({ name: `e${i}`, inputSchema: { type: 'object', enum: Array.from({ length: 40_000 }, (_, k) => k) } }));
  assert.deepEqual(await kept(seenFile(join(folder, 'elements.seen.json')), wide), ['e1', 'e2']);
  assert.ok(logs.some((e) => e.code === 'seen-file-full' && /the 1 oldest entries/.test(e.message)), JSON.stringify(logs));
});

test('a fingerprint that begins with "--" is taken by --fingerprint', async () => {
  const w = await stdioWorld({ open: false });
  let definition = null;
  let fingerprint = '';
  // One fingerprint in 4,096 begins with "--".
  for (let i = 0; i < 200_000 && !fingerprint.startsWith('--'); i++) {
    definition = { ...ECHO, description: `Try ${i}.` };
    fingerprint = await argumentsFingerprint(definition);
  }
  assert.ok(fingerprint.startsWith('--'));
  writeFileSync(w.seenFile, JSON.stringify({ version: 1, entries: [{ agent: null, tool: 'echo', fingerprint, time: '2026-12-05T10:00:00.000Z', definition }] }));
  const done = await command(['tools', '--config', w.configPath, '--seen', '--approve', 'echo', '--fingerprint', fingerprint], w.folder);
  assert.equal(done.code, 0, done.out + done.err);
  assert.deepEqual(readJson(w.pinsFile).tools.echo, definition);
});

test('"tools --seen" writes every character a terminal may show as nothing as a \\u escape, and member names in quotation marks, so that no name passes for a line of its own', async () => {
  const w = await stdioWorld({ open: false });
  // The fifteen of the review: seven escaped before, and eight that were not.
  const unseen = [0x1b, 0x0d, 0x9b, 0x202e, 0x200b, 0xe0041, 0xad, 0xfe01, 0xe0101, 0x3164, 0x115f, 0x2800, 0x034f, 0xa0, 0x3000].map((n) => String.fromCodePoint(n));
  const trick = 'description, seen:     "Gives back its arguments."   note';
  const definition = { ...ECHO, description: `a${unseen.join('b')}c`, [trick]: 1 };
  const fingerprint = await argumentsFingerprint(definition);
  writeFileSync(w.seenFile, JSON.stringify({ version: 1, entries: [{ agent: null, tool: 'echo', fingerprint, time: '2026-12-05T10:00:00.000Z', definition }] }));
  const listed = await command(['tools', '--config', w.configPath, '--seen'], w.folder);
  assert.equal(listed.code, 1, listed.out + listed.err);
  for (const c of unseen) assert.ok(!listed.out.includes(c), `U+${c.codePointAt(0).toString(16)} reached the terminal`);
  assert.ok(listed.out.includes('\\ufe01b\\udb40\\udd01b\\u3164b\\u115fb\\u2800b\\u034fb\\u00a0b\\u3000c"'), listed.out);
  assert.ok(listed.out.includes('  "description, seen:     \\"Gives back its arguments.\\"   note", seen:     1\n'), listed.out);
  assert.doesNotMatch(listed.out, /^ {2}description, seen:/m);
});

test('the "tool-changed" line writes the names of the members, the server\'s text, escaped: at most 20, of at most 100 characters each', async () => {
  const logs = [];
  const agent = { name: null, listed: new Map(), changeSeen: new Map(), log: (e) => logs.push(e) };
  const settings = { tools: new Map([['echo', { action: 'provared.data.read' }]]) };
  const pins = { definitions: new Map([['echo', { definition: ECHO, fingerprint: await argumentsFingerprint(ECHO) }]]) };
  const listed = { ...ECHO };
  // Each name: "m", two digits, U+202E, U+009B and 150 letters.
  const unseen = String.fromCodePoint(0x202e, 0x9b);
  for (let i = 0; i < 25; i++) listed[`m${String(i).padStart(2, '0')}${unseen}${'n'.repeat(150)}`] = i;
  assert.deepEqual(pinnedTools([listed], settings, pins, agent), []);
  await until(() => logs.length === 1);
  const [line] = logs;
  assert.equal(line.members.length, 20);
  assert.equal(line.more, 5);
  for (const m of line.members) {
    assert.ok(m.length <= 100, m);
    assert.match(m, /^m\d\d\\u202e\\u009bn+$/);
  }
});
