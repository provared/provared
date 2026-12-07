// The command "tools" (DESIGN.md, X546): list the tool server's tools as
// the executor reaches them, compare each ruled tool with the pins file,
// and, on the administrator's word (--approve <name>, --approve-all), write
// what was listed into the pins file.
//
// It reaches the tool server exactly as the executor would: a stdio
// executor's program, or an HTTP executor's local program, started with its
// environment (local.mjs); an HTTP upstream with "upstream.credential"; or,
// where the settings name "upstream.oauth", with the named agent's own
// tokens, renewed as the executor renews them (upstream-oauth.mjs), under
// the state file's lock, so that it is refused beside a running executor
// (X285, as "upstream --forget" is, X506).

import { randomBytes } from 'node:crypto';
import { chmodSync, closeSync, existsSync, fsyncSync, openSync, readFileSync, renameSync, rmSync, statSync, writeSync } from 'node:fs';
import { readProgramEnvironment, readSettings, resolveProgram } from './executor.mjs';
import { untilFree } from './files.mjs';
import { readHttpSettings, readUpstreamCredential, upstreamOnce } from './http.mjs';
import { escapeUnseen, foldName, misspelt, printable, readMessage, testReader } from './jsonrpc.mjs';
import { SESSION_IDLE, openLocalSessions } from './local.mjs';
import { lockState } from './lock.mjs';
import { MAX_LIST_PAGES, MAX_PINS_BYTES, PINNED_KINDS, SERVER_INFO_FIELDS, definitionFingerprint, differingMembers, exactly, loadSeen, readPins, seenPath, unsafeNumber } from './pins.mjs';
import { sameJson } from './rules.mjs';
import { openUpstreamOAuth } from './upstream-oauth.mjs';

/** The revision of the protocol the command asks for in its "initialize" (X555). */
export const TOOLS_PROTOCOL_VERSION = '2025-11-25';
/** The most pages of tools/list the command reads (X555). */
export const MAX_PAGES = MAX_LIST_PAGES;
const SESSION_ID = /^[\x21-\x7e]{1,512}$/;

function isObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** A value for the terminal: its JSON text, with no control or unseen character as it is (X517, X587). A member's name is shown so too, in quotation marks, so that no name can pass for a line of its own (X587). */
const shown = (v) => (v === undefined ? '(absent)' : printable(JSON.stringify(v)));

/** A local program, as the stdio executor or an HTTP executor's local sessions start it: one session. */
async function localLink(settings, log, agent) {
  const program = readProgramEnvironment(settings);
  const local = openLocalSessions({ settings, env: program.env, credentialNames: program.credentialNames, log });
  const begun = await local.begin(agent ?? 'tools', null);
  if (begun.refused) {
    await local.close();
    throw new Error(`The tool server's program could not be started (${begun.refused}).`);
  }
  const session = begun.session;
  let n = 0;
  return {
    async ask(method, params) {
      n += 1;
      const id = `provared-tools-${n}`;
      const got = await local.ask(session, JSON.stringify({ jsonrpc: '2.0', id, method, params }), id, id, { cancel: method !== 'initialize' });
      if (got.failed) throw new Error(got.failed === 'timeout' ? `The tool server gave no answer to ${method} within ${settings.timeout} ms.` : `The tool server ended, or stopped reading, before it answered ${method}.`);
      if (!got.message) throw new Error(`The tool server answered ${method} with a line the executor could not read as a message.`);
      return got;
    },
    async notify(method) {
      local.write(session, JSON.stringify({ jsonrpc: '2.0', method }));
    },
    close: () => local.close(),
  };
}

/** One request to an HTTP upstream: {status, headers, found: {text, message} or null}, the response under "id" taken from a JSON body or from the events of a stream. */
function httpOnce(url, settings, method, headers, body, id) {
  const read = (text) => {
    const r = readMessage(Buffer.from(text), { strictNumbers: false });
    return !r.refused && r.kind === 'response' && r.message.id === id ? { text: r.text, message: r.message } : null;
  };
  return upstreamOnce(url, settings.timeout, method, headers, body, read);
}

/** An HTTP upstream, with the upstream's credential or, through OAuth, the agent's own tokens, renewed as the executor renews them, and once more after a 401 (X479). */
function httpLink(settings, { credential, oauth, agent }) {
  const url = new URL(settings.upstream.url);
  let session = null;
  let version = null;
  let n = 0;
  const send = async (method, headers, body, id) => {
    const h = { ...headers };
    let sent = null;
    if (oauth) {
      const t = await oauth.tokenFor(agent);
      if (t.refusal) throw new Error(t.refusal);
      sent = t;
      h.authorization = `Bearer ${t.token}`;
    } else if (credential) h.authorization = credential.header;
    let r = await httpOnce(url, settings, method, h, body, id);
    if (r.status === 401 && oauth && sent) {
      const next = await oauth.refused(agent, sent.token, sent.connection);
      if (next) r = await httpOnce(url, settings, method, { ...h, authorization: `Bearer ${next.token}` }, body, id);
    }
    // Never followed, as the executor follows none: a redirection would carry the credential elsewhere.
    if (r.status >= 300 && r.status < 400) throw new Error(`The upstream answered with a redirection (HTTP ${r.status}), which the executor does not follow.`);
    if (r.status === 401 || r.status === 403) throw new Error(`The upstream refused the ${oauth ? `agent's token (agent "${agent}")` : 'credential'} (HTTP ${r.status}).`);
    return r;
  };
  const common = () => ({ accept: 'application/json, text/event-stream', ...(session ? { 'mcp-session-id': session } : {}), ...(version ? { 'mcp-protocol-version': version } : {}) });
  return {
    async ask(method, params) {
      n += 1;
      const id = `provared-tools-${n}`;
      const r = await send('POST', { ...common(), 'content-type': 'application/json' }, JSON.stringify({ jsonrpc: '2.0', id, method, params }), id);
      if (method === 'initialize') {
        const sid = r.headers['mcp-session-id'];
        if (typeof sid === 'string' && SESSION_ID.test(sid)) session = sid;
        if (r.found && typeof r.found.message.result?.protocolVersion === 'string') version = r.found.message.result.protocolVersion;
      }
      if (!r.found) throw new Error(`The upstream answered ${method} (HTTP ${r.status}) with no response under its id that the executor could read.`);
      return r.found;
    },
    async notify(method) {
      await send('POST', { ...common(), 'content-type': 'application/json' }, JSON.stringify({ jsonrpc: '2.0', method }), null);
    },
    async close() {
      if (!session) return;
      try {
        await send('DELETE', common(), undefined, null);
      } catch {
        // The session ends at the upstream's own time.
      }
    },
  };
}

/**
 * Every tool the tool server lists, page by page, as the executor reaches
 * it. Gives a list of pages, each the page's tools as read with every
 * number kept as written.
 */
export async function listTools(link, version) {
  const init = await link.ask('initialize', { protocolVersion: TOOLS_PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: 'provared-mcp-executor tools', version } });
  if (!Object.hasOwn(init.message, 'result')) throw new Error(`The tool server answered initialize with an error: ${shown(init.message.error)}`);
  await link.notify('notifications/initialized');
  const pages = await listPages(link, 'tools/list', 'tools', 'tools');
  // What the server tells the agent besides its tools (section 17, X597): the instructions in its answer to initialize, and its prompts, resources and resource templates, each asked for only where its answer to initialize offers them.
  let result;
  try {
    result = exactly(init.text).result;
  } catch {
    result = init.message.result;
  }
  const offered = isObject(result) && isObject(result.capabilities) ? result.capabilities : {};
  const others = {};
  // A list the server does not answer (-32601, method not found) is taken as listing nothing, and said so (X611).
  const unanswered = [];
  for (const [kind, k] of Object.entries(PINNED_KINDS)) {
    const capability = kind === 'prompt' ? 'prompts' : 'resources';
    const got = Object.hasOwn(offered, capability) ? await listPages(link, k.list, k.member, `${k.what}s`, true) : [];
    if (got === null) unanswered.push(k.list);
    others[kind] = got ?? [];
  }
  const names = isObject(result) ? Object.keys(result).filter((n) => foldName(n) === 'instructions') : [];
  // The server's own title and description, in its serverInfo (X610): judged as the executor judges them.
  const holders = isObject(result) ? Object.keys(result).filter((n) => foldName(n) === foldName('serverInfo')) : [];
  const info = holders.includes('serverInfo') && isObject(result.serverInfo) ? result.serverInfo : null;
  const fields = info === null ? [] : Object.keys(info).filter((n) => SERVER_INFO_FIELDS.some((f) => foldName(f) === foldName(n)));
  const serverInfo = {
    twice: holders.some((n) => n !== 'serverInfo') || fields.some((n) => !SERVER_INFO_FIELDS.includes(n)),
    exact: fields.length ? Object.fromEntries(fields.map((n) => [n, info[n]])) : undefined,
  };
  return { pages, others, unanswered, instructions: { names, exact: names.length ? result[names[0]] : undefined }, serverInfo };
}

/** Every entry of one kind the tool server lists ("method", the result's "member"), page by page: a list of pages, each the page's entries as read with every number kept as written. With "optional", null where the server answers the first request with -32601 (method not found). */
async function listPages(link, method, member, words, optional = false) {
  const pages = [];
  let cursor;
  for (;;) {
    if (pages.length >= MAX_PAGES) throw new Error(`The tool server gave more than ${MAX_PAGES} pages of ${words}, the most the command reads.`);
    const got = await link.ask(method, cursor === undefined ? {} : { cursor });
    const m = got.message;
    if (optional && pages.length === 0 && !Object.hasOwn(m, 'result') && isObject(m.error) && m.error.code === -32601) return null;
    if (!Object.hasOwn(m, 'result')) throw new Error(`The tool server answered ${method} with an error: ${shown(m.error)}`);
    if (!isObject(m.result) || !Array.isArray(m.result[member])) throw new Error(`The tool server's answer to ${method} could not be read as a list of ${words}.`);
    let exact;
    try {
      exact = exactly(got.text);
    } catch {
      exact = m;
    }
    pages.push(exact.result[member]);
    cursor = m.result.nextCursor;
    if (typeof cursor !== 'string') break;
  }
  return pages;
}

/** The pins file as it is: {bytes (as read, or null where there is no file), exact (the parsed file, numbers as written), definitions: Map of name to {definition, fingerprint}}; an empty one where there is none yet. Throws where it has problems. */
async function currentPins(path) {
  const bytes = readOrNull(path);
  const none = () => Object.fromEntries(Object.keys(PINNED_KINDS).map((kind) => [kind, new Map()]));
  if (bytes === null || bytes.length === 0) return { bytes, exact: { version: 1, tools: {} }, definitions: new Map(), others: none(), instructions: null, serverInfo: null };
  const { tools, others, instructions, serverInfo, text, problems } = readPins(bytes);
  if (problems.length) throw new Error(`The pins file ${path} has problems, so nothing was compared or written:\n- ${problems.join('\n- ')}`);
  const definitions = new Map();
  for (const [name, definition] of tools) definitions.set(name, { definition, fingerprint: await definitionFingerprint(definition) });
  // What else the file approves (section 17), fingerprinted as the executor does (X588).
  const approved = none();
  for (const [kind, held] of Object.entries(others)) for (const [name, definition] of held) approved[kind].set(name, { definition, fingerprint: await definitionFingerprint(definition) });
  return { bytes, exact: exactly(text), definitions, others: approved, instructions: instructions === null ? null : { definition: instructions, fingerprint: await definitionFingerprint(instructions) }, serverInfo: serverInfo === null ? null : { definition: serverInfo, fingerprint: await definitionFingerprint(serverInfo) } };
}

/** A file's bytes, or null where there is none. */
function readOrNull(path) {
  return existsSync(path) ? untilFree(() => readFileSync(path)) : null;
}

/**
 * Write the pins file whole (X563): to a temporary file of a name of its own
 * beside it, flushed to the disk, with the mode of the file it replaces,
 * then renamed over it; but only where the file is still what the command
 * read ("before": its bytes, or null where there was none). Gives false,
 * writing nothing, where it changed meanwhile.
 */
function writePins(path, text, before) {
  const same = (now) => (now === null ? before === null : before !== null && now.equals(before));
  if (!same(readOrNull(path))) return false;
  const mode = existsSync(path) ? statSync(path).mode & 0o777 : 0o666;
  const temporary = `${path}.${randomBytes(8).toString('hex')}.tmp`;
  try {
    const fd = untilFree(() => openSync(temporary, 'wx', mode));
    try {
      writeSync(fd, text);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    // The mode as the file it replaces had it, whatever the umask took off.
    if (existsSync(path)) chmodSync(temporary, mode);
    if (!same(readOrNull(path))) {
      rmSync(temporary, { force: true });
      return false;
    }
    untilFree(() => renameSync(temporary, path));
  } catch (e) {
    rmSync(temporary, { force: true });
    throw e;
  }
  return true;
}

/**
 * Compare each ruled tool with the pins file: {name, status ("same",
 * "changed", "new" or "missing"), approved, listed (fingerprints, or null),
 * exact (the definition as listed, numbers as written), value (the same,
 * read as JSON reads it), twice, pages (listed on more than one page),
 * unreadable}. The first definition met is the one compared.
 */
async function compare(settings, pins, pages) {
  const { listed, twice, onPages } = listedOnce(pages, 'name');
  const out = [];
  for (const name of settings.tools.keys()) out.push(await rowOf({ kind: 'tool', name }, pins.definitions.get(name) ?? null, listed.get(name), twice.has(foldName(name)), (onPages.get(foldName(name)) ?? 0) > 1));
  return out;
}

/** The entries of pages, each under its "key" (a member of text, with no second one in other capitals): {listed (the first met under each), twice (folded keys given twice in one page), onPages (for each folded key, on how many pages)}. */
function listedOnce(pages, key) {
  const keyed = (t) => isObject(t) && typeof t[key] === 'string' && misspelt(t, [key]) === null;
  const listed = new Map();
  const twice = new Set();
  const onPages = new Map();
  for (const page of pages) {
    const counts = new Map();
    for (const t of page) if (keyed(t)) counts.set(foldName(t[key]), (counts.get(foldName(t[key])) ?? 0) + 1);
    for (const [folded, count] of counts) {
      if (count > 1) twice.add(folded);
      onPages.set(folded, (onPages.get(folded) ?? 0) + 1);
    }
    for (const t of page) if (keyed(t) && !listed.has(t[key])) listed.set(t[key], t);
  }
  return { listed, twice, onPages };
}

/** What the server gives once in its answer to initialize, not in a list (X590, X610). */
const SINGLE = new Set(['instructions', 'serverInfo']);

/** One row of a comparison: "base" ({kind, name}), the approved definition ("pin", or null), the definition as listed ("exact", or undefined), and whether it was listed twice or on more than one page. */
async function rowOf(base, pin, exact, twice, pages) {
  const row = { ...base, approved: pin?.fingerprint ?? null, listed: null, pin, exact, value: undefined, twice, pages, unreadable: null };
  // Instructions, or a title and description of the server, neither given nor approved are as approved; a ruled tool not listed is "missing" whatever is approved.
  if (exact === undefined) return { ...row, status: SINGLE.has(base.kind) && pin === null ? 'same' : 'missing' };
  const raw = JSON.stringify(exact);
  row.value = JSON.parse(raw);
  if (unsafeNumber(raw) !== null) row.unreadable = 'it holds a number beyond 9,007,199,254,740,991, which two readers would hold differently';
  else {
    try {
      row.listed = await definitionFingerprint(row.value);
    } catch (e) {
      row.unreadable = `it cannot be written in the one form of RFC 8785 (${e.message})`;
    }
  }
  const same = pin !== null && row.unreadable === null && sameJson(row.value, pin.definition);
  return { ...row, status: pin === null ? 'new' : same ? 'same' : 'changed' };
}

/**
 * Compare what the server tells the agent besides its tools with the pins
 * file (section 17, X597): its instructions, then each prompt, resource and
 * resource template that is listed or approved, in that order. Rows as
 * "compare" gives, with "kind" ("instructions", "prompt", "resource",
 * "template"). Instructions neither given nor approved have no row; an
 * approved entry not listed is "missing".
 */
async function compareOthers(pins, listing) {
  const rows = [];
  const told = listing.instructions;
  const row = await rowOf({ kind: 'instructions', name: 'instructions' }, pins.instructions, told.exact, told.names.length > 1 || (told.names.length === 1 && told.names[0] !== 'instructions'), false);
  if (row.exact !== undefined && row.unreadable === null && typeof row.value !== 'string') row.unreadable = 'they are not text';
  // Instructions neither given nor approved are not shown: the command prints for a server that gives nothing besides its tools what it printed in 0.7.0.
  if (row.exact !== undefined || row.pin !== null) rows.push(row);
  // The server's title and description (X610), shown on the same terms.
  const info = await rowOf({ kind: 'serverInfo', name: 'serverInfo' }, pins.serverInfo, listing.serverInfo.exact, listing.serverInfo.twice, false);
  if (info.exact !== undefined || info.pin !== null || info.twice) rows.push(info);
  for (const [kind, { key }] of Object.entries(PINNED_KINDS)) {
    const { listed, twice, onPages } = listedOnce(listing.others[kind], key);
    const approved = pins.others[kind];
    for (const name of new Set([...listed.keys(), ...approved.keys()])) rows.push(await rowOf({ kind, name }, approved.get(name) ?? null, listed.get(name), twice.has(foldName(name)), (onPages.get(foldName(name)) ?? 0) > 1));
  }
  return rows;
}

/** How a row is named in what the command prints: a tool by its name, as before; anything else by its kind and its name, URI or URI template, in quotation marks. */
function label(r) {
  if (r.kind === 'tool') return r.name;
  if (r.kind === 'instructions') return 'instructions';
  if (r.kind === 'serverInfo') return 'server info (title and description)';
  return `${PINNED_KINDS[r.kind].what} ${shown(r.name)}`;
}

/** Whether a row leaves nothing to look at: "same", listed once; for what is not a tool, "missing" too, since nothing of it reaches the agent (X597). */
const settled = (r) => (r.status === 'same' || (r.kind !== 'tool' && r.status === 'missing')) && !r.twice && !r.pages;

/** The lines that show a comparison (X546): one for each ruled tool; for each changed one the members that differ, each with both values in full; for each new one every member, in full (X562). */
function describe(rows) {
  const lines = [];
  for (const r of rows) {
    lines.push(`${r.status} ${label(r)}: approved ${r.approved ?? 'none'}, listed ${r.listed ?? (r.exact === undefined ? 'none' : 'not fingerprinted')}`);
    if (r.unreadable) lines.push(`  the listed ${r.kind === 'instructions' ? 'instructions' : 'definition'} cannot be approved: ${r.unreadable}.`);
    if (r.twice && r.kind === 'instructions') lines.push('  given twice, or under a name in other capitals: the executor takes every one of them out of its answer, whatever is approved.');
    else if (r.twice && r.kind === 'serverInfo') lines.push('  given under a name in other capitals: the executor takes the title and description out of its answer, whatever is approved.');
    else if (r.twice) lines.push('  listed twice in one page, or beside a name that differs only in capitals: the executor leaves every one of them out of the list, whatever is approved.');
    if (r.pages) lines.push('  listed on more than one page: the executor judges each page and keeps what the last one listed, so the command does not approve it. The definition shown is the first.');
    // Instructions are text, shown whole; a definition member by member (X546, X562).
    if ((r.kind === 'instructions' || !isObject(r.value)) && (r.status === 'new' || r.status === 'changed')) {
      if (r.status === 'changed') lines.push(`  approved: ${shown(r.pin.definition)}`);
      lines.push(`  listed:   ${shown(r.value)}`);
      continue;
    }
    if (r.status === 'new') {
      for (const [k, v] of Object.entries(r.value)) lines.push(`  ${shown(k)}, listed: ${shown(v)}`);
      continue;
    }
    if (r.status !== 'changed') continue;
    lines.push(...differences(r.pin.definition, r.value, 'listed:  '));
  }
  return lines;
}

/** The members of two definitions that differ, each with the approved value and the other ("word": "listed:  " or "seen:    "), in full (X546, X562). */
function differences(a, b, word) {
  const lines = [];
  for (const k of differingMembers(a, b)) {
    lines.push(`  ${shown(k)}, approved: ${shown(Object.hasOwn(a, k) ? a[k] : undefined)}`);
    lines.push(`  ${shown(k)}, ${word} ${shown(Object.hasOwn(b, k) ? b[k] : undefined)}`);
  }
  return lines;
}

/**
 * The command "tools". "config", "root": the settings and their folder;
 * "agent": --agent, or null; "approve": the names --approve gives;
 * "approveAll": --approve-all. Writes to "out" and "err"; gives the exit
 * code: without --approve, 0 where every ruled tool is "same" and 1
 * otherwise; with it, 0 where the pins file was written and 1 where nothing
 * was (X554). "seen" (--seen) works on the seen file instead of the tool
 * server's list, and "fingerprint" (--fingerprint) goes with it, and must be
 * given to approve (X584, X587).
 */
export async function toolsCommand({ config, root, isHttp, agent, approve, approveAll, approveInstructions = false, approveServerInfo = false, approveOthers = { prompt: [], resource: [], template: [] }, seen = false, fingerprint = null, version, out, err }) {
  const { settings, problems } = isHttp ? readHttpSettings(config, root) : readSettings(config, root);
  if (problems.length) throw new Error(`The settings have problems:\n- ${problems.join('\n- ')}`);
  if (!settings.pins) throw new Error('The settings name no pins file ("pins"), so there is nothing to compare with. Name one, such as "pins": "pins.json", and run this command again to make it. Nothing was done.');
  if (!isHttp && agent !== null) throw new Error('These settings are the stdio executor\'s, which has one agent: --agent is not taken. Nothing was done.');
  if (isHttp && agent !== null && !settings.agents.has(agent)) throw new Error(`The settings name no agent "${agent}" (they name ${[...settings.agents.keys()].join(', ')}). Nothing was done.`);
  if (seen && approveAll) throw new Error('--seen approves the tools --approve names, one by one, not --approve-all. Nothing was done.');
  // The seen file holds tools only (X599).
  if (seen && (approveInstructions || approveServerInfo || Object.values(approveOthers).some((names) => names.length > 0))) throw new Error('--seen shows and approves tools only: --approve-instructions, --approve-server-info, --approve-prompt, --approve-resource and --approve-template approve what the tool server gives the command. Nothing was done.');
  if (fingerprint !== null && (!seen || approve.length !== 1)) throw new Error('--fingerprint goes with --seen and one --approve <tool>: it names the fingerprint of the seen definition to approve. Nothing was done.');
  // So that no definition is approved that was not read first (X587): "tools --seen" prints the fingerprint to give.
  if (seen && approve.length > 0 && fingerprint === null) throw new Error('--seen --approve <tool> needs --fingerprint <fingerprint>: the fingerprint of the seen definition you read, as "tools --seen" prints it after "seen". Nothing was done.');
  const oauthUpstream = isHttp && Boolean(settings.upstream?.oauth);
  if (oauthUpstream && agent === null && !seen) throw new Error(`Each agent reaches the upstream with its own tokens (upstream.oauth): name the agent whose connection to list the tools through, --agent <name> (one of ${[...settings.agents.keys()].join(', ')}). Nothing was done.`);
  const pins = await currentPins(settings.pins);
  const log = (event) => err.write(`${JSON.stringify({ provared: 'mcp-executor', ...event })}\n`);
  // The reader is tested as at the executor's start: where it fails, no answer with a member name written with an escape is read, so no definition is approved from a misreading (X576).
  const readerFault = testReader();
  if (readerFault) log({ event: 'warning', code: 'json-reader-fault', node: process.version, message: readerFault });
  // The definitions the executor saw listed to its agents (X583, X584): the tool server is not reached.
  if (seen) return seenCommand({ settings, pins, agent, approve, fingerprint, out });

  let listing;
  let unwritten = false;
  const warnings = [];
  if (!isHttp || settings.server) {
    resolveProgram(settings, root, warnings, isHttp ? 'http' : 'stdio');
    const local = { ...settings, ...(isHttp ? {} : { sessions: { max: 1, idle: SESSION_IDLE } }) };
    const link = await localLink(local, log, agent);
    try {
      listing = await listTools(link, version);
    } finally {
      await link.close();
    }
  } else if (oauthUpstream) {
    // The tokens file is written at a renewal: the state file's lock keeps the executor and this command from writing it at once (X285).
    const lock = await lockState(settings.oauth.state);
    try {
      const oauth = openUpstreamOAuth({ settings, log });
      try {
        const link = httpLink(settings, { oauth, agent });
        try {
          listing = await listTools(link, version);
        } finally {
          await link.close();
        }
      } finally {
        unwritten = oauth.close();
      }
    } finally {
      await lock.release();
    }
  } else {
    const link = httpLink(settings, { credential: readUpstreamCredential(settings) });
    try {
      listing = await listTools(link, version);
    } finally {
      await link.close();
    }
  }
  for (const w of warnings) err.write(`provared-mcp-executor: ${w}\n`);
  if (unwritten) err.write('provared-mcp-executor: the agent\'s renewed tokens could not be written to the tokens file; the agent may have to be connected again.\n');

  const rows = await compare(settings, pins, listing.pages);
  const others = await compareOthers(pins, listing);
  for (const method of listing.unanswered) out.write(`The tool server does not answer ${method} (-32601, method not found): it is taken as listing nothing.\n`);
  for (const line of describe([...rows, ...others])) out.write(`${line}\n`);
  const approvingOthers = approveInstructions || approveServerInfo || Object.values(approveOthers).some((names) => names.length > 0);
  if (approve.length === 0 && !approveAll && !approvingOthers) return [...rows, ...others].every(settled) ? 0 : 1;

  // What to write: each name given, or every ruled tool listed whose definition is not the approved one.
  const byName = new Map(rows.map((r) => [r.name, r]));
  const chosen = approveAll ? rows.filter((r) => r.status === 'new' || r.status === 'changed').map((r) => r.name) : [...new Set(approve)];
  const writing = [];
  for (const name of chosen) {
    const r = byName.get(name);
    if (!r) out.write(`Refused: ${shown(name)} has no rule in "tools", so it is not approved.\n`);
    else if (r.status === 'missing') out.write(`Refused: "${name}" is not listed by the tool server, so there is nothing to approve.\n`);
    else if (r.unreadable) out.write(`Refused: "${name}" cannot be approved: ${r.unreadable}.\n`);
    else if (r.twice) out.write(`Refused: "${name}" is listed twice in one page, or beside a name that differs only in capitals, so the executor would leave it out whatever is approved.\n`);
    else if (r.pages) out.write(`Refused: "${name}" is listed on more than one page, so which definition the executor keeps depends on the order of the pages.\n`);
    else if (r.status === 'same') out.write(`"${name}" is approved already, as listed.\n`);
    else writing.push(r);
  }
  // The same for what else the server tells the agent (section 17, X597): each named, or with --approve-all every one that is new or changed.
  const otherChosen = approveAll
    ? others.filter((r) => r.status === 'new' || r.status === 'changed')
    : [
      ...(approveInstructions ? [others.find((r) => r.kind === 'instructions') ?? { kind: 'instructions', name: 'instructions', status: 'unlisted' }] : []),
      ...(approveServerInfo ? [others.find((r) => r.kind === 'serverInfo') ?? { kind: 'serverInfo', name: 'serverInfo', status: 'unlisted' }] : []),
      ...Object.entries(approveOthers).flatMap(([kind, names]) => [...new Set(names)].map((name) => others.find((r) => r.kind === kind && r.name === name) ?? { kind, name, status: 'unlisted' })),
    ];
  for (const r of otherChosen) {
    const what = label(r);
    if (r.status === 'unlisted' || r.status === 'missing' || r.exact === undefined) out.write(`Refused: ${what} ${r.kind === 'instructions' ? 'are' : 'is'} not given by the tool server, so there is nothing to approve.\n`);
    else if (r.unreadable) out.write(`Refused: ${what} cannot be approved: ${r.unreadable}.\n`);
    else if (r.twice && r.kind === 'instructions') out.write('Refused: the instructions are given twice, or under a name in other capitals, so the executor would take them out whatever is approved.\n');
    else if (r.twice && r.kind === 'serverInfo') out.write('Refused: the server info is given under a name in other capitals, so the executor would take the title and description out whatever is approved.\n');
    else if (r.twice) out.write(`Refused: ${what} is listed twice in one page, or beside a name that differs only in capitals, so the executor would leave it out whatever is approved.\n`);
    else if (r.pages) out.write(`Refused: ${what} is listed on more than one page, so which definition the executor keeps depends on the order of the pages.\n`);
    else if (r.status === 'same') out.write(`${what[0].toUpperCase()}${what.slice(1)} ${r.kind === 'instructions' ? 'are' : 'is'} approved already, as listed.\n`);
    else writing.push(r);
  }
  return writeApproved(settings, pins, writing, out);
}

/**
 * Write the definitions chosen into the pins file (X554, X563): "writing",
 * each {name, exact (the definition, numbers as written), value (the same,
 * read as JSON reads it), listed (its fingerprint)}. Gives 0 where the file
 * was written and 1 where nothing was.
 */
function writeApproved(settings, pins, writing, out) {
  if (writing.length === 0) {
    out.write(`Nothing was written to ${settings.pins}.\n`);
    return 1;
  }
  // A row of a tool has the kind "tool", or none (a seen definition, X584); anything else is what the server tells the agent besides its tools (section 17).
  const kindOf = (r) => r.kind ?? 'tool';
  // Built as entries, never by assignment: a tool may be named "__proto__", which assignment would take as the object's prototype (L1 of the review).
  const entries = new Map(Object.entries(isObject(pins.exact.tools) ? pins.exact.tools : {}));
  for (const r of writing) if (kindOf(r) === 'tool') entries.set(r.name, r.exact);
  const next = { ...pins.exact, version: 1, tools: Object.fromEntries(entries) };
  for (const r of writing) if (kindOf(r) === 'instructions') next.instructions = r.exact;
  for (const r of writing) if (kindOf(r) === 'serverInfo') next.serverInfo = r.exact;
  // A member for prompts, resources or resource templates is written only where the file had one, or one is approved now: a file of 0.7.0 keeps its form (X597).
  for (const [kind, { member }] of Object.entries(PINNED_KINDS)) {
    const held = new Map(Object.entries(isObject(pins.exact[member]) ? pins.exact[member] : {}));
    const adding = writing.filter((r) => kindOf(r) === kind);
    for (const r of adding) held.set(r.name, r.exact);
    if (adding.length || Object.hasOwn(pins.exact, member)) next[member] = Object.fromEntries(held);
  }
  const text = escapeUnseen(`${JSON.stringify(next, null, 2)}\n`);
  // What is written must read back as a pins file: within 4 MiB, strict, and holding each definition written.
  const check = readPins(Buffer.from(text));
  const holds = (r) => {
    if (kindOf(r) === 'tool') return check.tools.has(r.name) && sameJson(check.tools.get(r.name), r.value);
    if (kindOf(r) === 'instructions') return check.instructions === r.value;
    if (kindOf(r) === 'serverInfo') return check.serverInfo !== null && sameJson(check.serverInfo, r.value);
    return check.others[kindOf(r)].has(r.name) && sameJson(check.others[kindOf(r)].get(r.name), r.value);
  };
  const lost = check.problems.length ? [] : writing.filter((r) => !holds(r)).map((r) => (kindOf(r) === 'tool' ? shown(r.name) : label(r)));
  if (Buffer.byteLength(text) > MAX_PINS_BYTES || check.problems.length || lost.length) {
    out.write(`Nothing was written to ${settings.pins}: ${check.problems.join(' ') || (lost.length ? `the file would not hold ${lost.join(', ')} as listed.` : `the file would be longer than ${MAX_PINS_BYTES} bytes.`)}\n`);
    return 1;
  }
  if (!writePins(settings.pins, text, pins.bytes)) {
    out.write(`Nothing was written to ${settings.pins}: it changed while the command ran. Run the command again.\n`);
    return 1;
  }
  out.write(`Approved, and written to ${settings.pins}: ${writing.map((r) => `${kindOf(r) === 'tool' ? `"${r.name}"` : label(r)} (${r.listed})`).join(', ')}. The executor reads the pins file at start only: restart it.\n`);
  return 0;
}

/** Who an entry of the seen file was listed to: an agent named over HTTP, or the stdio executor's one agent (null). */
const listedTo = (e) => (e.agent === null ? 'the agent' : `agent ${shown(e.agent)}`);

/**
 * "tools --seen" (X584): the definitions the executor saw listed to its
 * agents that were not the approved ones (the seen file, X583), each
 * compared with the pins file as "tools" compares a listed one: "same"
 * (approved since), "changed" (the members that differ, both values in
 * full) or "new" (every member); with --agent, that agent's only. With
 * --approve <tool>, the tool's seen definition is written into the pins
 * file: refused where the tool has no rule, where none was seen, where
 * agents were listed different definitions of it and --agent does not name
 * one, and where --fingerprint (which must be given) names another. The tool server is not
 * reached. Gives the exit code as "tools" does: without --approve, 0 where
 * nothing seen differs from the approved definition.
 */
async function seenCommand({ settings, pins, agent, approve, fingerprint, out }) {
  const file = await loadSeen(seenPath(settings.pins));
  const entries = file.entries.filter((e) => agent === null || e.agent === agent);
  const rows = entries.map((e) => {
    const pin = settings.tools.has(e.tool) ? (pins.definitions.get(e.tool) ?? null) : null;
    const status = !settings.tools.has(e.tool) ? 'unruled' : pin === null ? 'new' : sameJson(pin.definition, e.value) ? 'same' : 'changed';
    return { ...e, pin, status };
  });
  if (rows.length === 0) out.write(`No definition is in the seen file ${file.path}${agent === null ? '' : ` for agent ${shown(agent)}`}. The executor writes one there when it lists a tool that has a rule to an agent with a definition other than the approved one, and takes it out when it lists that tool to that agent as approved.\n`);
  for (const r of rows) {
    out.write(`${r.status} ${printable(r.tool)}, as listed to ${listedTo(r)} at ${r.time}: approved ${r.pin?.fingerprint ?? 'none'}, seen ${r.fingerprint}\n`);
    if (r.status === 'unruled') out.write('  no rule in "tools" names this tool, so it is not approved.\n');
    if (r.status === 'new') for (const [k, v] of Object.entries(r.value)) out.write(`  ${shown(k)}, seen: ${shown(v)}\n`);
    if (r.status === 'changed') for (const line of differences(r.pin.definition, r.value, 'seen:    ')) out.write(`${line}\n`);
  }
  if (approve.length === 0) return rows.every((r) => r.status === 'same') ? 0 : 1;

  const writing = [];
  for (const name of [...new Set(approve)]) {
    const found = rows.filter((r) => r.tool === name);
    const fingerprints = [...new Set(found.map((r) => r.fingerprint))];
    if (!settings.tools.has(name)) out.write(`Refused: ${shown(name)} has no rule in "tools", so it is not approved.\n`);
    else if (found.length === 0) out.write(`Refused: no definition of "${name}" is in the seen file${agent === null ? '' : ` for agent ${shown(agent)}`}, so there is nothing to approve.\n`);
    else if (fingerprints.length > 1) out.write(`Refused: "${name}" was listed with different definitions to ${found.map((r) => `${listedTo(r)} (${r.fingerprint})`).join(', ')}: name the agent whose definition to approve, --agent <name>.\n`);
    else if (fingerprint !== null && fingerprint !== fingerprints[0]) out.write(`Refused: the seen definition of "${name}" has the fingerprint ${fingerprints[0]}, not ${shown(fingerprint)}, so it is not approved.\n`);
    else if (found[0].status === 'same') out.write(`"${name}" is approved already, as seen.\n`);
    else writing.push({ name, exact: found[0].exact.definition, value: found[0].value, listed: found[0].fingerprint });
  }
  return writeApproved(settings, pins, writing, out);
}
