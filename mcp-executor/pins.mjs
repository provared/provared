// Pinned tools (DESIGN.md, section 16): each ruled tool's definition, as
// the administrator approved it, kept in a file of the executor's own (the
// settings' "pins").
//
// The executor lets a call through by the tool's name and the permission's
// action. What the agent's model is told about the tool comes from the
// tool server's tools/list, and the server can change it at any time; a
// changed tool keeps its name, and so its rule. With "pins", a ruled tool
// whose definition is not the approved one is left out of every tools/list
// answer, and a call to it is refused, until someone approves it again. A
// call to a ruled tool not listed to the agent since the start is judged
// against a list the executor asks the tool server for itself (X582).
//
// A tool's fingerprint is the SHA-256 of its whole definition in the one
// form of RFC 8785, every member included (X538): the same canonical form
// and digest as the rules on content (rules.mjs). The pins file holds the
// definitions themselves, never their fingerprints (X539), and is read as
// strictly as the rules file. Every receipt and denial of a call to a ruled
// tool names "executor.tool", the fingerprint of its approved definition
// (X545). Nothing in the permission changes (X549).
//
// A server may list one tool differently to different clients. So the
// executor keeps, beside the pins file, the definition it last saw listed
// to each agent where that was not the approved one (the seen file, X583),
// and the command can approve exactly that definition (X584). The seen
// file approves nothing by itself.

import { argumentsFingerprint } from 'provared';
import { randomBytes } from 'node:crypto';
import { closeSync, existsSync, fsyncSync, openSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { untilFree } from './files.mjs';
import { MAX_DEPTH, MAX_ELEMENTS, MAX_LINE_BYTES, escapedName, foldName, misspelt, refusingEscapedNames, repeatedName, walkText } from './jsonrpc.mjs';
import { sameJson } from './rules.mjs';

/** The document, in every receipt and denial of a call to a ruled tool, whose fingerprint is that of the tool's approved definition (a label). */
export const TOOL_PIN_DOCUMENT = 'executor.tool';
/** The action a denial carries for a call to a ruled tool whose definition, as last listed to the agent, is not the approved one, or that has none (X544). */
export const TOOL_CHANGED_ACTION = 'executor.tool-changed';
/** The most bytes a pins file may have: 4 MiB. */
export const MAX_PINS_BYTES = 4 * 1024 * 1024;
/** The most pages of tools/list read in one go: by the command (X555), and by the executor for a list it asks for itself (X582). */
export const MAX_LIST_PAGES = 1000;

function isObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** The fingerprint of a tool's definition: the SHA-256 of the definition in the one form of RFC 8785, in base64url (X538). */
export function definitionFingerprint(definition) {
  return argumentsFingerprint(definition);
}

const SAFE = BigInt(Number.MAX_SAFE_INTEGER);

/**
 * The first number in a JSON text whose whole part lies beyond 2^53 - 1
 * either way, written with a fraction or an exponent or not, or null (X551,
 * X564). Two readers would hold such a number differently, or one reader
 * two such numbers the same: 9007199254740992.0 and 9007199254740993.0 are
 * one double. The text must already be known to be JSON.
 */
export function unsafeNumber(text) {
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      i = j;
    } else if (c === '-' || (c >= '0' && c <= '9')) {
      let j = i + 1;
      while (j < text.length && /[0-9.eE+-]/.test(text[j])) j++;
      const token = text.slice(i, j);
      if (beyondSafe(token)) return token;
      i = j - 1;
    }
  }
  return null;
}

/** Whether the whole part of a JSON number's value lies beyond 2^53 - 1, worked out exactly from its digits. */
function beyondSafe(token) {
  // eslint-disable-next-line security/detect-unsafe-regex -- no repetition inside repetition can match the same text two ways (runs of digits kept apart by a full stop and an "e" the digits cannot match), so matching takes time in step with the text.
  const m = /^-?([0-9]+)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/.exec(token);
  if (!m) return false;
  const digits = (m[1] + (m[2] ?? '')).replace(/^0+/, '');
  if (digits === '') return false;
  // The value is digits × 10^shift; its whole part has digits.length + shift digits.
  const shift = Number(m[3] ?? '0') - (m[2] ?? '').length;
  const whole = digits.length + shift;
  if (whole <= 0) return false;
  if (whole > 16) return true;
  return BigInt(shift >= 0 ? digits + '0'.repeat(shift) : digits.slice(0, whole)) > SAFE;
}

/** A JSON text read again with every number kept as written (JSON.rawJSON), so that writing it back changes no digit (X51). */
export function exactly(text) {
  return JSON.parse(text, (k, v, context) => (typeof v === 'number' ? JSON.rawJSON(context.source) : v));
}

/**
 * Read a pins file strictly (X539): UTF-8 with a strict decoder (a
 * byte-order mark at the start is dropped, as for the settings), JSON, no
 * member named twice, no number beyond 9,007,199,254,740,991 (X564),
 * "version" 1, "tools" an object, no other member at the top, at most 4
 * MiB. Each entry is a definition whose "name" is the entry's name.
 * Gives {tools: Map of name to definition, parsed, text, problems}.
 */
export function readPins(input) {
  const no = (problem) => ({ tools: null, parsed: null, text: null, problems: [problem] });
  if (input.length > MAX_PINS_BYTES) return no(`The pins file is longer than ${MAX_PINS_BYTES} bytes.`);
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(input);
  } catch {
    return no('The pins file is not UTF-8: it holds bytes that are not part of any character.');
  }
  const clean = text.replace(/^﻿/, '');
  let parsed;
  try {
    parsed = JSON.parse(clean);
  } catch (e) {
    return no(`The pins file is not JSON (${e.message}).`);
  }
  const twice = repeatedName(clean);
  if (twice !== null) return no(`The pins file names the member ${JSON.stringify(twice)} twice in one object.`);
  if (unsafeNumber(clean) !== null) return no('The pins file holds a number beyond 9,007,199,254,740,991, which two readers would hold differently.');
  if (!isObject(parsed)) return no('The pins file must be a JSON object: {"version": 1, "tools": {...}}.');
  const problems = [];
  for (const k of Object.keys(parsed)) if (!['version', 'tools'].includes(k)) problems.push(`${JSON.stringify(k)}: is not part of a pins file.`);
  if (parsed.version !== 1) problems.push('version: must be 1.');
  const tools = new Map();
  if (!isObject(parsed.tools)) problems.push('tools: must be an object: each member a tool\'s name, with its definition as the tool server lists it.');
  else {
    for (const [name, definition] of Object.entries(parsed.tools)) {
      if (!isObject(definition) || definition.name !== name) problems.push(`tools.${JSON.stringify(name)}: must be the tool's definition as the tool server lists it: an object whose "name" is ${JSON.stringify(name)}.`);
      else tools.set(name, definition);
    }
  }
  return { tools: problems.length ? null : tools, parsed, text: clean, problems };
}

/**
 * Read the pins file strictly and fingerprint each definition, and the file
 * itself (X548: the SHA-256 of its parsed content in the one form of RFC
 * 8785). Gives {path, fingerprint, definitions: Map of name to {definition,
 * fingerprint}, seen: the seen file beside it (seenFile; nothing is read or
 * written until a list holds a changed tool)}. Throws where the file is
 * missing or empty (with the command that makes it) or has problems.
 */
export async function loadPins(path) {
  let bytes;
  try {
    bytes = untilFree(() => readFileSync(path));
  } catch (e) {
    if (e.code !== 'ENOENT') throw e;
    bytes = Buffer.alloc(0);
  }
  if (bytes.length === 0) throw new Error(`The pins file ${path} (pins) is missing or empty. Make it by approving the tools the upstream lists: "provared-mcp-executor tools --config <settings> --approve-all" (with --agent <name> where the settings name upstream.oauth).`);
  const { tools, parsed, problems } = readPins(bytes);
  if (problems.length) throw new Error(`The pins file ${path} has problems:\n- ${problems.join('\n- ')}`);
  const definitions = new Map();
  for (const [name, definition] of tools) {
    let fingerprint;
    try {
      fingerprint = await definitionFingerprint(definition);
    } catch (e) {
      throw new Error(`The pins file ${path} has problems:\n- tools.${JSON.stringify(name)}: its definition cannot be written in the one form of RFC 8785 (${e.message}).`);
    }
    definitions.set(name, { definition, fingerprint });
  }
  return { path, fingerprint: await argumentsFingerprint(parsed), definitions, seen: seenFile(seenPath(path)) };
}

/**
 * What the start says of the pins against the rules in "tools" (X540): each
 * ruled tool with no approved definition, which is hidden and refused, with
 * the command that approves it; and each entry for a tool no rule names,
 * which is ignored.
 */
export function pinWarnings(settings, pins) {
  const warnings = [];
  const agent = settings.upstream?.oauth ? ' --agent <name>' : '';
  for (const tool of settings.tools.keys()) {
    if (!pins.definitions.has(tool)) warnings.push(`pins: the tool "${tool}" has a rule in "tools" and no approved definition in ${pins.path}, so it is left out of every list of tools and each call to it is refused. Approve it with "provared-mcp-executor tools --config <settings>${agent} --approve ${tool}".`);
  }
  for (const name of pins.definitions.keys()) {
    if (!settings.tools.has(name)) warnings.push(`pins: ${pins.path} holds a definition for ${JSON.stringify(name)}, which no rule in "tools" names; it is ignored.`);
  }
  return warnings;
}

/** The pins, as "check" shows them (X548): the path, how many definitions are approved, the ruled tools with none, and the entries for tools no rule names. */
export function describePins(settings, pins) {
  if (!pins) return null;
  return {
    path: pins.path,
    approved: pins.definitions.size,
    notApproved: [...settings.tools.keys()].filter((t) => !pins.definitions.has(t)),
    notRuled: [...pins.definitions.keys()].filter((n) => !settings.tools.has(n)),
  };
}

/** A tool of a list with a name the executor reads: an object with a text "name", and no second name in other capitals. */
function named(t) {
  return isObject(t) && typeof t.name === 'string' && misspelt(t, ['name']) === null;
}

/**
 * The tools of one page of a tools/list answer ("tools": as read with every
 * number kept as written) without the ruled tools whose definition is not
 * the approved one (X541, X542). A ruled tool with no approved definition
 * is left out (X540). Where one name is listed twice, or two names differ
 * only as foldName folds them and one of them is ruled, every tool under
 * that name is left out: the executor cannot tell which one the client
 * keeps. A definition that holds a number beyond 2^53 - 1 is taken as
 * changed: two readers would hold it differently (X551).
 *
 * What was seen is remembered for the agent (agent.listed: for each ruled
 * tool, whether it was listed as approved; X544), and a change is logged
 * once for each fingerprint seen (X543), with the names of the members that
 * differ (X585), and its definition kept in the seen file for the agent
 * (X583). Gives the tools to show.
 */
export function pinnedTools(tools, settings, pins, agent) {
  const ruled = new Map([...settings.tools.keys()].map((n) => [foldName(n), n]));
  const count = new Map();
  for (const t of tools) {
    if (!named(t)) continue;
    const folded = foldName(t.name);
    if (ruled.has(folded)) count.set(folded, (count.get(folded) ?? 0) + 1);
  }
  const twice = new Set();
  const kept = tools.filter((t) => {
    if (!named(t)) return true;
    const folded = foldName(t.name);
    if (!ruled.has(folded)) return true;
    if (count.get(folded) > 1) {
      twice.add(ruled.get(folded));
      return false;
    }
    // A name that is a ruled tool's only once folded has no rule: it is not pinned, and is shown or hidden as hideUnlisted says (X541).
    if (!settings.tools.has(t.name)) return true;
    const pin = pins.definitions.get(t.name) ?? null;
    const raw = JSON.stringify(t);
    const unsafe = unsafeNumber(raw) !== null;
    const value = JSON.parse(raw);
    const same = pin !== null && !unsafe && sameJson(value, pin.definition);
    agent.listed.set(t.name, same);
    if (same) agent.changeSeen.delete(t.name);
    else seenChanged(agent, t.name, pin, unsafe ? null : value, t, pins.seen ?? null);
    return same;
  });
  for (const name of twice) {
    agent.listed.set(name, false);
    if (agent.changeSeen.get(name) !== 'twice') {
      agent.changeSeen.set(name, 'twice');
      agent.log({ event: 'tool-changed', tool: name, approved: pins.definitions.get(name)?.fingerprint ?? null, seen: null, twice: true });
    }
  }
  return kept;
}

/** The most member names a "tool-changed" line names (X585), and the most characters of each it gives. */
export const MAX_LOGGED_MEMBERS = 20;
const MAX_LOGGED_NAME = 100;

/** The names of the members, at the top of two definitions, whose values differ, or that one has and the other has not: in the order of the first, then of the second. */
export function differingMembers(a, b) {
  return [...new Set([...Object.keys(a), ...Object.keys(b)])].filter((k) => !(Object.hasOwn(a, k) && Object.hasOwn(b, k) && sameJson(a[k], b[k])));
}

/**
 * Log a ruled tool seen changed, once for each fingerprint seen in a row
 * (X543), naming the members that differ from the approved definition
 * (X585: names only, at most 20, each cut to 100 characters; "more" counts
 * those left out); and keep the definition seen in the seen file for this
 * agent (X583), where it could be fingerprinted. The fingerprint is worked
 * out after the list has gone on: the digest is asynchronous, and nothing
 * waits for the log or the file.
 */
function seenChanged(agent, name, pin, value, exact, seenStore) {
  const approved = pin?.fingerprint ?? null;
  (value === null ? Promise.resolve(null) : definitionFingerprint(value).catch(() => null)).then((seen) => {
    const key = seen ?? 'unreadable';
    if (agent.changeSeen.get(name) === key) return;
    agent.changeSeen.set(name, key);
    const differ = pin !== null && value !== null ? differingMembers(pin.definition, value) : null;
    const members = differ === null ? {} : { members: differ.slice(0, MAX_LOGGED_MEMBERS).map((k) => [...k].slice(0, MAX_LOGGED_NAME).join('')), ...(differ.length > MAX_LOGGED_MEMBERS ? { more: differ.length - MAX_LOGGED_MEMBERS } : {}) };
    agent.log({ event: 'tool-changed', tool: name, approved, seen, ...members });
    if (seen !== null && seenStore) seenStore.keep(agent, name, exact, seen);
  });
}

/**
 * Whether a call to a ruled tool is refused as changed (X544): the tool has
 * no approved definition, or its definition as last listed to this agent
 * was not the approved one. A tool not listed to the agent since the start
 * is first looked for in a list the executor asks for itself (X582), which
 * fills agent.listed; this says nothing of one that is still not there
 * (unlistedAfterFetch does).
 */
export function refusedAsChanged(pins, agent, name) {
  if (!pins.definitions.has(name)) return { code: 'tool-changed', message: `The tool "${name}" has no definition the administrator approved, so the call was not sent.` };
  if (agent.listed.get(name) === false) return { code: 'tool-changed', message: `The tool "${name}" was last listed with a definition other than the one the administrator approved, so the call was not sent.` };
  return null;
}

/** The refusal of a call to a ruled tool that the tool server's list, as the executor asked for it itself, does not hold (X582). */
export function unlistedAfterFetch(name) {
  return { code: 'tool-changed', message: `The tool "${name}" was not in the tool server's list of tools when the executor asked for it, so its definition could not be checked against the one the administrator approved, and the call was not sent.` };
}

// --- the seen file (X583) ---

/** The seen file: beside the pins file, its name with ".seen.json" added. */
export function seenPath(pinsPath) {
  return `${pinsPath}.seen.json`;
}
/** The most entries a seen file may hold: one for each agent and ruled tool. */
export const MAX_SEEN_ENTRIES = 1000;
/** The most bytes a seen file may have: those of the longest message the executor reads (16 MiB). It is also read to the depth and number of elements of one message (MAX_DEPTH, MAX_ELEMENTS). */
export const MAX_SEEN_BYTES = MAX_LINE_BYTES;
const SEEN_MEMBERS = ['agent', 'tool', 'fingerprint', 'time', 'definition'];
const FINGERPRINT = /^[A-Za-z0-9_-]{43}$/;
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

/**
 * Read a seen file strictly (X583): within 16 MiB, UTF-8 with a strict
 * decoder (a byte-order mark at the start is dropped), no deeper and with
 * no more elements than one message the executor reads, JSON, no member
 * named twice, no number beyond 9,007,199,254,740,991, and, on a Node.js
 * whose reader fails the start's test, no member name written with an
 * escape (X576). {"version": 1, "entries": [...]}, nothing else at the
 * top; at most 1,000 entries, each {agent (text, or null for the stdio
 * executor's one agent), tool, fingerprint, time, definition} and nothing
 * else, its definition an object whose "name" is "tool" with no second
 * name in other capitals; one entry for each agent and tool. Gives
 * {entries: [{agent, tool, fingerprint, time, value, exact}], problems},
 * "exact" being the entry with every number as written. The fingerprints
 * are not worked out here (loadSeen does).
 */
export function readSeen(input) {
  const no = (problem) => ({ entries: null, problems: [problem] });
  if (input.length > MAX_SEEN_BYTES) return no(`it is longer than ${MAX_SEEN_BYTES} bytes.`);
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(input);
  } catch {
    return no('it is not UTF-8: it holds bytes that are not part of any character.');
  }
  const clean = text.replace(/^﻿/, '');
  const walked = walkText(clean, { depth: MAX_DEPTH, elements: MAX_ELEMENTS });
  if (walked.deep) return no(`it is nested more than ${MAX_DEPTH} levels deep.`);
  if (walked.many) return no(`it holds more than ${MAX_ELEMENTS.toLocaleString('en-GB')} elements.`);
  let parsed;
  try {
    parsed = JSON.parse(clean);
  } catch (e) {
    return no(`it is not JSON (${e.message}).`);
  }
  if (refusingEscapedNames() && escapedName(clean)) return no('it holds a member name written with an escape, which this Node.js may read as another name (X576).');
  const twice = repeatedName(clean);
  if (twice !== null) return no(`it names the member ${JSON.stringify(twice)} twice in one object.`);
  if (unsafeNumber(clean) !== null) return no('it holds a number beyond 9,007,199,254,740,991, which two readers would hold differently.');
  if (!isObject(parsed)) return no('it must be a JSON object: {"version": 1, "entries": [...]}.');
  const problems = [];
  for (const k of Object.keys(parsed)) if (!['version', 'entries'].includes(k)) problems.push(`${JSON.stringify(k)}: is not part of a seen file.`);
  if (parsed.version !== 1) problems.push('version: must be 1.');
  if (!Array.isArray(parsed.entries)) problems.push('entries: must be a list.');
  else if (parsed.entries.length > MAX_SEEN_ENTRIES) problems.push(`entries: holds more than ${MAX_SEEN_ENTRIES} entries.`);
  if (problems.length) return { entries: null, problems };
  const exact = exactly(clean);
  const entries = [];
  const keys = new Set();
  parsed.entries.forEach((e, i) => {
    const at = `entries[${i}]`;
    if (!isObject(e) || Object.keys(e).length !== SEEN_MEMBERS.length || !SEEN_MEMBERS.every((k) => Object.hasOwn(e, k))) return void problems.push(`${at}: must hold exactly ${SEEN_MEMBERS.join(', ')}.`);
    if (e.agent !== null && (typeof e.agent !== 'string' || e.agent === '')) problems.push(`${at}.agent: must be an agent's name, or null.`);
    if (typeof e.tool !== 'string') problems.push(`${at}.tool: must be a tool's name.`);
    if (typeof e.fingerprint !== 'string' || !FINGERPRINT.test(e.fingerprint)) problems.push(`${at}.fingerprint: must be a SHA-256 in base64url.`);
    if (typeof e.time !== 'string' || !TIME.test(e.time) || Number.isNaN(Date.parse(e.time))) problems.push(`${at}.time: must be a time such as 2026-12-05T10:00:00.000Z.`);
    if (!isObject(e.definition) || e.definition.name !== e.tool || misspelt(e.definition, ['name']) !== null) problems.push(`${at}.definition: must be a tool's definition whose "name" is the entry's "tool", with no second name in other capitals.`);
    const key = JSON.stringify([e.agent, e.tool]);
    if (keys.has(key)) problems.push(`${at}: a second entry for the same agent and tool.`);
    keys.add(key);
    entries.push({ agent: e.agent, tool: e.tool, fingerprint: e.fingerprint, time: e.time, value: e.definition, exact: exact.entries[i] });
  });
  return problems.length ? { entries: null, problems } : { entries, problems };
}

/** A file's bytes, or null where there is none. */
function readOrNull(path) {
  try {
    return untilFree(() => readFileSync(path));
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw e;
  }
}

/**
 * Read the seen file for the command (X584): as readSeen, and each entry's
 * fingerprint worked out again from its definition, which must be the one
 * the entry names. Gives {path, entries} (none where there is no file, or
 * it is empty), or throws with every problem.
 */
export async function loadSeen(path) {
  const bytes = readOrNull(path);
  if (bytes === null || bytes.length === 0) return { path, entries: [] };
  const { entries, problems } = readSeen(bytes);
  const fail = (list) => new Error(`The seen file ${path} has problems, so nothing in it was shown or approved:\n- ${list.join('\n- ')}`);
  if (problems.length) throw fail(problems);
  for (const [i, e] of entries.entries()) {
    let fingerprint = null;
    try {
      fingerprint = await definitionFingerprint(e.value);
    } catch {
      fingerprint = null;
    }
    if (fingerprint !== e.fingerprint) problems.push(`entries[${i}].fingerprint: is not the fingerprint of the entry's definition.`);
  }
  if (problems.length) throw fail(problems);
  return { path, entries };
}

/** Write a file whole (X583): to a temporary file of a name of its own beside it, only its owner may read (0600), flushed to the disk, then renamed over it. */
function writeWhole(path, text) {
  const temporary = `${path}.${randomBytes(8).toString('hex')}.tmp`;
  try {
    const fd = untilFree(() => openSync(temporary, 'wx', 0o600));
    try {
      writeFileSync(fd, text);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    untilFree(() => renameSync(temporary, path));
  } catch (e) {
    if (existsSync(temporary)) rmSync(temporary, { force: true });
    throw e;
  }
}

/** The text of a seen file: one entry to a line. */
const seenText = (lines) => `{"version": 1, "entries": [\n${lines.join(',\n')}\n]}\n`;

/**
 * Keep one definition seen (X583): the seen file read again, the entry for
 * this agent and tool put last in place of any earlier one, and the file
 * written whole. Nothing is written where the entry already holds this
 * fingerprint, so its time is when the agent was first listed this
 * definition. A file that cannot be read is written afresh, and the log
 * says so. Where the file would pass its bounds the oldest entries are left
 * out, and the log says so. Never throws: a failure is logged.
 */
function keepSeen(path, agent, tool, definition, fingerprint, now) {
  const log = (event) => {
    try {
      agent.log(event);
    } catch {
      // The log's own failure stops nothing.
    }
  };
  try {
    const own = JSON.stringify(definition);
    if (Buffer.byteLength(own) > MAX_PINS_BYTES) return log({ event: 'seen-not-written', tool, file: path, reason: `the definition is longer than ${MAX_PINS_BYTES} bytes, more than a pins file may hold` });
    let kept = [];
    const bytes = readOrNull(path);
    if (bytes !== null && bytes.length > 0) {
      const read = readSeen(bytes);
      if (read.problems.length) log({ event: 'warning', code: 'seen-file-unreadable', message: `The seen file ${path} could not be read (${read.problems.join(' ')}), so it is written afresh.` });
      else kept = read.entries;
    }
    const name = agent.name ?? null;
    const before = kept.find((e) => e.agent === name && e.tool === tool);
    if (before && before.fingerprint === fingerprint) return undefined;
    const entries = kept.filter((e) => e !== before).map((e) => e.exact);
    entries.push({ agent: name, tool, fingerprint, time: new Date(now).toISOString(), definition });
    const lines = entries.map((e) => JSON.stringify(e));
    // Bounds: the oldest entries are left out first; the new one is last.
    const sizes = lines.map((l) => Buffer.byteLength(l) + 2);
    const counts = lines.map((l) => walkText(l).elements + 1);
    let bytesNow = sizes.reduce((a, b) => a + b, 32);
    let elementsNow = counts.reduce((a, b) => a + b, 2);
    let dropped = 0;
    while (lines.length - dropped > 1 && (lines.length - dropped > MAX_SEEN_ENTRIES || bytesNow > MAX_SEEN_BYTES || elementsNow > MAX_ELEMENTS)) {
      bytesNow -= sizes[dropped];
      elementsNow -= counts[dropped];
      dropped += 1;
    }
    const text = seenText(lines.slice(dropped));
    const check = readSeen(Buffer.from(text));
    if (check.problems.length) return log({ event: 'seen-not-written', tool, file: path, reason: `the file would not read back: ${check.problems.join(' ')}` });
    writeWhole(path, text);
    if (dropped) log({ event: 'warning', code: 'seen-file-full', message: `The seen file ${path} was at its bounds (${MAX_SEEN_ENTRIES} entries, ${MAX_SEEN_BYTES} bytes, ${MAX_ELEMENTS} elements): the ${dropped} oldest entries were left out.` });
  } catch (e) {
    log({ event: 'seen-not-written', tool, file: path, reason: e.message });
  }
  return undefined;
}

/**
 * The seen file of one executor (X583): "keep(agent, tool, definition,
 * fingerprint)" keeps the definition of a ruled tool, as listed to that
 * agent ("agent.name", null for the stdio executor; "agent.log"), that is
 * not the approved one. One write at a time, in the order asked; nothing
 * waits for it, and a failure is logged and stops nothing. It never
 * touches the pins file, and approves nothing.
 */
export function seenFile(path, now = Date.now) {
  let chain = Promise.resolve();
  return {
    path,
    keep(agent, tool, definition, fingerprint) {
      const at = now();
      chain = chain.then(() => keepSeen(path, agent, tool, definition, fingerprint, at));
      return chain;
    },
  };
}
