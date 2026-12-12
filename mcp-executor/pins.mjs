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
import { closeSync, fstatSync, openSync, readFileSync, statSync } from 'node:fs';
import { open, rename, rm } from 'node:fs/promises';
import { untilFree } from './files.mjs';
import { MAX_DEPTH, MAX_ELEMENTS, MAX_LINE_BYTES, escapedName, foldName, misspelt, printable, refusingEscapedNames, repeatedName, walkText } from './jsonrpc.mjs';
import { sameJson } from './rules.mjs';

/** The document, in every receipt and denial of a call to a ruled tool, whose fingerprint is that of the tool's approved definition (a label). */
export const TOOL_PIN_DOCUMENT = 'executor.tool';
/** The action a denial carries for a call to a ruled tool whose definition, as last listed to the agent, is not the approved one, or that has none (X544). */
export const TOOL_CHANGED_ACTION = 'executor.tool-changed';
/** The most bytes a pins file may have: 4 MiB. */
export const MAX_PINS_BYTES = 4 * 1024 * 1024;
/** The most pages of tools/list read in one go: by the command (X555), and by the executor for a list it asks for itself (X582). */
export const MAX_LIST_PAGES = 1000;

/**
 * What a server tells the agent besides its tools that is pinned as a tool
 * is (section 17), by kind: the pins file's member, the member of each entry
 * that names it, the method that lists it, the member of that method's
 * result that holds the list, and the words and log names used for it.
 */
export const PINNED_KINDS = Object.freeze({
  prompt: Object.freeze({ member: 'prompts', key: 'name', list: 'prompts/list', what: 'prompt', field: 'prompt', changed: 'prompt-changed', hidden: 'prompts-hidden' }),
  resource: Object.freeze({ member: 'resources', key: 'uri', list: 'resources/list', what: 'resource', field: 'resource', changed: 'resource-changed', hidden: 'resources-hidden' }),
  template: Object.freeze({ member: 'resourceTemplates', key: 'uriTemplate', list: 'resources/templates/list', what: 'resource template', field: 'template', changed: 'resource-template-changed', hidden: 'resource-templates-hidden' }),
});
/** The kind a list method lists (section 17). */
export const KIND_OF_LIST = new Map(Object.entries(PINNED_KINDS).map(([kind, k]) => [k.list, kind]));
/** The requests that, with "pins", are refused before they reach the server where what they name is not approved as last listed (X595): the kind, and the member of params that names it. */
export const PINNED_REQUESTS = new Map([['prompts/get', 'prompt'], ['resources/read', 'resource']]);
/** The answers that carry the server's instructions (X590). */
export const INSTRUCTION_ANSWERS = new Set(['initialize', 'server/discover']);
/** The members of the server's serverInfo that are pinned (X610): its own title and description, which a client may give the model. */
export const SERVER_INFO_FIELDS = ['title', 'description'];
/** The member of an answer's "_meta" that carries the server's serverInfo, as server/discover gives it (X610). */
export const SERVER_INFO_META = 'io.modelcontextprotocol/serverInfo';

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
  const members = ['version', 'tools', 'instructions', 'serverInfo', ...Object.values(PINNED_KINDS).map((k) => k.member)];
  for (const k of Object.keys(parsed)) if (!members.includes(k)) problems.push(`${JSON.stringify(k)}: is not part of a pins file.`);
  if (parsed.version !== 1) problems.push('version: must be 1.');
  const tools = new Map();
  if (!isObject(parsed.tools)) problems.push('tools: must be an object: each member a tool\'s name, with its definition as the tool server lists it.');
  else {
    for (const [name, definition] of Object.entries(parsed.tools)) {
      if (!isObject(definition) || definition.name !== name) problems.push(`tools.${JSON.stringify(name)}: must be the tool's definition as the tool server lists it: an object whose "name" is ${JSON.stringify(name)}.`);
      else tools.set(name, definition);
    }
  }
  // What the server tells the agent besides its tools (section 17): its instructions, as text, and its prompts, resources and resource templates, each under its name, URI or URI template (X589).
  if (Object.hasOwn(parsed, 'instructions') && typeof parsed.instructions !== 'string') problems.push('instructions: must be the server\'s instructions as text, as its answer to initialize gives them.');
  // The server's own title and description, as its serverInfo gives them (X610).
  if (Object.hasOwn(parsed, 'serverInfo') && (!isObject(parsed.serverInfo) || Object.keys(parsed.serverInfo).some((k) => !SERVER_INFO_FIELDS.includes(k)))) problems.push('serverInfo: must be an object holding only the "title" and "description" of the server\'s serverInfo, as its answer to initialize gives them.');
  const others = {};
  for (const [kind, { member, key, what }] of Object.entries(PINNED_KINDS)) {
    others[kind] = new Map();
    if (!Object.hasOwn(parsed, member)) continue;
    if (!isObject(parsed[member])) {
      problems.push(`${member}: must be an object: each member a ${what}'s ${key}, with its definition as the tool server lists it.`);
      continue;
    }
    for (const [name, definition] of Object.entries(parsed[member])) {
      if (!isObject(definition) || definition[key] !== name) problems.push(`${member}.${JSON.stringify(name)}: must be the ${what}'s definition as the tool server lists it: an object whose "${key}" is ${JSON.stringify(name)}.`);
      else others[kind].set(name, definition);
    }
  }
  if (problems.length) return { tools: null, others: null, instructions: null, serverInfo: null, parsed, text: clean, problems };
  return { tools, others, instructions: Object.hasOwn(parsed, 'instructions') ? parsed.instructions : null, serverInfo: Object.hasOwn(parsed, 'serverInfo') ? parsed.serverInfo : null, parsed, text: clean, problems };
}

/**
 * What the pins file is on disk, as the executor compares it before each
 * list, call and request it judges by the pins (X669): its device, its file
 * number, its size and its times of last change, each to the nanosecond the
 * system gives; "missing" where there is no file, and the error's code where
 * it cannot be looked at. A file written again, or replaced by a rename,
 * differs in one of these.
 */
function identityOf(stats) {
  return stats ? `${stats.dev}:${stats.ino}:${stats.size}:${stats.mtimeNs}:${stats.ctimeNs}` : 'missing';
}

/** The identity of the file at "path" now (identityOf), without reading it. */
function identityAt(path) {
  try {
    return identityOf(statSync(path, { bigint: true, throwIfNoEntry: false }));
  } catch (e) {
    return `error:${e.code ?? e.message}`;
  }
}

/** The bytes of the file at "path" and the identity of the very file they were read from (by one handle, so a rename at that moment gives the whole of one file or the other). Throws as the file system does. */
function readWithIdentity(path) {
  const fd = openSync(path, 'r');
  try {
    const stats = fstatSync(fd, { bigint: true });
    return { bytes: readFileSync(fd), identity: identityOf(stats) };
  } finally {
    closeSync(fd);
  }
}

/** The words of a pins file that is missing or empty (X540): with the command that makes it. */
function missingWords(path) {
  return `The pins file ${path} (pins) is missing or empty. Make it by approving the tools the upstream lists: "provared-mcp-executor tools --config <settings> --approve-all" (with --agent <name> where the settings name upstream.oauth).`;
}

/**
 * The approved definitions in the bytes of a pins file, read strictly
 * (X539) and fingerprinted: {fingerprint (of the whole file, X548),
 * definitions: Map of name to {definition, fingerprint}, others,
 * instructions, serverInfo}. Where "before" (the approved definitions as
 * read before) holds the same definition under a name, its entry is kept as
 * it is, the same object, so that what an agent was last listed under it
 * still counts (X670). Throws where the bytes are empty or have problems.
 */
async function approvedIn(path, bytes, before = null) {
  if (bytes.length === 0) throw new Error(missingWords(path));
  const { tools, others, instructions, serverInfo, parsed, problems } = readPins(bytes);
  if (problems.length) throw new Error(`The pins file ${path} has problems:\n- ${problems.join('\n- ')}`);
  const pinOf = async (where, definition, old) => {
    if (old && sameJson(old.definition, definition)) return old;
    try {
      return { definition, fingerprint: await definitionFingerprint(definition) };
    } catch (e) {
      throw new Error(`The pins file ${path} has problems:\n- ${where}: its definition cannot be written in the one form of RFC 8785 (${e.message}).`);
    }
  };
  const definitions = new Map();
  for (const [name, definition] of tools) definitions.set(name, await pinOf(`tools.${JSON.stringify(name)}`, definition, before?.definitions.get(name)));
  // What the server tells the agent besides its tools (section 17), fingerprinted as a tool's definition is (X588).
  const approvedOthers = {};
  for (const [kind, held] of Object.entries(others)) {
    approvedOthers[kind] = new Map();
    for (const [name, definition] of held) approvedOthers[kind].set(name, await pinOf(`${PINNED_KINDS[kind].member}.${JSON.stringify(name)}`, definition, before?.others[kind].get(name)));
  }
  const told = instructions === null ? null : await pinOf('instructions', instructions, before?.instructions);
  const info = serverInfo === null ? null : await pinOf('serverInfo', serverInfo, before?.serverInfo);
  return { fingerprint: await argumentsFingerprint(parsed), definitions, others: approvedOthers, instructions: told, serverInfo: info };
}

/** What a pins file that cannot be read approves while the executor runs: nothing (X671). */
function approvedNothing() {
  return { fingerprint: null, definitions: new Map(), others: Object.fromEntries(Object.keys(PINNED_KINDS).map((kind) => [kind, new Map()])), instructions: null, serverInfo: null };
}

/** How long a read of the pins file that fails is tried again while the executor runs, in milliseconds (X671). */
export const PINS_READ_WAIT_MS = 2000;
/** After a pins file could not be opened, the least time before it is tried again while it is not changed, in milliseconds; each such try is one open, with no wait (X672). */
export const PINS_RETRY_PAUSE_MS = 1000;

/**
 * Read the pins file strictly and fingerprint each definition, and the file
 * itself (X548: the SHA-256 of its parsed content in the one form of RFC
 * 8785). Gives the pins as the executor holds them: {path, fingerprint,
 * definitions: Map of name to {definition, fingerprint}, others,
 * instructions, serverInfo, seen: the seen file beside it (seenFile;
 * nothing is read or written until a list holds a ruled tool)}, each member
 * but path and seen giving the definitions approved as last read; and
 *
 * - now(): those members as they stand, in one object that does not change,
 *   for a call to be judged by from its start to its end;
 * - refresh(log): where the file on disk is not the one last read (its
 *   identity, X669), a promise that settles once it has been read again;
 *   otherwise null, and nothing is read. One reading at a time. A file that
 *   could not be opened is not taken as read: it is tried again, once, at
 *   the first refresh PINS_RETRY_PAUSE_MS or more after the last try, and at
 *   once where it changed (X672);
 * - upToDate(log): refresh until the file on disk is the one last read, or
 *   one that cannot be opened is waiting for its next try (X673);
 * - notRead: whether the last try could not read the file, which then
 *   approves nothing (X671), so that a refusal says so (X679).
 *
 * Throws, at the start, where the file is missing or empty (with the command
 * that makes it) or has problems. While the executor runs, such a file
 * approves nothing until it can be read again, and the log says so (X671).
 */
export async function loadPins(path) {
  let got;
  try {
    got = untilFree(() => readWithIdentity(path));
  } catch (e) {
    if (e.code !== 'ENOENT') throw e;
    got = { bytes: Buffer.alloc(0), identity: 'missing' };
  }
  let approved = await approvedIn(path, got.bytes);
  // The identity of the file last read; null where the last try could not open the file, which is then not taken as read (X672).
  let known = got.identity;
  // Where the last try could not open the file: {identity: of the file at the path just after it, at: when, reason: as logged}.
  let unread = null;
  // Whether the last reading failed, so that the file approves nothing until it can be read (X671): the words of a refusal say so (X679).
  let notRead = false;
  let reading = null;
  const seen = seenFile(seenPath(path));
  // Read the file again, trying again for a while where it cannot be opened (a scanner may hold a new file on Windows, and a hand tool may take the file away before it puts the new one in its place). "once": a later try of a file that could not be opened and has not changed since, one open with no wait (X672).
  const reread = async (log, once) => {
    const deadline = Date.now() + (once ? 0 : PINS_READ_WAIT_MS);
    let fresh = null;
    for (let wait = 10; ; wait = Math.min(wait * 2, 200)) {
      try {
        fresh = readWithIdentity(path);
        break;
      } catch (e) {
        if (Date.now() >= deadline) {
          const reason = e.code === 'ENOENT' ? missingWords(path) : `The pins file ${path} could not be read (${e.code ?? e.message}).`;
          known = null;
          approved = approvedNothing();
          notRead = true;
          // Logged once for each change of the file, and again where a later try fails otherwise.
          if (!(once && unread?.reason === reason)) log({ event: 'pins-not-read', reason });
          unread = { identity: identityAt(path), at: Date.now(), reason };
          return;
        }
        await new Promise((done) => setTimeout(done, wait));
      }
    }
    unread = null;
    try {
      approved = await approvedIn(path, fresh.bytes, approved);
      known = fresh.identity;
      notRead = false;
      log({ event: 'pins-read', fingerprint: approved.fingerprint });
    } catch (e) {
      known = fresh.identity;
      approved = approvedNothing();
      notRead = true;
      log({ event: 'pins-not-read', reason: e.message });
    }
  };
  const held = {
    path,
    seen,
    get fingerprint() {
      return approved.fingerprint;
    },
    get definitions() {
      return approved.definitions;
    },
    get others() {
      return approved.others;
    },
    get instructions() {
      return approved.instructions;
    },
    get serverInfo() {
      return approved.serverInfo;
    },
    /** Whether the file could not be read at the last try, so that it approves nothing until it can be (X671, X679). */
    get notRead() {
      return notRead;
    },
    now:() => ({ path, seen, ...approved }),
    refresh(log) {
      if (reading) return reading;
      const at = identityAt(path);
      let once = false;
      if (known === null) {
        // Not opened at the last try: the same file is tried again once the pause is over; a changed one at once, as any change is (X672).
        if (at === unread.identity) {
          if (Date.now() - unread.at < PINS_RETRY_PAUSE_MS) return null;
          once = true;
        }
      } else if (at === known) return null;
      reading = reread((line) => {
        try {
          log(line);
        } catch {
          // The log could not be written: the pins are read all the same.
        }
      }, once).finally(() => {
        reading = null;
      });
      return reading;
    },
    async upToDate(log) {
      // The file may change again while it is read: it is looked at again until it is the one read (X673).
      for (let r = held.refresh(log); r !== null; r = held.refresh(log)) await r;
    },
  };
  return held;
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

/**
 * The pins, as "check" shows them (X548): the path, how many definitions are
 * approved, the ruled tools with none, and the entries for tools no rule
 * names. Where the file approves anything else the server tells the agent
 * (section 17), also whether it approves instructions and how many prompts,
 * resources and resource templates it approves (X598).
 */
export function describePins(settings, pins) {
  if (!pins) return null;
  const others = pins.others ?? {};
  const more = pins.instructions || pins.serverInfo || Object.values(others).some((m) => m.size > 0);
  return {
    path: pins.path,
    approved: pins.definitions.size,
    notApproved: [...settings.tools.keys()].filter((t) => !pins.definitions.has(t)),
    notRuled: [...pins.definitions.keys()].filter((n) => !settings.tools.has(n)),
    ...(more ? { instructions: Boolean(pins.instructions), serverInfo: Boolean(pins.serverInfo), ...Object.fromEntries(Object.entries(PINNED_KINDS).map(([kind, k]) => [k.member, others[kind]?.size ?? 0])) } : {}),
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
 * (X583); a ruled tool listed as approved takes the agent's entry for it
 * out of the seen file (X587). The seen file is written once for the
 * whole list, after it has been judged (X587). Gives the tools to show.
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
  // What the list tells the seen file, in the order listed: {tool, approved: true}, or {tool, keep: a promise of {definition, fingerprint}, or null where nothing is to be kept}.
  const seen = [];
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
    // Remembered with the approved definition it was judged against, so that an approval made since does not count for it (X670).
    agent.listed.set(t.name, { pin, same });
    if (same) {
      agent.changeSeen.delete(t.name);
      seen.push({ tool: t.name, approved: true });
    } else seen.push({ tool: t.name, keep: seenChanged(agent, t.name, pin, unsafe ? null : value, t) });
    return same;
  });
  if (pins.seen && seen.length) pins.seen.judged(agent, seen);
  for (const name of twice) {
    agent.listed.set(name, { pin: pins.definitions.get(name) ?? null, same: false });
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
 * A member's name for the "tool-changed" line (X585, X587): the server's
 * text, written through printable (each control and unseen character as a
 * \u escape) and cut to at most 100 characters as written, never inside
 * an escape.
 */
export function loggedName(name, max = MAX_LOGGED_NAME) {
  let out = '';
  for (const c of name) {
    const piece = printable(c);
    if (out.length + piece.length > max) break;
    out += piece;
  }
  return out;
}

/**
 * Log a ruled tool seen changed, once for each fingerprint seen in a row
 * (X543), naming the members that differ from the approved definition
 * (X585: names only, at most 20, each at most 100 characters as escaped;
 * "more" counts those left out). Gives a promise of what the seen file is
 * to keep for this agent (X583): {definition, fingerprint}, or null where
 * the definition could not be fingerprinted or this fingerprint was logged
 * already. The fingerprint is worked out after the list has gone on: the
 * digest is asynchronous, and the list's answer waits for neither the log
 * nor the file.
 */
function seenChanged(agent, name, pin, value, exact) {
  const approved = pin?.fingerprint ?? null;
  return (value === null ? Promise.resolve(null) : definitionFingerprint(value).catch(() => null)).then((seen) => {
    const key = seen ?? 'unreadable';
    if (agent.changeSeen.get(name) === key) return null;
    agent.changeSeen.set(name, key);
    const differ = pin !== null && value !== null ? differingMembers(pin.definition, value) : null;
    const members = differ === null ? {} : { members: differ.slice(0, MAX_LOGGED_MEMBERS).map((n) => loggedName(n)), ...(differ.length > MAX_LOGGED_MEMBERS ? { more: differ.length - MAX_LOGGED_MEMBERS } : {}) };
    agent.log({ event: 'tool-changed', tool: name, approved, seen, ...members });
    return seen === null ? null : { definition: exact, fingerprint: seen };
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
  const pin = pins.definitions.get(name);
  if (!pin) return { code: 'tool-changed', message: `The tool "${name}" has no definition the administrator approved, so the call was not sent.` };
  const listed = agent.listed.get(name);
  // Judged against another approved definition than the one this call is judged by: the pins file changed while the call was checked (X670).
  if (listed && listed.pin !== pin) return { code: 'tool-changed', message: `The approved definition of the tool "${name}" changed while the call was being checked, so the call was not sent.` };
  if (listed && !listed.same) return { code: 'tool-changed', message: `The tool "${name}" was last listed with a definition other than the one the administrator approved, so the call was not sent.` };
  return null;
}

/**
 * What the agent was last listed of a ruled tool, where it was judged
 * against the definition approved now: {pin, same}; undefined where the
 * tool was not listed to the agent since the start, or only under an
 * approval since changed (X670), which X582 then treats alike.
 */
export function listedNow(pins, agent, name) {
  const listed = agent.listed.get(name);
  return listed !== undefined && listed.pin === (pins.definitions.get(name) ?? null) ? listed : undefined;
}

/**
 * Whether a call to a ruled tool, judged by the approved definition "pin"
 * when it came, is refused just before it is sent (X674): the pins as they
 * stand now ("pins", the file looked at again) approve no definition of the
 * tool, or another; or a list since showed the agent a definition other than
 * the approved one. "waited": what the call waited for, in the words
 * (X678). Where the file could not be read at this look, the words say so,
 * not that the approval was taken back (X679). {code, message} or null.
 */
export function refusedBeforeSending(pins, agent, name, pin, waited = 'its turn') {
  const now = pins.definitions.get(name);
  if (!now && pins.notRead) return { code: 'tool-changed', message: `The pins file could not be read just before the call to "${name}" was to be sent, and nothing is approved until it can be, so the call was not sent.` };
  if (!now) return { code: 'tool-changed', message: `The approval of the tool "${name}" was taken back while the call waited ${waited}, so the call was not sent.` };
  if (now !== pin) return { code: 'tool-changed', message: `The approved definition of the tool "${name}" changed while the call waited ${waited}, so the call was not sent.` };
  const listed = agent.listed.get(name);
  if (listed && (listed.pin !== pin || !listed.same)) return { code: 'tool-changed', message: `The tool "${name}" was listed with a definition other than the one the administrator approved while the call waited ${waited}, so the call was not sent.` };
  return null;
}

/** The refusal of a call to a ruled tool that the tool server's list, as the executor asked for it itself, does not hold (X582). */
export function unlistedAfterFetch(name) {
  return { code: 'tool-changed', message: `The tool "${name}" was not in the tool server's list of tools when the executor asked for it, so its definition could not be checked against the one the administrator approved, and the call was not sent.` };
}

// --- what the server tells the agent besides its tools (section 17) ---

/** The most characters of a prompt's name, a resource's URI or a template's URI template a log line gives, as escaped (X593). */
export const MAX_LOGGED_KEY = 1000;
/** The most names the pins file does not approve that one list logs, one line each, before one line counts the rest (X609). */
export const MAX_UNAPPROVED_LOGGED = 20;
/** The most names the pins file does not approve that the executor remembers for an agent as logged; the one logged first goes first (X609). */
export const MAX_UNAPPROVED_REMEMBERED = 1000;

/** The members of a "...-changed" line that name the members that differ (X585), where there is an approved definition and the seen one could be read. */
function memberNames(approved, value) {
  if (!isObject(approved) || !isObject(value)) return {};
  const differ = differingMembers(approved, value);
  return { members: differ.slice(0, MAX_LOGGED_MEMBERS).map((n) => loggedName(n)), ...(differ.length > MAX_LOGGED_MEMBERS ? { more: differ.length - MAX_LOGGED_MEMBERS } : {}) };
}

/**
 * Log something the server told the agent that is not the approved one,
 * once for each fingerprint seen in a row (X543, X593): "memory" is the
 * agent's key for it, "line" the log line without the fingerprint seen.
 * The fingerprint is worked out after the answer has gone on, as for a tool
 * (X552). Never throws.
 */
function otherChanged(agent, memory, line, pin, value) {
  (value === null ? Promise.resolve(null) : definitionFingerprint(value).catch(() => null))
    .then((seen) => {
      const key = seen ?? 'unreadable';
      if (agent.pinnedSeen.get(memory) === key) return;
      agent.pinnedSeen.set(memory, key);
      agent.log({ ...line, approved: pin?.fingerprint ?? null, seen, ...(pin && value !== null ? memberNames(pin.definition, value) : {}) });
    })
    .catch(() => {});
}

/** A value read with every number kept as written, as JSON reads it, or null where it holds a number beyond 2^53 - 1 (X551, X564). */
function readAsJson(exact) {
  const raw = JSON.stringify(exact);
  return unsafeNumber(raw) !== null ? null : JSON.parse(raw);
}

/**
 * The entries of one page of a prompts/list, resources/list or
 * resources/templates/list answer ("kind" of PINNED_KINDS; "entries" as
 * read with every number kept as written) without those whose definition is
 * not the approved one (X591, X592). Every entry is pinned: there are no
 * rules for these. An entry is left out where it has no approved
 * definition, where its definition differs from the approved one, where it
 * holds a number beyond 2^53 - 1, where it has no name (URI, URI template)
 * the executor reads, and where its name is given twice in the page or
 * beside one that differs only in capitals. Only names the pins file
 * approves are remembered for the agent, as listed with the approved
 * definition or not (X594, X609), and a change to one is logged once for
 * each fingerprint (X593). A name the pins file does not approve is logged
 * once while the agent's bounded memory of such names holds it, and at most
 * MAX_UNAPPROVED_LOGGED of them for each list, then one line counts the rest
 * (X609); its logged form and fingerprint are worked out only for a line
 * that is written. Gives the entries to show.
 */
export function pinnedEntries(kind, entries, pins, agent) {
  const { key, field, changed } = PINNED_KINDS[kind];
  const approved = pins.others[kind];
  const keyed = (e) => isObject(e) && typeof e[key] === 'string' && misspelt(e, [key]) === null;
  const count = new Map();
  for (const e of entries) if (keyed(e)) count.set(foldName(e[key]), (count.get(foldName(e[key])) ?? 0) + 1);
  const twice = new Set();
  let logged = 0;
  let unlogged = 0;
  // A name the pins file does not approve: never remembered as listed (refusedAsUnapproved refuses it before it looks), and logged within bounds (X609).
  const unapproved = (name, e, repeated) => {
    const memory = `${kind}\n${name.slice(0, MAX_LOGGED_KEY)}`;
    if (agent.pinnedUnapproved.has(memory)) return;
    if (logged >= MAX_UNAPPROVED_LOGGED) {
      unlogged += 1;
      return;
    }
    logged += 1;
    agent.pinnedUnapproved.add(memory);
    if (agent.pinnedUnapproved.size > MAX_UNAPPROVED_REMEMBERED) agent.pinnedUnapproved.delete(agent.pinnedUnapproved.values().next().value);
    const line = { event: changed, [field]: loggedName(name, MAX_LOGGED_KEY), approved: null };
    if (repeated) {
      agent.log({ ...line, seen: null, twice: true });
      return;
    }
    const value = readAsJson(e);
    (value === null ? Promise.resolve(null) : definitionFingerprint(value).catch(() => null)).then((seen) => agent.log({ ...line, seen })).catch(() => {});
  };
  const kept = entries.filter((e) => {
    if (!keyed(e)) return false;
    const name = e[key];
    const pin = approved.get(name) ?? null;
    if (count.get(foldName(name)) > 1) {
      if (pin !== null) twice.add(name);
      else unapproved(name, e, true);
      return false;
    }
    if (pin === null) {
      unapproved(name, e, false);
      return false;
    }
    const value = readAsJson(e);
    const same = value !== null && sameJson(value, pin.definition);
    const memory = `${kind}\n${name}`;
    agent.pinned.set(memory, { pin, same });
    if (same) agent.pinnedSeen.delete(memory);
    else otherChanged(agent, memory, { event: changed, [field]: loggedName(name, MAX_LOGGED_KEY) }, pin, value);
    return same;
  });
  for (const name of twice) {
    const memory = `${kind}\n${name}`;
    agent.pinned.set(memory, { pin: approved.get(name), same: false });
    if (agent.pinnedSeen.get(memory) !== 'twice') {
      agent.pinnedSeen.set(memory, 'twice');
      agent.log({ event: changed, [field]: loggedName(name, MAX_LOGGED_KEY), approved: approved.get(name).fingerprint, seen: null, twice: true });
    }
  }
  if (unlogged > 0) agent.log({ event: changed, unlogged });
  return kept;
}

/**
 * The server's own title and description in the answer to initialize or
 * server/discover ("result" as read with every number kept as written), in
 * its serverInfo and in _meta["io.modelcontextprotocol/serverInfo"], taken
 * out where they are not the approved ones (X610), as instructions are
 * (X590): kept only where each is written so, in no other capitals, and the
 * two together ({title, description}, as given) are the approved value. A
 * serverInfo (or that member of _meta), or a _meta, written in other
 * capitals is taken out whole (X615). The rest of serverInfo (name, version, websiteUrl, icons) goes
 * on as it is. Gives {result, hidden}: hidden is 1 where anything was taken
 * out.
 */
export function pinnedServerInfo(result, pins, agent) {
  const pin = pins.serverInfo ?? null;
  const folded = SERVER_INFO_FIELDS.map(foldName);
  let spelt = false;
  let seen;
  // One holder (the result, or its _meta) and its member that is the serverInfo: gives the holder itself where nothing is taken out.
  const judge = (holder, member) => {
    let out = holder;
    const other = Object.keys(holder).filter((k) => k !== member && foldName(k) === foldName(member));
    if (other.length > 0) {
      spelt = true;
      out = Object.fromEntries(Object.entries(holder).filter(([k]) => !other.includes(k)));
    }
    const info = out[member];
    if (!isObject(info)) return out;
    const named = Object.keys(info).filter((k) => folded.includes(foldName(k)));
    if (named.length === 0) return out;
    if (named.every((k) => SERVER_INFO_FIELDS.includes(k))) {
      const value = readAsJson(Object.fromEntries(named.map((k) => [k, info[k]])));
      if (pin !== null && value !== null && sameJson(value, pin.definition)) return out;
      if (seen === undefined) seen = value;
    } else spelt = true;
    return { ...out, [member]: Object.fromEntries(Object.entries(info).filter(([k]) => !named.includes(k))) };
  };
  let top = judge(result, 'serverInfo');
  // A "_meta" in other capitals is taken out whole, as a "serverInfo" in other capitals is: a client that ignores capitals may read it, and it is not judged (X615).
  const metas = Object.keys(top).filter((k) => k !== '_meta' && foldName(k) === foldName('_meta'));
  if (metas.length > 0) {
    spelt = true;
    top = Object.fromEntries(Object.entries(top).filter(([k]) => !metas.includes(k)));
  }
  let next = top;
  if (isObject(top._meta)) {
    const meta = judge(top._meta, SERVER_INFO_META);
    if (meta !== top._meta) next = { ...top, _meta: meta };
  }
  if (next === result) {
    agent.pinnedSeen.delete('serverInfo');
    return { result, hidden: 0 };
  }
  if (spelt) {
    if (agent.pinnedSeen.get('serverInfo') !== 'twice') {
      agent.pinnedSeen.set('serverInfo', 'twice');
      agent.log({ event: 'server-info-changed', approved: pin?.fingerprint ?? null, seen: null, twice: true });
    }
  } else otherChanged(agent, 'serverInfo', { event: 'server-info-changed' }, pin, seen ?? null);
  return { result: next, hidden: 1 };
}

/**
 * The result of an answer to initialize or server/discover ("result" as read
 * with every number kept as written) with the server's instructions taken
 * out where they are not the approved ones (X590): kept only where the
 * result has exactly one member named "instructions" in any capitals,
 * written so, whose value is the approved text. Otherwise every such member
 * is taken out, and the log says so once for each fingerprint seen. A result
 * with no instructions is left as it is. Gives {result, hidden}: hidden is 1
 * where instructions were taken out.
 */
export function pinnedInstructions(result, pins, agent) {
  const names = Object.keys(result).filter((k) => foldName(k) === 'instructions');
  if (names.length === 0) return { result, hidden: 0 };
  const pin = pins.instructions;
  const only = names.length === 1 && names[0] === 'instructions';
  const value = only ? readAsJson(result.instructions) : null;
  if (only && pin !== null && typeof value === 'string' && value === pin.definition) {
    agent.pinnedSeen.delete('instructions');
    return { result, hidden: 0 };
  }
  if (only) otherChanged(agent, 'instructions', { event: 'instructions-changed' }, pin, value);
  else if (agent.pinnedSeen.get('instructions') !== 'twice') {
    agent.pinnedSeen.set('instructions', 'twice');
    agent.log({ event: 'instructions-changed', approved: pin?.fingerprint ?? null, seen: null, twice: true });
  }
  return { result: Object.fromEntries(Object.entries(result).filter(([k]) => !names.includes(k))), hidden: 1 };
}

/**
 * Whether a prompts/get or a resources/read is refused before it reaches the
 * server (X595): what it names has no approved definition, was last listed
 * to this agent with another, or has not been listed to this agent since
 * the start; or the request names nothing the executor can read. Gives
 * {code, message} or null.
 */
export function refusedAsUnapproved(method, params, pins, agent) {
  const kind = PINNED_REQUESTS.get(method);
  const { key, what, changed } = PINNED_KINDS[kind];
  const name = isObject(params) && misspelt(params, [key]) === null ? params[key] : undefined;
  const words = (why) => ({ code: changed, message: `${why}, so the request was not sent.` });
  if (typeof name !== 'string') return words(`The request names no ${what} by a "${key}" the executor can read, so it cannot be checked against what the administrator approved`);
  const shown = JSON.stringify(name);
  const pin = pins.others[kind].get(name);
  if (!pin) return words(`The ${what} ${shown} has no definition the administrator approved`);
  const listed = agent.pinned.get(`${kind}\n${name}`);
  const again = `List the ${PINNED_KINDS[kind].member === 'prompts' ? 'prompts' : 'resources'} again first`;
  if (listed === undefined) return words(`The ${what} ${shown} has not been listed to this agent since the executor started, so its definition could not be checked against the one the administrator approved. ${again}`);
  // Listed under another approval than the one in force: the pins file changed since (X670).
  if (listed.pin !== pin) return words(`The ${what} ${shown} has not been listed to this agent since its approved definition changed, so what the agent holds could not be checked against the one the administrator approved now. ${again}`);
  if (!listed.same) return words(`The ${what} ${shown} was last listed with a definition other than the one the administrator approved`);
  return null;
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

/** The errors Windows gives while another program (a virus scanner, say) holds a file open for a moment: tried again for up to ten seconds, as untilFree does (files.mjs), but without holding the thread. */
const BUSY = ['EPERM', 'EBUSY', 'EACCES'];
async function untilFreeLater(step, seconds = 10) {
  const deadline = Date.now() + seconds * 1000;
  for (let wait = 10; ; wait = Math.min(wait * 2, 200)) {
    try {
      return await step();
    } catch (e) {
      if (!BUSY.includes(e.code) || Date.now() >= deadline) throw e;
      await new Promise((done) => setTimeout(done, wait));
    }
  }
}

/** Write a file whole (X583), without holding the thread while the disk works (X587): to a temporary file of a name of its own beside it, only its owner may read (0600), flushed to the disk, then renamed over it. */
async function writeWholeLater(path, text) {
  const temporary = `${path}.${randomBytes(8).toString('hex')}.tmp`;
  try {
    const file = await untilFreeLater(() => open(temporary, 'wx', 0o600));
    try {
      await file.writeFile(text);
      await file.sync();
    } finally {
      await file.close();
    }
    await untilFreeLater(() => rename(temporary, path));
  } catch (e) {
    await rm(temporary, { force: true }).catch(() => {});
    throw e;
  }
}

/** The text of a seen file: one entry to a line. */
const seenText = (lines) => `{"version": 1, "entries": [\n${lines.join(',\n')}\n]}\n`;

/** An entry as the seen file holds it in memory: {agent, tool, fingerprint}, its line, and what the line adds to the file's bytes and elements (for the bounds). */
const sized = (entry, line) => ({ ...entry, line, bytes: Buffer.byteLength(line) + 2, elements: walkText(line).elements + 1 });

/**
 * The seen file of one executor (X583, X587). Its entries are held in
 * memory: read once, strictly (readSeen), when the first list is judged
 * after the start, and from then on written whole from memory.
 *
 * "judged(agent, items)" takes what one list of tools (one page) told it
 * for that agent ("agent.name", null for the stdio executor; "agent.log"):
 * for each ruled tool, in the order listed, {tool, approved: true}, which
 * takes the agent's entry for the tool out (X587), or {tool, keep: a
 * promise of {definition, fingerprint}, or null}, which puts the entry
 * last in place of any earlier one, unless it holds that fingerprint
 * already, so that its time stays when the agent was first listed it.
 * Where anything changed, the file is then written once for the list,
 * after the list's answer has gone, and without holding the thread while
 * the disk works. Lists are taken one at a time, in the order judged.
 * "keep(agent, tool, definition, fingerprint)" is a list of one.
 * "settled()" waits for every list judged so far, and its write.
 *
 * A failure is logged and stops nothing; a write that fails is made again,
 * from memory, at the next change. It never touches the pins file, and
 * approves nothing.
 */
export function seenFile(path, now = Date.now) {
  let chain = Promise.resolve();
  /** JSON [agent, tool] to its entry (sized), the oldest first; null until read. */
  let entries = null;
  const logTo = (agent) => (event) => {
    try {
      agent.log(event);
    } catch {
      // The log's own failure stops nothing.
    }
  };

  /**
   * Read the file, once: strictly. One that cannot be read is written
   * afresh at the next change, every entry it held lost, and the log says
   * so. Gives false, and keeps nothing, where the disk would not give the
   * file (a folder in its place, say), so that nothing is written over it;
   * the next list tries again.
   */
  function load(log, tools) {
    let bytes;
    try {
      bytes = readOrNull(path);
    } catch (e) {
      if (tools.length) log({ event: 'seen-not-written', tools, file: path, reason: `the seen file could not be read: ${e.message}` });
      return false;
    }
    entries = new Map();
    if (bytes === null || bytes.length === 0) return true;
    const read = readSeen(bytes);
    if (read.problems.length) {
      log({ event: 'warning', code: 'seen-file-unreadable', message: `The seen file ${path} could not be read (${read.problems.join(' ')}), so it is written afresh at the next change, without the entries it held.` });
      return true;
    }
    for (const e of read.entries) entries.set(JSON.stringify([e.agent, e.tool]), sized({ agent: e.agent, tool: e.tool, fingerprint: e.fingerprint }, JSON.stringify(e.exact)));
    return true;
  }

  /** A new entry, or null where it is not kept (logged). It is read alone as the whole file is read: an entry that passes, beside others that passed, within the bounds counted when writing, makes a file that passes too, so the whole text is not read again (X587). */
  function entryOf(log, agent, tool, { definition, fingerprint }, at) {
    if (Buffer.byteLength(JSON.stringify(definition)) > MAX_PINS_BYTES) {
      log({ event: 'seen-not-written', tool, file: path, reason: `the definition is longer than ${MAX_PINS_BYTES} bytes, more than a pins file may hold` });
      return null;
    }
    const line = JSON.stringify({ agent, tool, fingerprint, time: new Date(at).toISOString(), definition });
    const check = readSeen(Buffer.from(seenText([line])));
    if (check.problems.length) {
      log({ event: 'seen-not-written', tool, file: path, reason: `the entry would not read back: ${check.problems.join(' ')}` });
      return null;
    }
    return sized({ agent, tool, fingerprint }, line);
  }

  /** Write the file whole from memory: past a bound the oldest entries are left out first, and the log says so. */
  async function write(log, tools) {
    let bytes = 32;
    let elements = 2;
    for (const e of entries.values()) {
      bytes += e.bytes;
      elements += e.elements;
    }
    let dropped = 0;
    for (const [key, e] of entries) {
      if (entries.size <= 1 || (entries.size <= MAX_SEEN_ENTRIES && bytes <= MAX_SEEN_BYTES && elements <= MAX_ELEMENTS)) break;
      entries.delete(key);
      bytes -= e.bytes;
      elements -= e.elements;
      dropped += 1;
    }
    if (dropped) log({ event: 'warning', code: 'seen-file-full', message: `The seen file ${path} was at its bounds (${MAX_SEEN_ENTRIES} entries, ${MAX_SEEN_BYTES} bytes, ${MAX_ELEMENTS} elements): the ${dropped} oldest entries were left out.` });
    try {
      await writeWholeLater(path, seenText([...entries.values()].map((e) => e.line)));
    } catch (e) {
      log({ event: 'seen-not-written', tools, file: path, reason: e.message });
    }
  }

  async function apply(agent, items, at) {
    const log = logTo(agent);
    const name = agent.name ?? null;
    const got = await Promise.all(items.map((i) => (i.approved ? null : Promise.resolve(i.keep).catch(() => null))));
    if (entries === null && !load(log, items.filter((_, k) => got[k] !== null).map((i) => i.tool))) return;
    const changed = [];
    items.forEach((item, k) => {
      const key = JSON.stringify([name, item.tool]);
      if (item.approved) {
        if (entries.delete(key)) changed.push(item.tool);
        return;
      }
      if (got[k] === null || entries.get(key)?.fingerprint === got[k].fingerprint) return;
      const entry = entryOf(log, name, item.tool, got[k], at);
      if (entry === null) return;
      entries.delete(key);
      entries.set(key, entry);
      changed.push(item.tool);
    });
    if (changed.length) await write(log, changed);
  }

  const judged = (agent, items) => {
    const at = now();
    chain = chain.then(() => apply(agent, items, at)).catch((e) => logTo(agent)({ event: 'seen-not-written', file: path, reason: e.message }));
    return chain;
  };
  return {
    path,
    judged,
    keep: (agent, tool, definition, fingerprint) => judged(agent, [{ tool, keep: Promise.resolve({ definition, fingerprint }) }]),
    settled: () => chain,
  };
}
