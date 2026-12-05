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

import { argumentsFingerprint } from 'provared';
import { readFileSync } from 'node:fs';
import { untilFree } from './files.mjs';
import { foldName, misspelt, repeatedName } from './jsonrpc.mjs';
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
 * fingerprint}}. Throws where the file is missing or empty (with the command
 * that makes it) or has problems.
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
  return { path, fingerprint: await argumentsFingerprint(parsed), definitions };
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
 * once for each fingerprint seen (X543). Gives the tools to show.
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
    else seenChanged(agent, t.name, pin, unsafe ? null : value);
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

/** Log a ruled tool seen changed, once for each fingerprint seen in a row (X543). The fingerprint is worked out after the list has gone on: the digest is asynchronous, and nothing waits for the log. */
function seenChanged(agent, name, pin, value) {
  const approved = pin?.fingerprint ?? null;
  (value === null ? Promise.resolve(null) : definitionFingerprint(value).catch(() => null)).then((seen) => {
    const key = seen ?? 'unreadable';
    if (agent.changeSeen.get(name) === key) return;
    agent.changeSeen.set(name, key);
    agent.log({ event: 'tool-changed', tool: name, approved, seen });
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
