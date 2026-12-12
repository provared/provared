// Rules on the content of a change (F-157, F-158): tested before a call is
// let through to the tool server.
//
// A permission allows kinds of action. Being allowed to change a file is
// not being allowed to change everything the file controls: a call that
// changes a label in a settings file, and with the same edit switches on a
// "scan" setting, is one call of one kind. The person who runs the agent
// writes rules on content in a file of the executor's own (the settings'
// "contentRules"); the executor tests each proposed change against them
// and refuses, with a denial, a call that would break one.
//
// A rule names a tool, says which of its calls it applies to ("when": a
// condition on the arguments), where the proposed content is in the
// arguments and how to read it ("content": a pointer, and "json" or
// "value"), and what must hold in it ("test": conditions). A rule with no
// "test" refuses every call it applies to: that is how a person closes a
// route the executor cannot judge, such as a tool that carries only a
// partial edit, whose resulting file the executor cannot know.
//
// The executor reads no file and keeps no content: it tests only what the
// call carries. Where it cannot read the content exactly (not JSON, a
// member named twice, a number two readers hold differently, nothing at
// the pointer), it refuses the call: a rule that let through what it
// could not read would be a rule any comment in a file evades.
//
// The rules file is fingerprinted (the SHA-256 of its parsed content in
// the one form of RFC 8785) into every receipt and denial as the label
// document "executor.rules", and the person puts the same fingerprint into
// the permission's "agent.software", so a reader sees that the rules in
// force were the ones the person approved, with no change to the format.
// A denial by a rule also names the rule, by the fingerprint of its name,
// as "executor.rule".

import { argumentsFingerprint } from 'provared';
import { DETECTORS, DETECTOR_WORDS, NamesIndex, ValuesIndex, View, findIn, valueKey } from './detect.mjs';
import { SWAP_KINDS } from './placeholders.mjs';
import { foldName, repeatedName, unsafeInteger } from './jsonrpc.mjs';

/** The document, in every receipt and denial, whose fingerprint is that of the rules file in force (a label). */
export const RULES_DOCUMENT = 'executor.rules';
/** The document, in a denial by a content rule, whose fingerprint is that of the refusing rule's name (a label). */
export const RULE_DOCUMENT = 'executor.rule';
/** The most rules in a file. */
export const MAX_RULES = 1000;
/** The most bytes a rules file may have. */
export const MAX_RULES_BYTES = 1048576;
/** The longest text a pattern is matched against; a longer one cannot be read exactly and refuses the call. */
export const MAX_MATCH_TEXT = 4096;
/**
 * The most pattern tokens (a character, "?", or a run of stars) in all the
 * patterns of a rules file together. The work of testing one call grows
 * with the tokens times the length of the text matched (at most
 * MAX_MATCH_TEXT), so this bounds the worst case for each call.
 */
export const MAX_PATTERN_TOKENS = 20000;
/**
 * The most characters of text a data rule reads in one call: every text,
 * member name and number in what it reads, together. A call with more is
 * refused as unreadable (X620).
 */
export const MAX_DATA_TEXT = 65536;
/** The most data rules that may name one tool (X620). */
export const MAX_DATA_RULES_PER_TOOL = 4;
/** The most names, and the most allowed values, in one data rule; and their longest. */
export const MAX_DATA_NAMES = 256;
export const MAX_DATA_ALLOW = 256;
/** The most of the operator's own values in one data rule, and the fewest letters and digits in one (X633). */
export const MAX_DATA_VALUES = 256;
const MIN_VALUE_KEY = 4;
const MAX_NAME_LENGTH = 100;
const MAX_ALLOW_LENGTH = 320;
/** How deep a data rule reads JSON held as text inside the arguments (X619). */
const MAX_JSON_DEPTH = 4;
/** The start of the name of an agent.software entry that states a rules file ("Content rules of <the executor's name>"). */
export const RULES_ENTRY_PREFIX = 'Content rules of ';

/** Whether a permission's agent.software (a list, or anything else) holds an entry named as rules on content. */
export function statesContentRules(software) {
  return Array.isArray(software) && software.some((x) => typeof x?.name === 'string' && x.name.startsWith(RULES_ENTRY_PREFIX));
}

/** The form of a tool's name (the MCP specification: 1 to 128 letters, digits, underscores, hyphens and full stops). */
export const TOOL_NAME = /^[A-Za-z0-9_.-]{1,128}$/;

function isObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/**
 * The tokens of a JSON Pointer (RFC 6901), or null where the text is not
 * one. A "~" must be followed by "0" or "1" (RFC 6901, section 3); "~1" is
 * read as "/" first and "~0" as "~" after (section 4), so "~01" is "~1".
 */
export function readPointer(pointer) {
  if (typeof pointer !== 'string' || (pointer !== '' && !pointer.startsWith('/'))) return null;
  if (pointer === '') return [];
  const raw = pointer.slice(1).split('/');
  if (raw.some((t) => /~(?![01])/.test(t))) return null;
  return raw.map((t) => t.replaceAll('~1', '/').replaceAll('~0', '~'));
}

/** The value at a pointer's tokens in plain data: {found, value}. */
export function lookUp(value, tokens) {
  let v = value;
  for (const t of tokens) {
    if (Array.isArray(v)) {
      if (!/^(0|[1-9][0-9]*)$/.test(t)) return { found: false };
      v = v[Number(t)];
    } else if (isObject(v)) {
      if (!Object.hasOwn(v, t)) return { found: false };
      v = v[t];
    } else return { found: false };
    if (v === undefined) return { found: false };
  }
  return { found: true, value: v };
}

/**
 * What stands in the way of reading a pointer's tokens exactly in plain
 * data, or null where nothing does. "other-spelling": an object on the way
 * holds a member that is the pointer's name once folded (foldName) and is
 * not written so, which a reader that ignores capitals would take for the
 * one the rule reads. "not-a-structure": the way stops, with names still
 * to follow, at a value that is neither an object nor a list (a text, a
 * number, true, false or null), which a server may read as a structure (a
 * text that holds JSON, for one). A member that is simply not there, and a
 * list asked for a member by name, stand in no one's way: lookUp finds
 * nothing.
 */
export function unreadableAt(value, tokens) {
  let v = value;
  for (const t of tokens) {
    if (Array.isArray(v)) {
      if (!/^(0|[1-9][0-9]*)$/.test(t)) return null;
      v = v[Number(t)];
    } else if (isObject(v)) {
      const folded = foldName(t);
      if (Object.keys(v).some((k) => k !== t && foldName(k) === folded)) return 'other-spelling';
      if (!Object.hasOwn(v, t)) return null;
      v = v[t];
    } else return 'not-a-structure';
    if (v === undefined) return null;
  }
  return null;
}

/** Whether two plain JSON values are the same (the same text in the one form of RFC 8785). */
export function sameJson(a, b) {
  if (Array.isArray(a)) return Array.isArray(b) && a.length === b.length && a.every((v, i) => sameJson(v, b[i]));
  if (isObject(a)) {
    if (!isObject(b)) return false;
    const ka = Object.keys(a).sort();
    const kb = Object.keys(b).sort();
    return ka.length === kb.length && ka.every((k, i) => k === kb[i] && sameJson(a[k], b[k]));
  }
  return a === b;
}

/** The tokens of a pattern: "**" (a run of two or more stars), "*", "?", or {c} for a character that matches itself. */
export function patternTokens(pattern) {
  const p = Array.from(pattern);
  const tokens = [];
  for (let i = 0; i < p.length; i++) {
    if (p[i] === '*') {
      let j = i;
      while (p[j + 1] === '*') j++;
      tokens.push(j > i ? '**' : '*');
      i = j;
    } else if (p[i] === '?') tokens.push('?');
    else tokens.push({ c: p[i] });
  }
  return tokens;
}

/**
 * Whether a text matches a pattern. "*" matches any run of characters
 * other than "/" and "\" (possibly none); "**" (any run of two or more
 * stars) matches any run of any characters; "?" matches exactly one
 * character other than "/" and "\"; a "/" or a "\" in the pattern matches
 * either separator, so one pattern covers paths written either way; every
 * other character matches itself. Characters are Unicode code points.
 * Nothing else is special: a pattern cannot escape a star.
 */
export function globMatch(pattern, text) {
  const t = Array.from(text);
  const tokens = patternTokens(pattern);
  const sep = (c) => c === '/' || c === '\\';
  // prev[j]: whether the tokens read so far match the first j characters.
  let prev = new Uint8Array(t.length + 1);
  prev[0] = 1;
  for (const tok of tokens) {
    const cur = new Uint8Array(t.length + 1);
    if (tok === '**') {
      let any = 0;
      for (let j = 0; j <= t.length; j++) {
        any = any || prev[j];
        cur[j] = any;
      }
    } else if (tok === '*') {
      // A run of non-separators that began where the earlier tokens matched.
      let run = 0;
      for (let j = 0; j <= t.length; j++) {
        if (prev[j]) run = 1;
        else if (j === 0 || sep(t[j - 1])) run = 0;
        cur[j] = run;
      }
    } else if (tok === '?') {
      for (let j = 1; j <= t.length; j++) cur[j] = prev[j - 1] && !sep(t[j - 1]) ? 1 : 0;
    } else {
      const either = sep(tok.c);
      for (let j = 1; j <= t.length; j++) cur[j] = prev[j - 1] && (t[j - 1] === tok.c || (either && sep(t[j - 1]))) ? 1 : 0;
    }
    prev = cur;
  }
  return prev[t.length] === 1;
}

// --- reading the rules file ---

const CONDITION_KINDS = ['equals', 'oneOf', 'absent', 'matches'];

/** Read one condition ({pointer, and exactly one of equals, oneOf, absent, matches; orAbsent}); gives the condition or adds problems. */
function readCondition(c, where, at) {
  if (!isObject(c)) return void at(where, 'must be an object: a "pointer", and exactly one of "equals", "oneOf", "absent" or "matches".');
  for (const k of Object.keys(c)) if (!['pointer', 'orAbsent', ...CONDITION_KINDS].includes(k)) at(`${where}.${k}`, 'is not part of a condition.');
  const tokens = readPointer(c.pointer);
  if (!tokens) at(`${where}.pointer`, 'must be a JSON Pointer (RFC 6901), such as "/scan" ("" is the whole value).');
  const kinds = CONDITION_KINDS.filter((k) => Object.hasOwn(c, k));
  if (kinds.length !== 1) return void at(where, 'must hold exactly one of "equals", "oneOf", "absent" or "matches".');
  const kind = kinds[0];
  const out = { pointer: c.pointer, tokens: tokens ?? [], kind, orAbsent: false };
  if (kind === 'equals') out.value = c.equals;
  else if (kind === 'oneOf') {
    if (!Array.isArray(c.oneOf) || c.oneOf.length < 1 || c.oneOf.length > 64) return void at(`${where}.oneOf`, 'must be a list of 1 to 64 values.');
    out.values = c.oneOf;
  } else if (kind === 'absent') {
    if (c.absent !== true) return void at(`${where}.absent`, 'must be true.');
  } else {
    if (typeof c.matches !== 'string' || c.matches.length < 1 || c.matches.length > 1000) return void at(`${where}.matches`, 'must be a pattern of 1 to 1,000 characters ("*" within one path part, "**" across parts, "?" one character).');
    out.pattern = c.matches;
    out.patternTokens = patternTokens(c.matches).length;
  }
  if (Object.hasOwn(c, 'orAbsent')) {
    if (typeof c.orAbsent !== 'boolean') return void at(`${where}.orAbsent`, 'must be true or false.');
    if (kind === 'absent' && c.orAbsent) return void at(`${where}.orAbsent`, 'has no meaning with "absent".');
    out.orAbsent = c.orAbsent;
  }
  return out;
}

/** Read one condition or a list of 1 to "most" conditions. */
function readConditions(v, where, most, at) {
  const list = Array.isArray(v) ? v : [v];
  if (list.length < 1 || list.length > most) return void at(where, `must be a condition, or a list of 1 to ${most} conditions.`);
  const out = list.map((c, i) => readCondition(c, list.length === 1 && !Array.isArray(v) ? where : `${where}[${i}]`, at));
  return out.every(Boolean) ? out : undefined;
}

/** A key for comparing a find with an allowed value: small letters, no spaces. */
const allowKey = (s) => s.toLowerCase().replace(/\s+/g, '');

/** Read a list of 1 to "most" distinct texts of 1 to "longest" characters each, or add a problem. */
function readTexts(v, where, most, longest, what, at) {
  if (!Array.isArray(v) || v.length < 1 || v.length > most || !v.every((x) => typeof x === 'string' && x.length >= 1 && x.length <= longest)) return void at(where, `must be a list of 1 to ${most} ${what}, each text of 1 to ${longest} characters.`);
  if (new Set(v).size !== v.length) return void at(where, 'names one value twice.');
  return v;
}

/**
 * Read a data rule's "data": {"find": [detectors], "pointers": [JSON
 * Pointers], "allow": [texts], "names": [texts], "people": [texts]} (X616
 * to X618). Gives the compiled rule, or adds problems.
 */
function readData(d, where, at) {
  if (!isObject(d)) return void at(where, 'must be an object: "find", and optionally "pointers", "allow", "names" and "people".');
  for (const k of Object.keys(d)) if (!['find', 'pointers', 'allow', 'names', 'people', 'values', 'placeholders'].includes(k)) at(`${where}.${k}`, 'is not part of a data rule.');
  // Placeholders in the tool's results (X638): {"find": [detectors whose finds have a place], "restore": [conditions]}.
  let placeholders = null;
  if (Object.hasOwn(d, 'placeholders')) {
    const p = d.placeholders;
    if (!isObject(p) || Object.keys(p).some((k) => !['find', 'restore'].includes(k))) at(`${where}.placeholders`, 'must be an object: "find", and optionally "restore".');
    else if (!Array.isArray(p.find) || p.find.length < 1 || !p.find.every((k) => typeof k === 'string' && SWAP_KINDS.includes(k))) at(`${where}.placeholders.find`, `must be a list of 1 or more of ${SWAP_KINDS.map((k) => `"${k}"`).join(', ')}: the detectors whose finds have a place in the text.`);
    else if (new Set(p.find).size !== p.find.length) at(`${where}.placeholders.find`, 'names one detector twice.');
    else if (!Object.hasOwn(p, 'restore')) placeholders = { find: p.find, kinds: new Set(p.find), restore: null };
    else {
      // "restore": {"at": [where a placeholder may stand], "when": [what must hold of the call as it would be sent]} (X654).
      const r = p.restore;
      const w = `${where}.placeholders.restore`;
      if (!isObject(r) || Object.keys(r).some((k) => !['at', 'when'].includes(k)) || !Object.hasOwn(r, 'at') || !Object.hasOwn(r, 'when')) at(w, 'must be an object: "at", the JSON Pointers where a placeholder may stand, and "when", the conditions on where the call goes.');
      else if (!Array.isArray(r.at) || r.at.length < 1 || r.at.length > 64 || !r.at.every((x) => readPointer(x) !== null && x !== '')) at(`${w}.at`, 'must be a list of 1 to 64 JSON Pointers into the arguments, such as "/body", none the whole of the arguments.');
      else if (new Set(r.at).size !== r.at.length) at(`${w}.at`, 'names one pointer twice.');
      else {
        const when = readConditions(r.when, `${w}.when`, 16, at);
        if (when) placeholders = { find: p.find, kinds: new Set(p.find), restore: { at: r.at.map((x) => ({ pointer: x, tokens: readPointer(x) })), when } };
      }
    }
  }
  let ok = true;
  const find = d.find;
  if (!Array.isArray(find) || find.length < 1 || !find.every((k) => typeof k === 'string' && DETECTORS.includes(k))) {
    at(`${where}.find`, `must be a list of 1 or more of ${DETECTORS.map((k) => `"${k}"`).join(', ')}.`);
    ok = false;
  } else if (new Set(find).size !== find.length) {
    at(`${where}.find`, 'names one detector twice.');
    ok = false;
  }
  let pointers = null;
  if (Object.hasOwn(d, 'pointers')) {
    const list = d.pointers;
    if (!Array.isArray(list) || list.length < 1 || list.length > 64 || !list.every((p) => readPointer(p) !== null)) {
      at(`${where}.pointers`, 'must be a list of 1 to 64 JSON Pointers (RFC 6901) into the arguments, such as "/body" ("" is the whole of the arguments).');
      ok = false;
    } else if (new Set(list).size !== list.length) {
      at(`${where}.pointers`, 'names one pointer twice.');
      ok = false;
    } else pointers = list.map((p) => ({ pointer: p, tokens: readPointer(p) }));
  }
  const allow = Object.hasOwn(d, 'allow') ? readTexts(d.allow, `${where}.allow`, MAX_DATA_ALLOW, MAX_ALLOW_LENGTH, 'allowed values', at) : [];
  const names = Object.hasOwn(d, 'names') ? readTexts(d.names, `${where}.names`, MAX_DATA_NAMES, MAX_NAME_LENGTH, 'names', at) : [];
  const people = Object.hasOwn(d, 'people') ? readTexts(d.people, `${where}.people`, MAX_DATA_NAMES, MAX_NAME_LENGTH, "people's names", at) : [];
  const values = Object.hasOwn(d, 'values') ? readTexts(d.values, `${where}.values`, MAX_DATA_VALUES, MAX_ALLOW_LENGTH, 'values', at) : [];
  if (!allow || !names || !people || !values) return;
  // The message never quotes a value: it is the operator's own (X633).
  if (values.some((v) => valueKey(v).length < MIN_VALUE_KEY)) at(`${where}.values`, `holds a value with fewer than ${MIN_VALUE_KEY} letters and digits, which would be found inside ordinary words and numbers.`);
  if (names.length + people.length > MAX_DATA_NAMES) return void at(where, `holds more than ${MAX_DATA_NAMES} names and people's names together.`);
  for (const [i, n] of [...names, ...people].entries()) {
    if (!/[\p{L}\p{N}]/u.test(new View(n).text)) at(`${where}.${i < names.length ? 'names' : 'people'}`, 'holds a name with no letter or digit.');
  }
  if (!ok) return;
  const listed = names.length + people.length > 0;
  if (find.includes('names') && !listed) return void at(`${where}.find`, 'names "names", and the rule lists no "names" or "people" to find.');
  if (!find.includes('names') && !placeholders?.kinds.has('names') && listed) return void at(where, 'lists "names" or "people", and neither "find" nor "placeholders" names "names".');
  if (find.includes('values') && values.length === 0) return void at(`${where}.find`, 'names "values", and the rule lists no "values" to find.');
  if (!find.includes('values') && values.length > 0) return void at(where, 'lists "values", and "find" does not name "values".');
  const kinds = new Set(find);
  const index = listed ? new NamesIndex(names, people) : null;
  const valuesIndex = values.length ? new ValuesIndex(values) : null;
  // An allowed value, in the forms the rule's own detectors give it, and as written (small letters, no spaces) (X617).
  const allowed = new Set();
  for (const a of allow) {
    allowed.add(allowKey(new View(a).text));
    for (const f of findIn(new View(a), new Set([...kinds, ...(placeholders?.find ?? [])]), index)) if (f.value) allowed.add(allowKey(f.value));
  }
  if (placeholders && placeholders.kinds.has('names') && !listed) return void at(`${where}.placeholders.find`, 'names "names", and the rule lists no "names" or "people" to find.');
  return { find, kinds, pointers, index, values: valuesIndex, allowed, placeholders };
}

/**
 * Read the rules file's text. Gives {rules, parsed, problems}: "rules" is
 * complete only where there are no problems; "parsed" is the file as plain
 * data, which the fingerprint is of. Given the file's bytes, it decodes
 * them as strict UTF-8 first. The text is read strictly: UTF-8 (a
 * byte-order mark at the start is dropped, as for the settings), JSON, no
 * member name given twice, no whole number beyond 9,007,199,254,740,991,
 * no member that is not part of a rule.
 */
export function readRules(input) {
  const problems = [];
  const at = (what, message) => problems.push(`${what}: ${message}`);
  let text = input;
  if (input instanceof Uint8Array) {
    // The file's bytes: decoded strictly, so that a byte that is not part of a UTF-8 character stops the start rather than becoming U+FFFD.
    if (input.length > MAX_RULES_BYTES) return { rules: null, parsed: null, problems: [`The rules file is longer than ${MAX_RULES_BYTES} bytes.`] };
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(input);
    } catch {
      return { rules: null, parsed: null, problems: ['The rules file is not UTF-8: it holds bytes that are not part of any character.'] };
    }
  }
  if (typeof text !== 'string') return { rules: null, parsed: null, problems: ['The rules file could not be read as text.'] };
  if (Buffer.byteLength(text) > MAX_RULES_BYTES) return { rules: null, parsed: null, problems: [`The rules file is longer than ${MAX_RULES_BYTES} bytes.`] };
  const clean = text.replace(/^﻿/, '');
  let parsed;
  try {
    parsed = JSON.parse(clean);
  } catch (e) {
    return { rules: null, parsed: null, problems: [`The rules file is not JSON (${e.message}).`] };
  }
  const twice = repeatedName(clean);
  if (twice !== null) return { rules: null, parsed: null, problems: [`The rules file names the member ${JSON.stringify(twice)} twice in one object.`] };
  if (unsafeInteger(clean) !== null) return { rules: null, parsed: null, problems: ['The rules file holds a whole number beyond 9,007,199,254,740,991, which two readers would hold differently.'] };
  if (!isObject(parsed)) return { rules: null, parsed, problems: ['The rules file must be a JSON object: {"version": 1, "rules": [...]}.'] };
  for (const k of Object.keys(parsed)) if (!['version', 'rules'].includes(k)) at(k, 'is not part of a rules file.');
  if (parsed.version !== 1) at('version', 'must be 1.');
  if (!Array.isArray(parsed.rules) || parsed.rules.length > MAX_RULES) at('rules', `must be a list of up to ${MAX_RULES} rules.`);
  const rules = [];
  const names = new Set();
  for (const [i, r] of (Array.isArray(parsed.rules) ? parsed.rules : []).entries()) {
    const where = `rules[${i}]`;
    if (!isObject(r)) {
      at(where, 'must be an object: name, tool, and optionally when, content and test.');
      continue;
    }
    for (const k of Object.keys(r)) if (!['name', 'tool', 'when', 'content', 'test', 'data'].includes(k)) at(`${where}.${k}`, 'is not part of a rule.');
    const rule = { name: r.name, tools: [], when: [], content: null, tests: null, data: null };
    if (typeof r.name !== 'string' || r.name.length < 1 || r.name.length > 200) at(`${where}.name`, 'must be text of 1 to 200 characters.');
    else if (names.has(r.name)) at(`${where}.name`, 'is the name of another rule; names must differ.');
    else names.add(r.name);
    const tools = Array.isArray(r.tool) ? r.tool : [r.tool];
    if (tools.length < 1 || tools.length > 64 || !tools.every((t) => typeof t === 'string' && TOOL_NAME.test(t))) at(`${where}.tool`, 'must be a tool name (1 to 128 letters, digits, underscores, hyphens or full stops), or a list of 1 to 64 of them.');
    else if (new Set(tools).size !== tools.length) at(`${where}.tool`, 'names one tool twice.');
    else rule.tools = tools;
    if (Object.hasOwn(r, 'when')) rule.when = readConditions(r.when, `${where}.when`, 16, at) ?? [];
    if (Object.hasOwn(r, 'data')) {
      // A data rule finds kinds of data in the arguments; it tests no content (X616).
      if (Object.hasOwn(r, 'content') || Object.hasOwn(r, 'test')) at(where, 'holds "data" with "content" or "test": a data rule reads the arguments itself; write the test as a rule of its own.');
      rule.data = readData(r.data, `${where}.data`, at) ?? null;
      rules.push(rule);
      continue;
    }
    if (Object.hasOwn(r, 'content')) {
      const c = r.content;
      if (!isObject(c) || Object.keys(c).some((k) => !['pointer', 'as'].includes(k))) at(`${where}.content`, 'must be {"pointer": <a JSON Pointer into the arguments>, "as": "json" or "value"}.');
      else {
        const tokens = readPointer(c.pointer);
        if (!tokens) at(`${where}.content.pointer`, 'must be a JSON Pointer (RFC 6901) into the arguments, such as "/content".');
        if (!['json', 'value'].includes(c.as)) at(`${where}.content.as`, 'must be "json" (the argument is text holding JSON) or "value" (the argument is the content itself, as plain data).');
        rule.content = { pointer: c.pointer, tokens: tokens ?? [], as: c.as };
      }
      if (!Object.hasOwn(r, 'test')) at(`${where}.content`, 'is given with no "test": a rule with no test refuses every call it applies to, and reads no content.');
    }
    if (Object.hasOwn(r, 'test')) rule.tests = readConditions(r.test, `${where}.test`, 64, at) ?? [];
    rules.push(rule);
  }
  // The data rules that read one call: bounded, so that testing a call stays quick (X620).
  const dataPerTool = new Map();
  for (const r of rules) if (r.data) for (const t of r.tools) dataPerTool.set(t, (dataPerTool.get(t) ?? 0) + 1);
  for (const [t, n] of dataPerTool) if (n > MAX_DATA_RULES_PER_TOOL) at('rules', `${n} rules with "data" name the tool ${JSON.stringify(t)}, more than the ${MAX_DATA_RULES_PER_TOOL} the executor takes for one tool. Put the detectors of several into one rule.`);
  // One rule at most makes the placeholders of a tool's results, and says where they may be put back (X638).
  const placeholdersPerTool = new Map();
  for (const r of rules) if (r.data?.placeholders) for (const t of r.tools) placeholdersPerTool.set(t, (placeholdersPerTool.get(t) ?? 0) + 1);
  for (const [t, n] of placeholdersPerTool) if (n > 1) at('rules', `${n} rules with "placeholders" name the tool ${JSON.stringify(t)}; one at most may.`);
  // The patterns of the whole file, counted together: the bound on the work for each call.
  const tokens = rules.flatMap((r) => [...(r.when ?? []), ...(r.tests ?? []), ...(r.data?.placeholders?.restore?.when ?? [])]).reduce((n, c) => n + (c?.patternTokens ?? 0), 0);
  if (tokens > MAX_PATTERN_TOKENS) at('rules', `the patterns hold ${tokens.toLocaleString('en-GB')} parts in all (a character, "?" or a run of stars each), more than the ${MAX_PATTERN_TOKENS.toLocaleString('en-GB')} the executor takes, so that testing one call stays quick. Use fewer or shorter patterns.`);
  return { rules: problems.length ? null : rules, parsed, problems };
}

/** The fingerprint of a rules file: the SHA-256 of its parsed content in the one form of RFC 8785, in base64url. */
export function rulesFingerprint(parsed) {
  return argumentsFingerprint(parsed);
}

// --- testing a call ---

const TOO_LONG = `is text longer than ${MAX_MATCH_TEXT} characters, which is not matched against a pattern`;

/** A value from a rule, shown in a message, cut short where long. The value is the person's own, from the rules file. */
function shown(v) {
  const text = JSON.stringify(v) ?? 'undefined';
  return text.length > 120 ? `${text.slice(0, 117)}...` : text;
}

/** What a condition asks for, in words. */
function wants(c) {
  let w;
  if (c.kind === 'equals') w = `must equal ${shown(c.value)}`;
  else if (c.kind === 'oneOf') w = `must be one of ${shown(c.values)}`;
  else if (c.kind === 'absent') w = 'must not be present';
  else w = `must match the pattern ${shown(c.pattern)}`;
  return c.orAbsent ? `${w}, or be absent` : w;
}

/**
 * Whether a condition holds for a value. Gives {holds} or {problem}: a
 * problem is a value the condition cannot judge exactly (text too long to
 * match; a member on the way to the pointer written in other capitals; a
 * value on the way that is neither an object nor a list).
 */
function holds(c, subject) {
  // What the rule cannot read exactly is not taken for absent: a server may find a value where the rule finds none (X249).
  const way = unreadableAt(subject, c.tokens);
  if (way === 'other-spelling') return { problem: `a member on the way to ${JSON.stringify(c.pointer)} is written in other capitals than the rule reads, or in letters that some readers take as the same, which two readers may read differently` };
  if (way === 'not-a-structure') return { problem: `what is found on the way to ${JSON.stringify(c.pointer)} is neither an object nor a list, and a server may read it as one` };
  const found = lookUp(subject, c.tokens);
  if (c.kind === 'absent') return { holds: !found.found };
  if (!found.found) return { holds: c.orAbsent };
  const v = found.value;
  if (c.kind === 'equals') return { holds: sameJson(v, c.value) };
  if (c.kind === 'oneOf') return { holds: c.values.some((x) => sameJson(v, x)) };
  if (typeof v !== 'string') return { holds: false };
  if (v.length > MAX_MATCH_TEXT) return { problem: `what is found at ${JSON.stringify(c.pointer)} ${TOO_LONG}` };
  return { holds: globMatch(c.pattern, v) };
}

/**
 * Read the content a rule tests, from the arguments: the arguments
 * themselves where the rule names no "content"; else what is at the
 * content pointer, read as JSON text or taken as it is. Gives {subject,
 * where} or {problem}.
 */
function contentOf(rule, args) {
  if (!rule.content) return { subject: args, where: 'in the arguments' };
  const where = `in the content at ${JSON.stringify(rule.content.pointer)}`;
  const found = lookUp(args, rule.content.tokens);
  if (!found.found) return { problem: `nothing is found at ${JSON.stringify(rule.content.pointer)} in the arguments, where the rule reads the content` };
  if (rule.content.as === 'value') return { subject: found.value, where };
  const text = found.value;
  if (typeof text !== 'string') return { problem: `what is found at ${JSON.stringify(rule.content.pointer)} in the arguments is not text, and the rule reads it as JSON text` };
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { problem: `the content at ${JSON.stringify(rule.content.pointer)} is not JSON, and the rule reads it as JSON` };
  }
  if (repeatedName(text, true) !== null) return { problem: `the content at ${JSON.stringify(rule.content.pointer)} names one member twice in one object, or two that differ only in capitals, which two readers may read differently` };
  if (unsafeInteger(text) !== null) return { problem: `the content at ${JSON.stringify(rule.content.pointer)} holds a whole number beyond 9,007,199,254,740,991, which two readers would hold differently` };
  return { subject: parsed, where };
}

/**
 * The texts a data rule reads in a value: every text, every member name and
 * every number (as JSON writes it), and the same within JSON held as text,
 * to MAX_JSON_DEPTH layers (X619). Gives {texts} or {problem} where they come
 * to more than MAX_DATA_TEXT characters.
 */
function textsIn(value, texts, budget) {
  const over = `the text it reads comes to more than ${MAX_DATA_TEXT.toLocaleString('en-GB')} characters, more than a data rule reads in one call`;
  const push = (t) => {
    budget.used += t.length;
    if (budget.used > MAX_DATA_TEXT) throw new Unreadable(over);
    texts.push(t);
  };
  const walk = (v, depth) => {
    if (typeof v === 'string') {
      push(v);
      const t = v.trim();
      let inner;
      let parsed = false;
      if (t.startsWith('{') || t.startsWith('[') || t.startsWith('"')) {
        try {
          inner = JSON.parse(t);
          parsed = true;
        } catch {
          parsed = false;
        }
      }
      if (parsed && (typeof inner !== 'string' || inner !== v)) {
        // JSON held as text is read as strictly as the arguments themselves (X649).
        if (repeatedName(t, true) !== null) throw new Unreadable('JSON held as text in the arguments names one member twice in one object, or two that differ only in capitals, which two readers may read differently');
        if (unsafeInteger(t) !== null) throw new Unreadable('JSON held as text in the arguments holds a whole number beyond 9,007,199,254,740,991, which two readers would hold differently');
        if (depth >= MAX_JSON_DEPTH) throw new Unreadable(`the arguments hold JSON held as text more than ${MAX_JSON_DEPTH} layers deep, more than a data rule reads`);
        walk(inner, depth + 1);
        return;
      }
      // Escapes of JSON in a text that is not one JSON value (two lines of JSON, a prefix before it): read again with
      // them written out, as often as layers are read (X649).
      let s = v;
      for (let i = 0; i < MAX_JSON_DEPTH && /\\(?:u[0-9a-fA-F]{4}|["\\/bfnrt])/.test(s); i += 1) {
        s = unescapeJson(s);
        push(s);
      }
      return;
    }
    if (typeof v === 'number') return void push(JSON.stringify(v));
    if (Array.isArray(v)) return void v.forEach((x) => walk(x, depth));
    if (isObject(v)) {
      for (const [k, x] of Object.entries(v)) {
        push(k);
        walk(x, depth);
      }
    }
  };
  try {
    walk(value, 0);
    return null;
  } catch (e) {
    if (e instanceof Unreadable) return e.message;
    // JSON held as text can be nested more deeply than the arguments may be: past what the reader can walk, unreadable.
    if (e instanceof RangeError) return 'the arguments hold JSON held as text nested more deeply than a data rule reads';
    throw e;
  }
}

class Unreadable extends Error {}

/** A text with the escapes JSON writes inside a string written out: @ as @, \" as ", \\ as \. */
function unescapeJson(s) {
  const one = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
  return s.replace(/\\(?:u([0-9a-fA-F]{4})|(["\\/bfnrt]))/g, (_, hex, c) => (hex ? String.fromCharCode(parseInt(hex, 16)) : one[c]));
}

/**
 * What a data rule finds in a call's arguments: {kinds, where} (the
 * detectors that found something not allowed, in the file's order, and the
 * rule's pointers they were found at), or {problem}.
 */
function dataFinds(data, args, argsText, excused, call) {
  if (argsText !== undefined && unsafeInteger(argsText) !== null) return { problem: 'the arguments hold a whole number beyond 9,007,199,254,740,991, which two readers would hold differently' };
  const budget = { used: 0 };
  const parts = [];
  for (const p of data.pointers ?? [{ pointer: '', tokens: [] }]) {
    const way = unreadableAt(args, p.tokens);
    if (way === 'other-spelling') return { problem: `a member on the way to ${JSON.stringify(p.pointer)} is written in other capitals than the rule reads, or in letters that some readers take as the same, which two readers may read differently` };
    if (way === 'not-a-structure') return { problem: `what is found on the way to ${JSON.stringify(p.pointer)} is neither an object nor a list, and a server may read it as one` };
    const found = lookUp(args, p.tokens);
    if (!found.found) continue;
    const texts = [];
    const problem = textsIn(found.value, texts, budget);
    if (problem) return { problem };
    parts.push({ pointer: p.pointer, texts });
  }
  // The call's _meta and task go to the server too, so they are read, within the same budget (X655, X661).
  for (const [member, place, toRead] of [['_meta', META_PLACE, metaToRead], ['task', TASK_PLACE, (v) => v]]) {
    if (call === undefined || call === null || !Object.hasOwn(call, member)) continue;
    const texts = [];
    const problem = textsIn(toRead(call[member]), texts, budget);
    if (problem) return { problem: problem.replace(/the arguments/g, `the call's ${member}`) };
    parts.push({ pointer: place, texts });
  }
  const kinds = new Set();
  const where = new Set();
  const allowed = (f) => f.value !== null && (data.allowed.has(allowKey(f.value)) || (excused !== null && excused.has(allowKey(f.value))));
  for (const { pointer, texts } of parts) {
    for (const t of texts) {
      for (const f of findIn(new View(t), data.kinds, data.index, data.values)) {
        if (allowed(f)) continue;
        kinds.add(f.kind);
        where.add(pointer);
      }
    }
  }
  // A listed name split between two texts ("Marnie" at the end of one, "Glasswick" at the start of the next).
  if (data.index && !kinds.has('names')) {
    const joined = parts.map((p) => p.texts.join(' ')).join(' ');
    if (findIn(new View(joined), new Set(['names']), data.index).some((f) => !allowed(f))) kinds.add('names');
  }
  // Likewise a listed value split between two texts ("1284" in one, ".17" in the next).
  if (data.values && !kinds.has('values') && data.values.given(new View(parts.map((p) => p.texts.join(' ')).join(' ')).text)) kinds.add('values');
  const others = [[META_PLACE, '_meta'], [TASK_PLACE, 'task']].filter(([place]) => where.has(place)).map(([, member]) => member);
  return { kinds: data.find.filter((k) => kinds.has(k)), where: data.pointers ? data.pointers.map((p) => p.pointer).filter((p) => where.has(p)) : [], others, inArgs: [...where].some((p) => typeof p === 'string') };
}

/** Where a data rule's finds in a call's _meta and task are kept apart from those in the arguments. */
const META_PLACE = Symbol('_meta');
const TASK_PLACE = Symbol('task');

/** A name of _meta that the protocol keeps for itself ("io.modelcontextprotocol/protocolVersion", "dev.mcp/x"). */
// eslint-disable-next-line security/detect-unsafe-regex -- tried at the start only, and no repetition inside repetition can match the same text two ways (the optional prefix ends at a full stop its letters cannot match), so matching takes time in proportion to the name.
const PROTOCOL_META = /^(?:([a-z0-9-]+)\.)?(?:modelcontextprotocol|mcp)\/([A-Za-z0-9._-]+)$/;
const W3C_TRACEPARENT = /^[0-9a-f]{2}-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$/;

/**
 * What a data rule reads of a call's _meta (X655, X661, X668): every value;
 * every member name, but of a name the protocol keeps for itself the label
 * before its "modelcontextprotocol" or "mcp" and the whole of what follows
 * the slash, each as one text (so "io" and "protocolVersion", and
 * "mcp/4111.1111.1111.1111" as "4111.1111.1111.1111"), since the whole name
 * would otherwise be found as a web address; not the two names the
 * executor reads or writes ("traceparent", "red.prova/call-id"); and of a
 * traceparent written exactly as W3C Trace Context writes one, each of its
 * two ids that is written in decimal digits alone, as a number. Another
 * traceparent is read as text. A number inside an id with letters is not
 * read (X668).
 */
function metaToRead(meta) {
  if (!isObject(meta)) return meta;
  const out = [];
  for (const [k, v] of Object.entries(meta)) {
    const reserved = PROTOCOL_META.exec(k);
    if (reserved) out.push(...[reserved[1], reserved[2]].filter((w) => w !== undefined));
    else if (k !== 'traceparent' && k !== 'red.prova/call-id') out.push(k);
    const trace = k === 'traceparent' && typeof v === 'string' ? W3C_TRACEPARENT.exec(v) : null;
    if (trace) out.push(...[trace[1], trace[2]].filter((id) => /^\d+$/.test(id)));
    else out.push(v);
  }
  return out;
}

/** The members of a call's params that the executor reads; with a data rule, any other is refused (X655). */
const READ_PARAMS = new Set(['name', 'arguments', '_meta', 'task']);

/**
 * With a data rule or placeholders for a tool, a call's params must hold
 * only the members the executor reads, spelt exactly: another member
 * ("Task", "context") would reach the server unread. Gives null, or
 * {reason, rule} naming the first such rule.
 *
 * @param {object[]} rules from readRules
 * @param {string} tool the tool's name
 * @param {object} params the call's params
 */
export function unreadParams(rules, tool, params) {
  const rule = rules.find((r) => (r.data || r.placeholders) && r.tools.includes(tool));
  if (!rule) return null;
  const other = Object.keys(params).find((k) => !READ_PARAMS.has(k));
  if (other === undefined) return null;
  return { reason: { code: 'content-unreadable', message: `Content rule ${JSON.stringify(rule.name)} could not read what it tests: the call's params hold a member other than name, arguments, _meta and task, which would reach the server unread. The call was not taken.` }, rule: rule.name };
}

/**
 * Test a call against the rules. Gives null where no rule refuses it, or
 * {reason: {code, message}, rule} where one does: the code is
 * "content-rule" (a rule's test did not hold, or a rule with no test
 * applies) or "content-unreadable" (the rule could not read exactly what
 * it tests). The first refusing rule, in the file's order, is the one
 * named. The message names the rule and what it asks for, never a value
 * from the arguments.
 *
 * @param {object[]} rules from readRules
 * @param {string} tool the tool's name
 * @param {object|undefined} args the call's arguments
 * @param {string|undefined} argsText their JSON text, for the check of names given twice
 * @param {Set<string>|null} [excused] values put back from placeholders, which a data rule lets through (X641)
 * @param {object} [call] the call's params, whose "_meta" and "task" a data rule reads too (X655, X661)
 */
export function testCall(rules, tool, args, argsText, excused = null, call = undefined) {
  const relevant = rules.filter((r) => r.tools.includes(tool));
  if (relevant.length === 0) return null;
  const unreadable = (rule, what) => ({ reason: { code: 'content-unreadable', message: `Content rule ${JSON.stringify(rule.name)} could not read what it tests: ${what}. The call was not taken.` }, rule: rule.name });
  const subjectArgs = args ?? {};
  if (argsText !== undefined && repeatedName(argsText, true) !== null) return unreadable(relevant[0], 'the arguments name one member twice in one object, or two that differ only in capitals, which two readers may read differently');
  for (const rule of relevant) {
    let applies = true;
    for (const c of rule.when) {
      const h = holds(c, subjectArgs);
      if (h.problem) return unreadable(rule, `in its "when", ${h.problem}`);
      if (!h.holds) {
        applies = false;
        break;
      }
    }
    if (!applies) continue;
    if (rule.data) {
      // A data rule: the kinds of data it finds are named, never the value found (X618).
      const d = dataFinds(rule.data, subjectArgs, argsText, excused, call);
      if (d.problem) return unreadable(rule, d.problem);
      if (d.kinds.length) {
        const at = d.where.length ? ` at ${d.where.map((p) => JSON.stringify(p)).join(', ')}` : '';
        const what = d.kinds.map((k) => DETECTOR_WORDS[k]);
        const list = what.length === 1 ? what[0] : `${what.slice(0, -1).join(', ')} and ${what[what.length - 1]}`;
        const places = [...(d.inArgs || d.others.length === 0 ? [`the arguments${at}`] : []), ...d.others.map((m) => `the call's ${m}`)];
        const subject = places.length === 1 ? `${places[0]} ${d.others.length ? 'holds' : 'hold'}` : `${places.slice(0, -1).join(', ')} and ${places[places.length - 1]} hold`;
        return { reason: { code: 'content-rule', message: `Content rule ${JSON.stringify(rule.name)}: ${subject} ${list}, which the rule does not let this call send. The call was not taken.` }, rule: rule.name, kinds: d.kinds };
      }
      continue;
    }
    if (!rule.tests) return { reason: { code: 'content-rule', message: `Content rule ${JSON.stringify(rule.name)} does not allow this call to ${JSON.stringify(tool)}. The call was not taken.` }, rule: rule.name };
    const content = contentOf(rule, subjectArgs);
    if (content.problem) return unreadable(rule, content.problem);
    for (const c of rule.tests) {
      const h = holds(c, content.subject);
      if (h.problem) return unreadable(rule, h.problem);
      if (!h.holds) return { reason: { code: 'content-rule', message: `Content rule ${JSON.stringify(rule.name)}: the value at ${JSON.stringify(c.pointer)} ${content.where} ${wants(c)}. The call was not taken.` }, rule: rule.name };
    }
  }
  return null;
}

// ---------------------------------------------------------------- placeholders (DESIGN.md, 18.6)

/** The name of the first rule that makes placeholders, or null: with none, no call is read for them (X639). */
export function placeholdersOn(rules) {
  return rules.find((r) => r.data?.placeholders)?.name ?? null;
}

/** The rule that makes the placeholders of a call's result: the tool's rule with "placeholders", where its "when" holds for these arguments. */
export function placeholderRuleFor(rules, tool, args) {
  const rule = rules.find((r) => r.data?.placeholders && r.tools.includes(tool));
  if (!rule) return null;
  return rule.when.every((c) => holds(c, args ?? {}).holds === true) ? rule : null;
}

/**
 * Read a call's arguments for placeholders, and put back those the tool's
 * rule lets this call restore (X639 to X642). "session" is the agent's
 * PlaceholderSession. Gives {args, restored: 0} where there are none;
 * {args (a copy, with the values put back), restored, kinds} where all are
 * put back; or {refusal: {reason, rule}} where the call is not taken: a
 * placeholder the session did not give or one written differently, one in a
 * member name, a value that cannot be put back into text, a tool whose rule
 * does not restore or whose "restore" does not hold on the arguments as
 * they would be sent, or a content rule that refuses those arguments.
 */
export function restoreCall(rules, tool, args, session, call) {
  const first = placeholdersOn(rules);
  const own = rules.find((r) => r.data?.placeholders && r.tools.includes(tool)) ?? null;
  const refuse = (rule, what) => ({ refusal: { reason: { code: 'content-rule', message: `Content rule ${JSON.stringify(rule)}: the ${what}. The call was not taken.` }, rule } });
  const unknown = () => refuse(own?.name ?? first, 'arguments hold a placeholder that this executor did not give in this session, or one written differently, which it does not put back');
  const tokens = [];
  const places = [];
  let bad = false;
  let inName = false;
  const read = (s, path) => {
    const r = session.scan(s);
    if (r.unknown) bad = true;
    tokens.push(...r.known);
    if (r.known.length) places.push(path);
    return r.known.length;
  };
  const walk = (v, path) => {
    if (typeof v === 'string') return void read(v, path);
    if (Array.isArray(v)) return v.forEach((x, i) => walk(x, [...path, String(i)]));
    if (isObject(v)) {
      for (const [k, x] of Object.entries(v)) {
        if (read(k, path)) inName = true;
        walk(x, [...path, k]);
      }
    }
  };
  walk(args ?? {}, []);
  // The call's _meta and task go to the server too: a placeholder there is not put back, and the call is refused (X655, X661).
  for (const member of ['_meta', 'task']) {
    if (call === undefined || call === null || !Object.hasOwn(call, member)) continue;
    const before = tokens.length;
    walk(call[member], [member]);
    if (tokens.length > before) return refuse(own?.name ?? first, `call's ${member} holds a placeholder, which the executor does not put back there`);
  }
  // A placeholder written differently is refused only by a tool's own rule; to another tool it is text like any other (X656).
  if (bad && own) return unknown();
  if (tokens.length === 0) return { args, restored: 0 };
  const entries = tokens.map((t) => session.byToken.get(t));
  const words = (list) => {
    const w = [...new Set(list.map((e) => DETECTOR_WORDS[e.kind]))];
    return w.length === 1 ? w[0] : `${w.slice(0, -1).join(', ')} and ${w[w.length - 1]}`;
  };
  const kinds = [...new Set(entries.map((e) => e.kind))];
  const named = (own ?? rules.find((r) => r.name === entries[0].rule))?.name ?? first;
  if (inName) return refuse(named, `arguments hold a placeholder for ${words(entries)} in a member name, which the executor does not put back`);
  if (entries.some((e) => /["\\\u0000-\u001f]/.test(e.value))) return refuse(named, `arguments hold a placeholder for ${words(entries)} whose value holds a quote mark, a backslash or a control character, which the executor does not put back`);
  if (!own || !own.data.placeholders.restore) return refuse(named, `arguments hold a placeholder for ${words(entries)}, which the rule does not let this call put back`);
  // A rule puts back only the kinds it swaps (X654).
  const foreign = entries.filter((e) => !own.data.placeholders.kinds.has(e.kind));
  if (foreign.length) return refuse(own.name, `arguments hold a placeholder for ${words(foreign)}, a kind the rule does not swap, so it does not put it back`);
  // Only where "at" says a placeholder may stand (X654).
  const under = (path, tokensOf) => tokensOf.length <= path.length && tokensOf.every((t, i) => t === path[i]);
  if (places.some((path) => !own.data.placeholders.restore.at.some((a) => under(path, a.tokens)))) return refuse(own.name, `arguments hold a placeholder for ${words(entries)} at a place the rule does not let a value be put back`);
  // The values put back: every placeholder in every text, at any depth.
  // eslint-disable-next-line security/detect-unsafe-regex -- no repetition inside repetition can match the same text two ways (words of capitals split by hyphens the capitals cannot match), and a try starts only after two brackets, so matching takes time in proportion to the input.
  const put = (s) => s.replace(/\[\[[A-Z]+(?:-[A-Z]+)*-[1-9]\d{0,5}-[a-z2-7]{8}\]\]/g, (t) => session.byToken.get(t)?.value ?? t);
  const back = (v) => {
    if (typeof v === 'string') return put(v);
    if (Array.isArray(v)) return v.map(back);
    if (isObject(v)) {
      const out = {};
      for (const [k, x] of Object.entries(v)) Object.defineProperty(out, k, { value: back(x), enumerable: true, writable: true, configurable: true });
      return out;
    }
    return v;
  };
  const restored = back(args);
  // Judged on the arguments as they would be sent: the rule's "when" and its "restore", then every content rule, the values put back excused (X641).
  for (const c of [...own.when, ...own.data.placeholders.restore.when]) {
    const h = holds(c, restored);
    if (h.problem || !h.holds) return refuse(own.name, `arguments hold a placeholder for ${words(entries)}, which the rule does not let this call put back where it would go`);
  }
  const excused = new Set(entries.map((e) => allowKey(new View(e.value).text)));
  for (const e of entries) for (const f of findIn(new View(e.value), DETECTORS_SET, own.data.index)) if (f.value) excused.add(allowKey(f.value));
  const again = testCall(rules, tool, restored, JSON.stringify(restored), excused, call);
  if (again) return { refusal: again };
  return { args: restored, restored: tokens.length, kinds };
}

const DETECTORS_SET = new Set(DETECTORS.filter((k) => k !== 'values'));
