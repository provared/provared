// OAuth towards the upstream (DESIGN.md, section 15, choices X467 to X484,
// and those made in building it, X485 to X520).
//
// Where the settings name "upstream.oauth", the executor is an OAuth client
// of the upstream's authorisation server, with one connection for each
// agent: the owner passes the owner's check at the executor's page
// /oauth/upstream (oauth.mjs), then follows a link of that agent's to sign
// in at the provider, with the account that agent is to act as. The executor then holds that agent's access token and
// refresh token, sends the access token on that agent's calls in place of
// the fixed credential, and renews it itself.
//
// What it follows: the MCP specification 2026-07-28 (authorization,
// authorization server discovery, client registration); RFC 9728
// (protected resource metadata); RFC 8414 (authorisation server metadata)
// and OpenID Connect Discovery 1.0; RFC 7636 (PKCE, S256 only); RFC 8707
// (resource indicators); RFC 9207 (the "iss" parameter); RFC 7591 (dynamic
// client registration); the OAuth Client ID Metadata Document draft.
//
// The tokens and the registrations are kept in a file of their own, always
// encrypted with AES-256-GCM from node:crypto under a key kept outside the
// data folder (X477). No other cryptography is used: PKCE's S256 is
// SHA-256, and "state" and the verifier are random bytes from Node.js.

import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { existsSync, openSync, closeSync, readFileSync, rmSync, writeSync, fsyncSync } from 'node:fs';
import { dirname, join, relative, isAbsolute } from 'node:path';
import { readCredentialFile } from './executor.mjs';
import { untilFree } from './files.mjs';
import { MAX_LINE_BYTES } from './jsonrpc.mjs';
import { fetchJson, writeState } from './oauth.mjs';

/** The executor's addresses for the upstream's connection, under its issuer. */
export const UPSTREAM_PATH = '/oauth/upstream';
export const CALLBACK_PATH = `${UPSTREAM_PATH}/callback`;
export const CLIENT_PATH = `${UPSTREAM_PATH}/client`;
/** Every fetch of this section: at most this many bytes, within this many milliseconds (X476). */
export const FETCH_LIMIT = 64 * 1024;
export const FETCH_TIME = 10 * 1000;
/** How long a connection begun at the page waits for the provider's answer (X475). */
export const CONNECT_LIFE = 10 * 60 * 1000;
/** An access token that ends within this many milliseconds is renewed before a call (X478). */
export const RENEW_BEFORE = 60 * 1000;
/** An access token is taken out of what goes to the agents until this many milliseconds after its end (X481). */
export const ACCESS_AFTER = 10 * 60 * 1000;
/** Of each agent's access tokens, with an end or not, how many are taken out of what goes to the agents: the last ones, beside the one held now (X481, X522). */
export const KEPT_ACCESS = 32;
/** How often a tokens file that could not be written is tried again, in milliseconds (X478). */
export const WRITE_RETRY = 1000;
/** The additional data of the tokens file's cipher, exactly (X477). */
export const TOKENS_AAD = 'provared-mcp-executor upstream-tokens 1';
/** The ways a client may sign in at the token endpoint (X469), and how the executor is registered (X483). */
export const AUTH_METHODS = Object.freeze(['client_secret_basic', 'client_secret_post', 'none']);
export const REGISTRATIONS = Object.freeze(['settings', 'document', 'registered']);

const LOCAL_HOSTS = ['127.0.0.1', 'localhost'];
const KEY_TEXT = /^[A-Za-z0-9_-]{43}$/;
const BASE64URL = /^[A-Za-z0-9_-]*$/;
/** A scope's one name (RFC 6749, section 3.3). */
const SCOPE_NAME = /^[\x21\x23-\x5b\x5d-\x7e]+$/;
/** A token as it may be sent in a header: printable, with no space (X476). */
const TOKEN_TEXT = /^[\x21-\x7e]+$/;
/** An OAuth error code (RFC 6749, appendix A.7), as the log may name it. */
const ERROR_CODE = /^[\x20\x21\x23-\x5b\x5d-\x7e]{1,64}$/;
/** An address taken apart as it is written: scheme, authority, path, query, fragment. */
const RAW_URL = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)([^#]*)(.*)$/;
const TOKEN_CHAR = /[!#$%&'*+.^_`|~0-9A-Za-z-]/;

/** The latest time a Date holds, in milliseconds: an end past it is taken as no end. */
const LAST_DATE = 8.64e15;

const isObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
/** A text the tokens file holds: what is read from the file, and what the executor takes in to keep there, are held to this one rule (X494). */
const filled = (v) => typeof v === 'string' && v.length > 0 && v.length <= 8192;

/** Whether a scope is one in RFC 6749's form: names separated by single spaces. */
export function isScope(text) {
  return typeof text === 'string' && text.length > 0 && text.length <= 1024 && text.split(' ').every((n) => SCOPE_NAME.test(n));
}
/** The names of one or more scopes together, each once, in the order first given. */
const joinScopes = (...scopes) => [...new Set(scopes.filter((s) => typeof s === 'string' && s !== '').flatMap((s) => s.split(' ')))].join(' ') || null;
/** The names of "scope" that "within" does not hold, or null. */
const beyond = (scope, within) => {
  const have = new Set(typeof within === 'string' ? within.split(' ') : []);
  return joinScopes(...(typeof scope === 'string' ? scope.split(' ') : []).filter((n) => !have.has(n)));
};

// --- the scrub (X481) ---

/** How many times a string is read inside a string, at most: a text, a JSON text in one of its strings, and so on (X481, X521). */
export const SCRUB_LEVELS = 4;
/** The longest text the scrub hands on (X535): 16 MiB, the most an answer of the upstream may be as it comes in (ANSWER_LIMIT in http.mjs). */
export const SCRUB_LIMIT = MAX_LINE_BYTES;
const tooLong = () => new Error(`The text, scrubbed, would be longer than the most an answer may be (${SCRUB_LIMIT}: bytes for a body or a header's value, characters for an event or a text on the way), so it is not handed on.`);

// --- the lines of a text, without an object for each (X536) ---

/** Where the line that begins at "from" ends: at its line break (CR, LF or CRLF), or at the end of the text where it has none. */
export function lineEnd(text, from) {
  for (let i = from; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 10 || c === 13) return i;
  }
  return text.length;
}

/** Where the line break that begins at "i" ends: CRLF is one break. */
export function breakEnd(text, i) {
  if (i >= text.length) return i;
  return text.charCodeAt(i) === 13 && text.charCodeAt(i + 1) === 10 ? i + 2 : i + 1;
}

/** Whether the line from "from" to "to" is a data line of an event: "data", or one that begins "data:". */
export function isDataLine(text, from, to) {
  return text.startsWith('data:', from) || (to - from === 4 && text.startsWith('data', from));
}

/** Where a data line's value begins: after "data:", and after one space if one follows it. */
export const dataFrom = (text, from) => from + (text.startsWith('data: ', from) ? 6 : 5);

/**
 * Many texts joined into one, with "between" between each two (X536):
 * every 4,096 are joined as they come, so that what is held while they are
 * gathered is about the length of the text they make, not an object for
 * each.
 */
export function joiner(between = '') {
  let some = [];
  const done = [];
  return {
    add(t) {
      some.push(t);
      if (some.length === 4096) {
        done.push(some.join(between));
        some = [];
      }
    },
    text() {
      if (some.length) done.push(some.join(between));
      some = [];
      return done.join(between);
    },
  };
}

/** The data lines of an event for "data": one "data: " line for each of its lines, each ended with a line feed (X524); and how long that is, counted before it is written. */
export const dataLines = (data) => `data: ${data.replace(/\r\n|\r|\n/g, '\ndata: ')}\n`;
function dataLinesLength(data) {
  let n = data.length + 7;
  for (let i = 0; i < data.length; i++) {
    const c = data.charCodeAt(i);
    if (c === 13 && data.charCodeAt(i + 1) === 10) {
      n += 5;
      i += 1;
    } else if (c === 13 || c === 10) n += 6;
  }
  return n;
}

/**
 * What no token or secret may be (X526): shorter than 16 characters, or with
 * a quote mark or a backslash in it. Gives the reason, or null. Why: a short
 * one is found in text that merely happens to hold it; a quote mark or a
 * backslash changes how the scrub pairs the quote marks of a text.
 */
export function unsafeSecret(value) {
  if (typeof value !== 'string' || value.length < 16) return 'is shorter than 16 characters';
  if (value.includes('"') || value.includes('\\')) return 'holds a quote mark or a backslash';
  return null;
}

/** Where a stretch replaced in a text must begin so as to take a whole escape with it (X527): at a backslash an odd run of backslashes ends with, just before "at"; or at the backslash of a \u escape "at" falls inside. */
function escapeStart(text, at) {
  const oddBefore = (p) => {
    let n = 0;
    while (p - 1 - n >= 0 && text[p - 1 - n] === '\\') n += 1;
    return n % 2 === 1;
  };
  if (oddBefore(at)) return at - 1;
  // "at" on the k-th hex digit of \uHHHH, its "u" at at - k.
  for (let k = 1; k <= 4; k++) {
    const u = at - k;
    if (u < 1) break;
    if (text[u] !== 'u' || !oddBefore(u)) continue;
    let hex = true;
    for (let h = u + 1; h <= u + 4; h++) if (h >= text.length || !HEX.includes(text[h])) hex = false;
    if (hex) return u - 1;
  }
  return at;
}

/**
 * A search for all of "secrets" at once, in one pass of a text, whatever
 * their number (the automaton of Aho and Corasick): built once for each set.
 * A state with one way on keeps it in two arrays; only a state with more has
 * a Map (X529). Gives the function that writes a text again with each
 * stretch that holds one or more of them, overlapping, replaced by one
 * "mark"; and, as its "spans", the function that gives those stretches.
 */
function finder(secrets) {
  // For each state: its one way on (onChar, onTo), or a Map of its ways (ways); its fail state; the length of the longest secret that ends where it stands.
  const onChar = [''];
  const onTo = [0];
  const ways = [null];
  const fail = [0];
  const longest = [0];
  const step = (state, c) => {
    const m = ways[state];
    if (m !== null) return m.get(c);
    return onChar[state] === c ? onTo[state] : undefined;
  };
  const add = (state, c, to) => {
    if (ways[state] !== null) ways[state].set(c, to);
    else if (onChar[state] === '') {
      onChar[state] = c;
      onTo[state] = to;
    } else {
      ways[state] = new Map([[onChar[state], onTo[state]], [c, to]]);
      onChar[state] = '';
    }
  };
  const children = (state) => (ways[state] !== null ? [...ways[state]] : onChar[state] === '' ? [] : [[onChar[state], onTo[state]]]);
  for (const s of secrets) {
    if (typeof s !== 'string' || s.length === 0) continue;
    let state = 0;
    for (let i = 0; i < s.length; i++) {
      let to = step(state, s[i]);
      if (to === undefined) {
        to = fail.length;
        onChar.push('');
        onTo.push(0);
        ways.push(null);
        fail.push(0);
        longest.push(0);
        add(state, s[i], to);
      }
      state = to;
    }
    longest[state] = Math.max(longest[state], s.length);
  }
  const queue = children(0).map(([, to]) => to);
  for (let q = 0; q < queue.length; q++) {
    const state = queue[q];
    for (const [c, to] of children(state)) {
      let f = fail[state];
      while (f !== 0 && step(f, c) === undefined) f = fail[f];
      fail[to] = step(f, c) ?? 0;
      longest[to] = Math.max(longest[to], longest[fail[to]]);
      queue.push(to);
    }
  }
  /** The stretches that hold a secret, {starts, ends}, in order, none overlapping, [starts[k], ends[k]). */
  const spans = (text) => {
    const starts = [];
    const ends = [];
    let state = 0;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      while (state !== 0 && step(state, c) === undefined) state = fail[state];
      state = step(state, c) ?? 0;
      if (longest[state] === 0) continue;
      let start = i + 1 - longest[state];
      while (ends.length && ends[ends.length - 1] > start) {
        ends.pop();
        start = Math.min(start, starts.pop());
      }
      starts.push(start);
      ends.push(i + 1);
    }
    return { starts, ends };
  };
  const find = (text, mark) => written(text, spans(text), mark);
  find.spans = spans;
  // The stand-ins of X528 that a secret holds, which are then not used.
  find.held = new Set(STAND_INS.filter((c) => secrets.some((s) => typeof s === 'string' && s.includes(c))));
  return find;
}

/** The text with each of the stretches replaced by "mark". */
function written(text, { starts, ends }, mark) {
  if (starts.length === 0) return text;
  let out = '';
  let from = 0;
  for (let k = 0; k < starts.length; k++) {
    out += text.slice(from, starts[k]) + mark;
    from = ends[k];
  }
  return out + text.slice(from);
}

/** The last set of secrets searched for, and its search: built again only when the set changes; the same list given again is known at once (X529). */
let lastList = null;
let lastSet = null;
let lastFinder = null;
const finderFor = (secrets) => {
  if (secrets === lastList) return lastFinder;
  const key = secrets.map((s) => `${String(s).length}:${s}`).join('');
  if (key !== lastSet) {
    lastFinder = finder(secrets);
    lastSet = key;
  }
  lastList = secrets;
  return lastFinder;
};

/**
 * What stands in for a secret found, at every level, until the scrub ends
 * and the mark is written in its place, once (X528): a Unicode noncharacter,
 * which no token or secret holds, and the first of them that the text holds
 * neither as it is nor as a \u escape. Null where every one of them is
 * there, or where a secret holds it.
 */
const STAND_INS = ['\uffff', '\ufffe', ...Array.from({ length: 32 }, (_, i) => String.fromCharCode(0xfdd0 + i))];
function standInFor(text, find) {
  const lower = text.includes('\\') ? text.toLowerCase() : null;
  for (const c of STAND_INS) {
    if (find.held.has(c) || text.includes(c)) continue;
    if (lower !== null && lower.includes(`u${c.charCodeAt(0).toString(16)}`)) continue;
    return c;
  }
  return null;
}

const HEX = '0123456789abcdefABCDEF';
const SINGLE = new Map([['b', '\b'], ['f', '\f'], ['n', '\n'], ['r', '\r'], ['t', '\t']]);

/** What JSON reads in the written text of a string, between its quotes: each escape read; one JSON does not know read as the character after the backslash, as a lenient reader would. */
function decoded(written) {
  let out = '';
  let from = 0;
  let i = written.indexOf('\\');
  while (i !== -1) {
    out += written.slice(from, i);
    const c = written[i + 1];
    const hex = written.slice(i + 2, i + 6);
    if (c === 'u' && hex.length === 4 && [...hex].every((h) => HEX.includes(h))) {
      out += String.fromCharCode(parseInt(hex, 16));
      i += 6;
    } else if (c === undefined) {
      i += 1;
    } else {
      out += SINGLE.get(c) ?? c;
      i += 2;
    }
    from = i;
    i = written.indexOf('\\', i);
  }
  return out + written.slice(from);
}

/** The text searched as written, each stretch found begun where it takes a whole escape with it (X527), joined again where that makes two meet, and written as "mark". */
function foundAsWritten(text, find, mark) {
  const found = find.spans(text);
  const starts = [];
  const ends = [];
  for (let k = 0; k < found.starts.length; k++) {
    let start = escapeStart(text, found.starts[k]);
    while (ends.length && ends[ends.length - 1] > start) {
      ends.pop();
      start = Math.min(start, starts.pop());
    }
    starts.push(start);
    ends.push(found.ends[k]);
  }
  return written(text, { starts, ends }, mark);
}

/**
 * One level of the scrub (X481, X521): (a) the text searched as written; then
 * (b) the text walked by hand, as walkText does, each '"' beginning a string
 * that runs to the next '"' not escaped; a string with a backslash in it is
 * read, and what it reads as goes through (a) and (b) in turn, to
 * SCRUB_LEVELS levels. A string whose reading held a secret is written again
 * as the JSON string of its reading, scrubbed; where one was, the text is
 * searched as written once more, since the letters of an escape that writing
 * it again brings may join what follows them into a secret (X534). Nothing
 * here needs the text to be JSON, and nothing calls itself more than
 * SCRUB_LEVELS deep.
 */
function scrubLevel(text, find, mark, level) {
  const out = foundAsWritten(text, find, mark);
  if (level >= SCRUB_LEVELS || !out.includes('\\')) return out;
  let built = '';
  let from = 0;
  for (let i = 0; i < out.length; i++) {
    if (out[i] !== '"') continue;
    let j = i + 1;
    let escaped = false;
    while (j < out.length && out[j] !== '"') {
      if (out[j] === '\\') {
        escaped = true;
        j += 2;
      } else j += 1;
    }
    const end = Math.min(j, out.length);
    if (escaped) {
      const value = decoded(out.slice(i + 1, end));
      const clean = scrubLevel(value, find, mark, level + 1);
      if (clean !== value) {
        // Counted before it is written: a text longer than SCRUB_LIMIT characters is not written (X535). A character is never less than a byte, so it would be longer in bytes too.
        if (built.length + (i - from) + writtenLength(clean) > SCRUB_LIMIT) throw tooLong();
        built += out.slice(from, i) + jsonString(clean);
        from = Math.min(end + 1, out.length);
      }
    }
    i = end;
  }
  return from === 0 ? out : foundAsWritten(built + out.slice(from), find, mark);
}

/**
 * JSON.stringify of a text, with U+0085, U+2028 and U+2029 written as
 * escapes too, so that a reader that ends a line at one of them does not
 * split what the scrub wrote again (X570).
 */
function jsonString(s) {
  const plain = JSON.stringify(s);
  let out = '';
  let from = 0;
  for (let i = 0; i < plain.length; i++) {
    const c = plain.charCodeAt(i);
    if (c === 0x85 || c === 0x2028 || c === 0x2029) {
      out += `${plain.slice(from, i)}\\u${c.toString(16).padStart(4, '0')}`;
      from = i + 1;
    }
  }
  return from === 0 ? plain : out + plain.slice(from);
}

/** The length jsonString(s) would have, without writing it: each character it writes as an escape counted as its escape (X535, X570). */
function writtenLength(s) {
  let n = s.length + 2;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x22 || c === 0x5c || c === 0x08 || c === 0x09 || c === 0x0a || c === 0x0c || c === 0x0d) n += 1;
    else if (c < 0x20 || c === 0x85 || c === 0x2028 || c === 0x2029) n += 5;
    else if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) i += 1;
      else n += 5;
    } else if (c >= 0xdc00 && c <= 0xdfff) n += 5;
  }
  return n;
}

/** How a text is measured against SCRUB_LIMIT (X535): a body or a header's value in bytes of UTF-8; an event of a stream in characters, as sseReader counts one coming in. */
const inBytes = (t) => Buffer.byteLength(t, 'utf8');
const inCharacters = (t) => t.length;

/**
 * One text through the scrub with the search "find": a stand-in for each
 * secret found, at every level, then the mark in each stand-in's place, once
 * (X528). A text it changed is no longer than "room", measured by "size"; it
 * throws before writing one that would be (X535).
 */
function scrubWith(text, find, mark, size = inBytes, room = SCRUB_LIMIT) {
  const stand = standInFor(text, find);
  if (stand === null) throw new Error('The text holds every character the scrub could stand in for a secret, so it is not scrubbed.');
  const out = scrubLevel(text, find, stand, 0);
  if (out === text) return text;
  // The marks counted before they are written.
  let marks = 0;
  for (let k = out.indexOf(stand); k !== -1; k = out.indexOf(stand, k + 1)) marks += 1;
  if (size(out) + marks * (size(mark) - size(stand)) > room) throw tooLong();
  return out.split(stand).join(mark);
}

/**
 * The text with every one of "secrets" replaced by "mark" (X481, X521): found
 * as written, and inside each string read as JSON reads it, to
 * SCRUB_LEVELS levels of strings inside strings. The time it takes grows
 * with the text, the levels and what is written again; building the search,
 * once for each set of secrets, grows with their total length (X529). Where
 * no string is written again, the text it gives is no longer than the text,
 * with each stretch found counted as the mark; a string written again may be
 * longer than it came, since a raw control character in it is written as an
 * escape (X528). A text it changed is never longer than SCRUB_LIMIT bytes.
 * What it writes again of a level is counted before it is written, and
 * held to SCRUB_LIMIT characters; the text searched once more after that
 * (X534) is what was written joined to the rest of the level, so about
 * twice SCRUB_LIMIT at most (X535). It may throw (memory, say): its
 * callers fail closed, and hand on nothing of the text.
 */
export function scrubbed(text, secrets, mark) {
  if (secrets.length === 0) return text;
  return scrubWith(text, finderFor(secrets), mark);
}

/**
 * A text of server-sent events (X481, X521, X524), each event as an SSE
 * client reads it: its "data" lines joined with line breaks, that text
 * scrubbed as scrubbed() does, and, where that took something out, written
 * again as one "data:" line for each of its lines, each ended with a line
 * feed, in the place of the first; any other line scrubbed as a text. An
 * event in which nothing was found is as it came. An event in which something
 * was taken out is counted whole, every line as it will go and the blank line
 * after it, in characters as sseReader counts an event coming in, and the
 * scrub throws as soon as it passes SCRUB_LIMIT (X535). One search for the
 * whole call (X529). The text is read by where its lines begin and end, and
 * an event is gathered a few thousand pieces at a time, so that an event of
 * many short lines costs about what one text of its length does (X536).
 */
export function scrubbedEvents(text, secrets, mark) {
  if (secrets.length === 0) return text;
  const find = finderFor(secrets);
  let out = '';
  // Where the event being read begins; each blank line ends one.
  let start = 0;
  for (let at = 0; at < text.length; ) {
    const i = lineEnd(text, at);
    const next = breakEnd(text, i);
    if (i === at) {
      out += scrubbedEvent(text, start, at, text.slice(at, next), find, mark);
      start = next;
    }
    at = next;
  }
  return out + scrubbedEvent(text, start, text.length, '', find, mark);
}

/** One event of scrubbedEvents: its lines, from "start" to "stop" of "text", then "end", the line break of the blank line after it, if any. */
function scrubbedEvent(text, start, stop, end, find, mark) {
  const data = joiner('\n');
  let lines = 0;
  for (let at = start; at < stop; ) {
    const i = lineEnd(text, at);
    if (isDataLine(text, at, i)) {
      lines += 1;
      data.add(text.slice(dataFrom(text, at), i));
    }
    at = breakEnd(text, i);
  }
  const joined = data.text();
  const clean = lines ? scrubWith(joined, find, mark, inCharacters) : joined;
  // In an event written again, every line ends with a line feed, whatever it ended with: so a lone CR can no longer come before a line feed and join with it into one line break (X524).
  const rewritten = clean !== joined;
  // The event as it will go, counted whole once anything in it changed, each piece before it is added (X535).
  let changed = rewritten;
  let size = 0;
  const count = (n) => {
    size += n;
    if (changed && size > SCRUB_LIMIT) throw tooLong();
  };
  const pieces = joiner();
  // In an event not written again, where the stretch of it that goes as it came, not yet added, begins.
  let copied = start;
  let wrote = false;
  for (let at = start; at < stop; ) {
    const i = lineEnd(text, at);
    const next = breakEnd(text, i);
    if (isDataLine(text, at, i)) {
      if (!rewritten) count(next - at);
      else if (!wrote) {
        wrote = true;
        count(dataLinesLength(clean));
        pieces.add(dataLines(clean));
      }
    } else {
      const line = text.slice(at, i);
      const s = scrubWith(line, find, mark, inCharacters, SCRUB_LIMIT - size);
      if (rewritten) {
        const piece = s + (next > i ? '\n' : '');
        count(piece.length);
        pieces.add(piece);
      } else if (s === line) count(next - at);
      else {
        changed = true;
        count(s.length + (next - i));
        pieces.add(text.slice(copied, at));
        pieces.add(s);
        copied = i;
      }
    }
    at = next;
  }
  count(end.length);
  if (!changed) return text.slice(start, stop + end.length);
  if (!rewritten) pieces.add(text.slice(copied, stop));
  pieces.add(end);
  return pieces.text();
}

// --- addresses ---

/**
 * An address as one resource is known by (X471): the scheme and the host in
 * lower case, a default port dropped, one closing slash of the path dropped;
 * nothing else changed. Null where it is not an address with a scheme and a
 * host, or has a user or a fragment.
 */
function resourceKey(text) {
  if (typeof text !== 'string') return null;
  const m = RAW_URL.exec(text);
  if (!m || m[5] !== '' || m[2] === '' || m[2].includes('@')) return null;
  const scheme = m[1].toLowerCase();
  let authority = m[2].toLowerCase();
  const port = scheme === 'https' ? ':443' : scheme === 'http' ? ':80' : null;
  if (port && authority.endsWith(port)) authority = authority.slice(0, -port.length);
  else if (authority.endsWith(':')) authority = authority.slice(0, -1);
  const path = m[3].endsWith('/') ? m[3].slice(0, -1) : m[3];
  return `${scheme}://${authority}${path}${m[4]}`;
}
/** Whether two addresses are the same resource (X471). */
export const sameResource = (a, b) => {
  const x = resourceKey(a);
  return x !== null && x === resourceKey(b);
};

/** Whether the executor may fetch from this address: https; http://127.0.0.1 or http://localhost only where "local" (the executor's own issuer is one, X476). */
export function fetchable(text, local) {
  let u;
  try {
    u = new URL(text);
  } catch {
    return false;
  }
  if (u.username || u.password || u.hash) return false;
  if (u.protocol === 'https:') return true;
  return local === true && u.protocol === 'http:' && LOCAL_HOSTS.includes(u.hostname);
}

/** The addresses of the resource's metadata, in RFC 9728's order (section 3.1): the path put after the well-known name, then the root; one only where the address has no path. */
export function resourceAddresses(url) {
  const u = new URL(url);
  const root = `${u.origin}/.well-known/oauth-protected-resource`;
  if (u.pathname === '/' && u.search === '') return [root];
  return [`${root}${u.pathname === '/' ? '' : u.pathname}${u.search}`, root];
}

/** The addresses of the server's metadata for an issuer, in the specification's order (X472); null where the issuer has a query or a fragment. */
export function serverAddresses(issuer) {
  const m = typeof issuer === 'string' ? RAW_URL.exec(issuer) : null;
  if (!m || m[4] !== '' || m[5] !== '' || m[2] === '') return null;
  const origin = `${m[1]}://${m[2]}`;
  // RFC 8414, section 3.1: a closing slash of the path is taken off first.
  const path = m[3].endsWith('/') ? m[3].slice(0, -1) : m[3];
  if (path === '') return [`${origin}/.well-known/oauth-authorization-server`, `${origin}/.well-known/openid-configuration`];
  return [`${origin}/.well-known/oauth-authorization-server${path}`, `${origin}/.well-known/openid-configuration${path}`, `${origin}${path}/.well-known/openid-configuration`];
}

/**
 * The parameters of the first Bearer challenge in a WWW-Authenticate header
 * (RFC 9110, section 11.6.1; RFC 6750, section 3), names in lower case, or
 * null where there is none. A parameter given twice keeps its first value.
 */
export function bearerChallenge(header) {
  const s = Array.isArray(header) ? header.join(', ') : String(header ?? '');
  let i = 0;
  const space = () => {
    while (i < s.length && (s[i] === ' ' || s[i] === '\t')) i += 1;
  };
  const word = () => {
    const start = i;
    while (i < s.length && TOKEN_CHAR.test(s[i])) i += 1;
    return s.slice(start, i);
  };
  let current = null;
  let found = null;
  while (i < s.length) {
    space();
    if (s[i] === ',') {
      i += 1;
      continue;
    }
    const name = word();
    if (name === '') return found;
    space();
    if (s[i] === '=') {
      i += 1;
      space();
      let value = '';
      if (s[i] === '"') {
        i += 1;
        while (i < s.length && s[i] !== '"') {
          if (s[i] === '\\' && i + 1 < s.length) i += 1;
          value += s[i];
          i += 1;
        }
        i += 1;
      } else {
        value = word();
        // The "=" of a token68 (another scheme's): passed over.
        while (s[i] === '=') i += 1;
      }
      const key = name.toLowerCase();
      if (current && !Object.hasOwn(current, key)) current[key] = value;
    } else {
      current = {};
      if (found === null && name.toLowerCase() === 'bearer') found = current;
    }
  }
  return found;
}

// --- the settings ---

/**
 * "upstream.oauth" (X467, X469), into s.upstream.oauth (null where there is
 * none). Called once "upstream" and "oauth" have been read. "at" records a
 * problem, "warnings" a warning; paths are read from "root" by "pathFrom".
 */
export function readUpstreamOAuthSettings(up, s, root, at, warnings, pathFrom) {
  s.upstream.oauth = null;
  if (up.oauth === undefined) return;
  const o = up.oauth;
  if (!isObject(o)) return at('upstream.oauth', 'must be an object: key, and where wanted issuer, scope, client and tokens.');
  if (up.credential !== undefined) at('upstream.oauth', 'is given beside upstream.credential: the upstream is called with a fixed token or through OAuth, never both.');
  if (!s.oauth) at('upstream.oauth', 'needs the executor\'s own "oauth" settings: its issuer is the public address the browser comes back to, and its owner is the person who may connect the upstream.');
  const out = { issuer: null, scope: null, client: null, tokens: null, key: null };
  const local = typeof s.oauth?.issuer === 'string' && s.oauth.issuer.startsWith('http:');
  if (o.issuer !== undefined) {
    if (typeof o.issuer !== 'string' || !fetchable(o.issuer, local) || !serverAddresses(o.issuer)) at('upstream.oauth.issuer', 'must be the issuer of the upstream\'s authorisation server: an https address with no query or fragment.');
    else out.issuer = o.issuer;
  }
  if (o.scope !== undefined) {
    if (!isScope(o.scope)) at('upstream.oauth.scope', 'must be the scope to ask for: names separated by single spaces.');
    else out.scope = o.scope;
  }
  if (o.client !== undefined) {
    const c = o.client;
    if (!isObject(c) || typeof c.id !== 'string' || c.id === '' || c.id.length > 1024 || !/^[\x20-\x7e]+$/.test(c.id)) at('upstream.oauth.client', 'must be {"id": <the client id the provider gave>, "secret": {"file": <path>}, "auth": "client_secret_basic" | "client_secret_post" | "none"}; secret and auth may be left out together, for a public client.');
    else {
      const secret = c.secret;
      const auth = c.auth ?? (secret === undefined ? 'none' : 'client_secret_basic');
      if (secret !== undefined && (!isObject(secret) || typeof secret.file !== 'string' || secret.file === '' || Object.keys(secret).length !== 1)) at('upstream.oauth.client.secret', 'must be {"file": <path>}: the file that holds the client\'s secret, never the secret itself.');
      else if (!AUTH_METHODS.includes(auth)) at('upstream.oauth.client.auth', `must be one of ${AUTH_METHODS.join(', ')}.`);
      else if (auth === 'none' && secret !== undefined) at('upstream.oauth.client.auth', 'is "none", which sends no secret, and a secret is named: name the way it is sent, client_secret_basic or client_secret_post.');
      else if (auth !== 'none' && secret === undefined) at('upstream.oauth.client.secret', `must be named for ${auth}.`);
      else out.client = { id: c.id, auth, secretFile: secret === undefined ? null : pathFrom(root, secret.file) };
      for (const k of Object.keys(c)) if (!['id', 'secret', 'auth'].includes(k)) warnings.push(`upstream.oauth.client.${k}: not a setting; set aside.`);
    }
    // A client registered by hand is the provider's that registered it, and its secret goes to that provider alone: never to a server the upstream names (X514).
    if (o.issuer === undefined) at('upstream.oauth.issuer', 'must be named where upstream.oauth.client is: the issuer of the provider that registered that client. The client, and its secret, are used with that provider alone, never with a server the upstream names.');
  }
  const tokens = o.tokens;
  if (tokens !== undefined && (typeof tokens !== 'string' || tokens === '')) at('upstream.oauth.tokens', 'must be the path of the file the upstream\'s tokens are kept in.');
  else out.tokens = tokens === undefined ? join(s.oauth?.state ? dirname(s.oauth.state) : root, 'upstream-tokens.json') : pathFrom(root, tokens);
  const key = o.key;
  if (key === undefined) at('upstream.oauth.key', 'must be named: where the key that encrypts the tokens file is read from, {"file": <path>} or {"env": <the name of a variable>}, never the key itself. "provared-mcp-executor upstream --new-key <file>" makes one.');
  else if (isObject(key) && Object.keys(key).length === 1 && typeof key.file === 'string' && key.file !== '') out.key = { file: pathFrom(root, key.file) };
  else if (isObject(key) && Object.keys(key).length === 1 && typeof key.env === 'string' && /^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(key.env)) out.key = { env: key.env };
  else at('upstream.oauth.key', 'must be {"file": <path>} or {"env": <the name of a variable>}: where the key is read from, never the key itself.');
  // The key is kept apart from the data folder, so that a copy of that folder carries no usable token (X477).
  if (out.key?.file && out.tokens) {
    const r = relative(dirname(out.tokens), out.key.file);
    if (!r.startsWith('..') && !isAbsolute(r)) warnings.push('upstream.oauth.key: the key file is in the folder of the tokens file, so a copy of that folder carries the key with the tokens. Keep it elsewhere: a secrets store, or a file the container gets at its start.');
  }
  for (const k of Object.keys(o)) if (!['issuer', 'scope', 'client', 'tokens', 'key'].includes(k)) warnings.push(`upstream.oauth.${k}: not a setting; set aside.`);
  s.upstream.oauth = out;
}

// --- the key and the tokens file (X477) ---

const KEY_FORM = 'upstream.oauth.key: the key must be 43 characters of base64url (32 random bytes, with no padding) and nothing else but a closing line break. "provared-mcp-executor upstream --new-key <file>" makes one.';

/** The key, as 32 bytes, read from where the settings say; throws with the reason. Never logged. */
export function readTokensKey(where, env = process.env) {
  let text;
  if (where.file !== undefined) text = readCredentialFile(where.file, 'upstream.oauth.key');
  else {
    text = env[where.env];
    if (typeof text !== 'string' || text === '') throw new Error(`upstream.oauth.key: the variable ${where.env} is not set, so the tokens file cannot be opened.`);
    text = text.replace(/\r?\n$/, '');
  }
  if (!KEY_TEXT.test(text)) throw new Error(KEY_FORM);
  const key = Buffer.from(text, 'base64url');
  // The last character carries two bits only: a text that is not the one form of these bytes is not a key.
  if (key.length !== 32 || key.toString('base64url') !== text) throw new Error(KEY_FORM);
  return key;
}

/** Write a new key to a new file, with mode 0600; a file that exists is refused (X477). */
export function writeNewKey(path) {
  let fd;
  try {
    fd = openSync(path, 'wx', 0o600);
  } catch (e) {
    if (e.code === 'EEXIST') throw new Error(`${path} exists: a key is written only to a new file, so none was written.`);
    throw new Error(`${path}: the file could not be made (${e.code ?? e.message}).`);
  }
  try {
    writeSync(fd, `${randomBytes(32).toString('base64url')}\n`);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

const NOT_OPENED = 'upstream.oauth.tokens: the key does not open the file: it is another key, or the file was changed after the executor wrote it. The file is left as it is. To begin again: "provared-mcp-executor upstream --forget", then a new key, and each agent connected again.';
const NOT_FORM = 'upstream.oauth.tokens: the file is not in the form the executor writes ({"v":1,"nonce","data"}, and within it the agents\' tokens and the registrations). The file is left as it is. To begin again: "provared-mcp-executor upstream --forget", and each agent connected again.';

/** The text of the tokens file for "value": AES-256-GCM under "key", a fresh 12-byte nonce, a 16-byte tag, the fixed additional data (X477). */
export function sealTokens(key, value) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  cipher.setAAD(Buffer.from(TOKENS_AAD, 'utf8'));
  const data = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final(), cipher.getAuthTag()]);
  return JSON.stringify({ v: 1, nonce: nonce.toString('base64url'), data: data.toString('base64url') });
}

const hasOnly = (v, keys) => Object.keys(v).length === keys.length && keys.every((k) => Object.hasOwn(v, k));
/** A client as a connection keeps it (X515): its id, its secret (null for none) and the way it signs in, which sends a secret exactly where it has one. */
const signInOk = (c) => isObject(c) && filled(c.id) && c.id.length <= 1024 && (c.secret === null || (filled(c.secret) && TOKEN_TEXT.test(c.secret))) && AUTH_METHODS.includes(c.auth) && (c.auth === 'none') === (c.secret === null);
const endOk = (v) => v === null || (Number.isInteger(v) && v > 0 && v <= LAST_DATE);
/** One agent's connection, as the file holds it, and as the executor takes it in before it keeps it (X494). */
const agentOk = (e) =>
  isObject(e) && filled(e.id) && filled(e.issuer) && filled(e.resource) && filled(e.tokenEndpoint) && REGISTRATIONS.includes(e.registration) && signInOk(e.client) && hasOnly(e.client, ['id', 'secret', 'auth']) && (e.scope === null || isScope(e.scope)) && filled(e.access) && TOKEN_TEXT.test(e.access) && endOk(e.expires) && (e.refresh === null || (filled(e.refresh) && TOKEN_TEXT.test(e.refresh))) && Number.isInteger(e.connected) && typeof e.fallback === 'boolean' && (e.scopeNeeded === null || isScope(e.scopeNeeded));
/** One registration (X515): the issuer that made it, the client, when its secret ends (0: never) and the redirect address it was made with. */
const clientOk = (c) => isObject(c) && filled(c.issuer) && signInOk(c) && Number.isInteger(c.expires) && c.expires >= 0 && filled(c.redirect);

/** What the tokens file holds, opened with "key"; throws, saying which, where the key does not open it or it is not in the form (X477). */
export function openTokens(key, text) {
  let outer;
  try {
    outer = JSON.parse(text);
  } catch {
    throw new Error(NOT_FORM);
  }
  if (!isObject(outer) || !hasOnly(outer, ['v', 'nonce', 'data']) || outer.v !== 1 || typeof outer.nonce !== 'string' || typeof outer.data !== 'string' || !BASE64URL.test(outer.nonce) || !BASE64URL.test(outer.data)) throw new Error(NOT_FORM);
  const nonce = Buffer.from(outer.nonce, 'base64url');
  const data = Buffer.from(outer.data, 'base64url');
  if (nonce.length !== 12 || data.length < 16 || nonce.toString('base64url') !== outer.nonce || data.toString('base64url') !== outer.data) throw new Error(NOT_FORM);
  let plain;
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
    decipher.setAAD(Buffer.from(TOKENS_AAD, 'utf8'));
    decipher.setAuthTag(data.subarray(data.length - 16));
    plain = Buffer.concat([decipher.update(data.subarray(0, data.length - 16)), decipher.final()]);
  } catch {
    throw new Error(NOT_OPENED);
  }
  let inner;
  try {
    inner = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plain));
  } catch {
    throw new Error(NOT_FORM);
  }
  if (!isObject(inner) || !hasOnly(inner, ['agents', 'clients']) || !isObject(inner.agents) || !Array.isArray(inner.clients) || !Object.values(inner.agents).every(agentOk) || !inner.clients.every(clientOk)) throw new Error(NOT_FORM);
  // The agents by name, with no names of an object's own (an agent may be called "constructor"): nothing is found that the file does not hold.
  return { agents: Object.assign(Object.create(null), inner.agents), clients: inner.clients };
}

/** The tokens file, opened: empty where there is no file yet. */
export function readTokensFile(path, key) {
  let text;
  try {
    text = untilFree(() => readFileSync(path, 'utf8'));
  } catch (e) {
    if (e.code === 'ENOENT') return { agents: Object.create(null), clients: [] };
    throw new Error(`upstream.oauth.tokens: the file could not be read (${e.code ?? e.message}).`);
  }
  return openTokens(key, text);
}

/**
 * The command "upstream --forget [<agent>]" (X483), on a stopped executor:
 * one agent's tokens, or every agent's, are taken out of the file, the
 * registrations kept. Where the file cannot be opened (no key, or one that
 * does not open it): with no agent named, the file goes whole; with one
 * named, nothing is done and the reason is thrown, since the others' tokens
 * would go too (X516). Gives {whole, agents}: whether the file went whole,
 * and the agents whose tokens went.
 */
export function forgetUpstream(settings, agent = null) {
  const o = settings.upstream.oauth;
  if (!existsSync(o.tokens)) return { whole: false, agents: [] };
  let key = null;
  let held = null;
  try {
    key = readTokensKey(o.key);
    held = readTokensFile(o.tokens, key);
  } catch (e) {
    if (agent !== null) throw new Error(`${e.message}\nSo the tokens of agent "${agent}" alone cannot be taken out, and nothing was done. "upstream --forget" with no agent named takes the whole file away, every agent's tokens with it.`);
    held = null;
  }
  if (held === null) {
    untilFree(() => rmSync(o.tokens, { force: true }));
    return { whole: true, agents: [] };
  }
  const names = agent === null ? Object.keys(held.agents) : Object.keys(held.agents).filter((n) => n === agent);
  if (names.length === 0) return { whole: false, agents: [] };
  for (const n of names) delete held.agents[n];
  writeState(o.tokens, sealTokens(key, held));
  return { whole: false, agents: names };
}

/** What "check" says of each agent's connection, from the file (X483); throws where the key or the file cannot be read. */
export function describeUpstream(settings) {
  const o = settings.upstream.oauth;
  const held = readTokensFile(o.tokens, readTokensKey(o.key));
  const byHandSecret = o.client?.secretFile ? readCredentialFile(o.client.secretFile, 'upstream.oauth.client.secret') : null;
  if (byHandSecret !== null && !TOKEN_TEXT.test(byHandSecret)) throw new Error('upstream.oauth.client.secret: the file holds no secret, or one with a space or a line break inside it.');
  if (byHandSecret !== null && unsafeSecret(byHandSecret)) throw new Error(`upstream.oauth.client.secret: the secret ${unsafeSecret(byHandSecret)}, which the executor does not take, since it could not take it out reliably of what goes to an agent (X526).`);
  const out = {};
  for (const name of settings.agents.keys()) {
    const e = held.agents[name];
    out[name] = e
      ? { connected: true, issuer: e.issuer, registration: e.registration, scope: e.scope, accessEnds: e.expires === null ? null : new Date(e.expires).toISOString(), refreshToken: e.refresh !== null, ...(e.fallback ? { resourceMetadata: 'none found: the upstream\'s origin was used' } : {}), ...(e.scopeNeeded ? { widerScopeNamed: e.scopeNeeded } : {}) }
      : { connected: false };
  }
  return { page: `${settings.oauth.issuer}${UPSTREAM_PATH}`, tokens: o.tokens, agents: out };
}

// --- discovery (X470 to X472) ---

/**
 * Find the upstream's authorisation server: the one request with no
 * Authorization, the resource's metadata, the server's metadata. Gives
 * {problem, steps, challengeScope, resourceDocument, fallback, resource,
 * issuer, server}: "problem" null where it was found and is usable, else
 * the reason, said for the owner; "steps" what was asked and what came
 * back, for "upstream --discover". "local": the executor's own issuer is a
 * local address (X476).
 */
export async function discoverUpstream({ url, issuer = null, local = false, fetch = fetchJson }) {
  const out = { problem: null, steps: [], challengeScope: null, resourceDocument: null, fallback: false, resource: null, issuer: null, server: null, serverAt: null };
  const say = (text) => out.steps.push(text);
  const stop = (problem) => {
    out.problem = problem;
    return out;
  };
  const bounds = { limit: FETCH_LIMIT, time: FETCH_TIME };
  // X470: one request as a call would be, with no Authorization.
  let first;
  try {
    first = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }), statuses: null, headersOnly: true, ...bounds });
  } catch (e) {
    return stop(`the upstream did not answer a request with no credential (${e.message}).`);
  }
  let named = null;
  const challenge = first.status === 401 ? bearerChallenge(first.headers['www-authenticate']) : null;
  say(`POST ${url}, a JSON-RPC ping with no Authorization: HTTP ${first.status}${challenge ? `, WWW-Authenticate: Bearer${challenge.resource_metadata ? ` resource_metadata="${challenge.resource_metadata}"` : ''}${challenge.scope ? ` scope="${challenge.scope}"` : ''}` : ''}.`);
  if (challenge) {
    named = typeof challenge.resource_metadata === 'string' && challenge.resource_metadata !== '' ? challenge.resource_metadata : null;
    if (isScope(challenge.scope)) out.challengeScope = challenge.scope;
  }
  const addresses = named ? [named] : resourceAddresses(url);
  for (const at of addresses) {
    if (!fetchable(at, local)) return stop(`the resource's metadata would be read from ${at}, which is not https.`);
    let got;
    try {
      got = await fetch(at, bounds);
    } catch (e) {
      say(`GET ${at}: ${e.message}.`);
      if (named || e.kind === 'size' || e.kind === 'json') return stop(`the resource's metadata at ${at} is not usable: ${e.message}.`);
      continue;
    }
    const doc = got.document;
    say(`GET ${at}: HTTP 200, resource ${JSON.stringify(isObject(doc) ? doc.resource : null)}, authorization_servers ${JSON.stringify(isObject(doc) ? doc.authorization_servers : null)}.`);
    if (!isObject(doc)) return stop(`the resource's metadata at ${at} is not a JSON object.`);
    if (!sameResource(doc.resource, url)) return stop(`the resource's metadata at ${at} names the resource ${JSON.stringify(doc.resource)}, which is not the upstream's address ${url}, so it is not used.`);
    if (!Array.isArray(doc.authorization_servers) || doc.authorization_servers.length === 0 || !doc.authorization_servers.every((a) => typeof a === 'string' && a !== '')) return stop(`the resource's metadata at ${at} names no authorization_servers.`);
    out.resourceDocument = { at, document: doc };
    out.resource = doc.resource;
    break;
  }
  if (!out.resourceDocument) {
    // The 2025-03-26 way, which one surveyed server still uses: the server's metadata at the upstream's own origin, and the upstream's address as the resource.
    out.fallback = true;
    out.resource = url;
    say(`No resource metadata was found, so the resource sent is ${url}, and the server's metadata is looked for ${issuer === null ? 'at the upstream\'s own origin (the 2025-03-26 way)' : `for the issuer the settings name (${issuer})`}.`);
  }
  const servers = out.resourceDocument?.document.authorization_servers ?? null;
  if (issuer !== null) {
    if (servers && !servers.includes(issuer)) return stop(`upstream.oauth.issuer (${issuer}) is not one of the servers the resource's metadata names (${servers.join(', ')}).`);
    out.issuer = issuer;
  } else out.issuer = servers ? servers[0] : new URL(url).origin;
  if (servers && servers.length > 1 && issuer === null) say(`The resource's metadata names ${servers.length} servers; the first is used. upstream.oauth.issuer chooses another.`);
  const tries = serverAddresses(out.issuer);
  if (!tries || !fetchable(out.issuer, local)) return stop(`the issuer ${out.issuer} is not an https address with no query or fragment.`);
  let doc = null;
  for (const at of tries) {
    let got;
    try {
      got = await fetch(at, bounds);
    } catch (e) {
      say(`GET ${at}: ${e.message}.`);
      if (e.kind === 'size' || e.kind === 'json') return stop(`the server's metadata at ${at} is not usable: ${e.message}.`);
      continue;
    }
    doc = got.document;
    say(`GET ${at}: HTTP 200, issuer ${JSON.stringify(isObject(doc) ? doc.issuer : null)}.`);
    if (!isObject(doc)) return stop(`the server's metadata at ${at} is not a JSON object.`);
    // The first document found is used only where it names this issuer, character for character; the next address is not tried in its place (X472).
    if (doc.issuer !== out.issuer) return stop(`the server's metadata at ${at} names the issuer ${JSON.stringify(doc.issuer)}, not ${out.issuer}, so the specification forbids its use. Where the provider's real issuer is another address, name it in upstream.oauth.issuer.`);
    out.serverAt = at;
    break;
  }
  if (!out.serverAt) return stop(`no server metadata was found for the issuer ${out.issuer}.`);
  for (const name of ['authorization_endpoint', 'token_endpoint']) {
    if (typeof doc[name] !== 'string' || !fetchable(doc[name], local)) return stop(`the server's metadata names no ${name} at an https address.`);
  }
  if (!Array.isArray(doc.code_challenge_methods_supported) || !doc.code_challenge_methods_supported.includes('S256')) return stop('the server\'s metadata does not offer PKCE with S256 (code_challenge_methods_supported), which the executor requires.');
  if (doc.response_types_supported !== undefined && !(Array.isArray(doc.response_types_supported) && doc.response_types_supported.includes('code'))) return stop('the server\'s metadata does not offer response_type "code".');
  out.server = doc;
  return out;
}

/** What discovery found, for "upstream --discover": one line for each thing, each beginning with two spaces. What the documents say is written as JSON writes it, and then through printable(), so no control or format character of theirs reaches the terminal as it is (X517, X523). */
export function describeFound(found) {
  const s = found.server;
  const j = (v) => printable(JSON.stringify(v ?? null));
  const lines = [
    `resource sent: ${j(found.resource)}`,
    `resource metadata: ${found.fallback ? 'none found (the 2025-03-26 way): the resource sent is the upstream\'s address' : j(found.resourceDocument.at)}`,
    `issuer: ${j(found.issuer)}`,
    `server metadata: ${j(found.serverAt)}`,
    `authorization_endpoint: ${j(s.authorization_endpoint)}`,
    `token_endpoint: ${j(s.token_endpoint)}`,
    `PKCE: S256 offered (code_challenge_methods_supported: ${j(s.code_challenge_methods_supported)})`,
    `iss in the answer: ${s.authorization_response_iss_parameter_supported === true ? 'said to be sent, so an answer without it is refused' : 'not said to be sent; checked where it is'}`,
    `ways of signing in at the token endpoint offered: ${Array.isArray(s.token_endpoint_auth_methods_supported) ? j(s.token_endpoint_auth_methods_supported) : 'not named'}`,
  ];
  return lines.map((l) => `  ${l}\n`).join('');
}

/** A character that changes how a terminal shows the text around it, or shows nothing: a format character (U+200B to U+200F, U+202A to U+202E, U+2066 to U+2069, U+FEFF and the like), a line or paragraph separator, or half of a surrogate pair alone (X523). */
const UNSEEN = /^[\p{Cf}\p{Zl}\p{Zp}\p{Cs}]$/u;

/** A text for the terminal: each control character (C0, DEL, C1) and each character UNSEEN names written as \u and four hex digits, as JSON would (X517, X523). */
export function printable(text) {
  let out = '';
  for (const c of String(text)) {
    const n = c.codePointAt(0);
    if (n < 0x20 || (n >= 0x7f && n < 0xa0) || UNSEEN.test(c)) {
      for (let k = 0; k < c.length; k++) out += `\\u${c.charCodeAt(k).toString(16).padStart(4, '0')}`;
    } else out += c;
  }
  return out;
}

/**
 * The scope to ask for (X474): the agent's, the settings', the 401's, the
 * resource's; "more" added, the names a refusal for scope named and the
 * owner chose to ask for (X480, X518); with offline_access where the server
 * offers it.
 */
export function scopeToAsk({ agentScope = null, settingsScope = null, found, more = null }) {
  const listed = found.resourceDocument?.document.scopes_supported;
  const fromResource = Array.isArray(listed) ? joinScopes(...listed.filter((n) => typeof n === 'string' && SCOPE_NAME.test(n))) : null;
  let scope = joinScopes(agentScope ?? settingsScope ?? found.challengeScope ?? fromResource ?? null, more);
  const offered = found.server?.scopes_supported;
  if (Array.isArray(offered) && offered.includes('offline_access')) scope = joinScopes(scope, 'offline_access');
  return scope;
}

/** How the executor would be registered at this server (X473): "settings", "document", "registered" (kept from before, or to be made), or null for none. */
export function registrationWay(settingsClient, server) {
  if (settingsClient) return 'settings';
  if (server?.client_id_metadata_document_supported === true) return 'document';
  if (typeof server?.registration_endpoint === 'string') return 'registered';
  return null;
}

// --- the token endpoint ---

const formValue = (text) => new URLSearchParams({ v: text }).toString().slice(2);

/**
 * One request to the token endpoint (X476, X478): the parameters, the
 * client's id, and its secret by its method. Gives {tokens: {access,
 * expires, refresh, scope}} or {error}: the provider's error code, or one
 * of the executor's ("no-answer", "not-json", "not-usable", "http-<status>").
 */
async function tokenRequest(endpoint, params, client, { now, fetch }) {
  const body = new URLSearchParams(params);
  body.set('client_id', client.id);
  const headers = { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' };
  if (client.auth === 'client_secret_post') body.set('client_secret', client.secret);
  // RFC 6749, section 2.3.1: the id and the secret, each form-encoded, joined by a colon, in Base64.
  if (client.auth === 'client_secret_basic') headers.authorization = `Basic ${Buffer.from(`${formValue(client.id)}:${formValue(client.secret)}`).toString('base64')}`;
  let got;
  try {
    got = await fetch(endpoint, { method: 'POST', headers, body: body.toString(), statuses: null, limit: FETCH_LIMIT, time: FETCH_TIME });
  } catch (e) {
    return { error: e.kind === 'json' ? 'not-json' : e.kind === 'size' ? 'not-usable' : 'no-answer' };
  }
  const v = got.document;
  if (got.status !== 200) return { error: isObject(v) && typeof v.error === 'string' && ERROR_CODE.test(v.error) ? v.error : `http-${got.status}` };
  if (!isObject(v) || typeof v.token_type !== 'string' || v.token_type.toLowerCase() !== 'bearer' || typeof v.access_token !== 'string' || !TOKEN_TEXT.test(v.access_token) || v.access_token.length > 8192) return { error: 'not-usable' };
  if (v.refresh_token !== undefined && (typeof v.refresh_token !== 'string' || !TOKEN_TEXT.test(v.refresh_token) || v.refresh_token.length > 8192)) return { error: 'not-usable' };
  // A token the scrub could not take out reliably is not taken (X526).
  for (const [what, token] of [['the access token', v.access_token], ['the refresh token', v.refresh_token]]) {
    const why = token === undefined ? null : unsafeSecret(token);
    if (why) return { error: 'unsafe-token', why: `${what} ${why}` };
  }
  // An end too far off for a date is taken as no end (X500).
  const end = typeof v.expires_in === 'number' && Number.isFinite(v.expires_in) && v.expires_in > 0 ? now() + Math.floor(v.expires_in * 1000) : null;
  const expires = end !== null && end <= LAST_DATE ? end : null;
  return { tokens: { access: v.access_token, expires, refresh: v.refresh_token ?? null, scope: typeof v.scope === 'string' && (v.scope === '' || isScope(v.scope)) ? v.scope || null : undefined } };
}

// --- the connections ---

const NOT_CONNECTED = (page) => `The upstream is not connected for this agent: the owner must connect it, at ${page}.`;

/**
 * Open the connections to the upstream, one for each agent (X468): the key,
 * the client's secret where the settings name one, and the tokens file are
 * read now, and any of them that cannot be stops the start. Gives the
 * object http.mjs and oauth.mjs use.
 */
export function openUpstreamOAuth({ settings, now = Date.now, log = () => {}, fetch = fetchJson }) {
  const o = settings.upstream.oauth;
  const issuer = settings.oauth.issuer;
  const local = issuer.startsWith('http:');
  const page = `${issuer}${UPSTREAM_PATH}`;
  const callback = `${issuer}${CALLBACK_PATH}`;
  const clientDocumentUrl = `${issuer}${CLIENT_PATH}`;
  const key = readTokensKey(o.key);
  const byHand = o.client ? { id: o.client.id, auth: o.client.auth, secret: o.client.secretFile ? readCredentialFile(o.client.secretFile, 'upstream.oauth.client.secret') : null } : null;
  if (o.client?.secretFile && !TOKEN_TEXT.test(byHand.secret)) throw new Error('upstream.oauth.client.secret: the file holds no secret, or one with a space or a line break inside it.');
  if (o.client?.secretFile && unsafeSecret(byHand.secret)) throw new Error(`upstream.oauth.client.secret: the secret ${unsafeSecret(byHand.secret)}, which the executor does not take, since it could not take it out reliably of what goes to an agent (X526).`);
  if (byHand && !signInOk(byHand)) throw new Error('upstream.oauth.client.secret: the secret is longer than 8,192 characters, the most the executor keeps.');
  // Read once "issuer" is checked: a client by hand is the provider's that registered it (X514).
  const byHandIssuer = o.client ? o.issuer : null;
  const held = readTokensFile(o.tokens, key);

  // Every token and secret to be taken out of what goes to any agent (X481, X522): each agent's access token and refresh token held now; of the access tokens it held before, its last KEPT_ACCESS, each until ACCESS_AFTER ms past its end; every refresh token and client secret while it is held, and for ACCESS_AFTER ms after it was replaced or let go, and while the tokens file, not yet written, may still hold it.
  const accessSeen = new Map();
  // Each refresh token and client secret: the time it was first found no longer held, or null while it is.
  const otherSeen = new Map();
  // When each agent's access token held now was given, as far as this run knows: for the renewal's half of its life (X530).
  const issued = new Map();
  // The list secrets() gave last.
  let lastSecrets = null;
  // The tokens file is behind what is held (X478): set by save().
  let unwritten = false;
  const remember = (agent, { access = null, expires = null, refresh = null, secret = null }) => {
    if (access) {
      const list = accessSeen.get(agent) ?? [];
      list.push({ token: access, expires });
      accessSeen.set(agent, list);
    }
    for (const v of [refresh, secret]) if (v) otherSeen.set(v, null);
    prune();
  };
  /** The refresh tokens and client secrets held now: each agent's, each registration kept, and the settings' own (X522). */
  const heldNow = () => {
    const live = new Set();
    if (byHand?.secret) live.add(byHand.secret);
    for (const e of Object.values(held.agents)) {
      if (e.refresh) live.add(e.refresh);
      if (e.client?.secret) live.add(e.client.secret);
    }
    for (const c of held.clients) if (c.secret) live.add(c.secret);
    return live;
  };
  /**
   * The access tokens past their end by more than ACCESS_AFTER go, and of
   * each agent's, all but its last KEPT_ACCESS, whether they have an end or
   * not (X522). A refresh token or client secret no longer held goes
   * ACCESS_AFTER ms after it was first found so, but not while the tokens
   * file is unwritten, since the file may still hold it (X531).
   */
  const prune = () => {
    const t = now();
    for (const [agent, list] of accessSeen) {
      const kept = list.filter((a) => a.expires === null || a.expires + ACCESS_AFTER > t);
      accessSeen.set(agent, kept.slice(Math.max(0, kept.length - KEPT_ACCESS)));
    }
    const live = heldNow();
    const gone = [];
    for (const [v, at] of otherSeen) {
      if (live.has(v)) otherSeen.set(v, null);
      else if (at === null) {
        otherSeen.set(v, t);
        gone.push(v);
      } else if (!unwritten && at + ACCESS_AFTER <= t) otherSeen.delete(v);
      else gone.push(v);
    }
    // Of those no longer held, the last KEPT_ACCESS for each agent the settings name, as for access tokens (X522).
    if (!unwritten) for (const v of gone.slice(0, Math.max(0, gone.length - KEPT_ACCESS * Math.max(1, settings.agents.size)))) otherSeen.delete(v);
  };
  if (byHand?.secret) remember(null, { secret: byHand.secret });
  for (const [name, e] of Object.entries(held.agents)) remember(name, { access: e.access, expires: e.expires, refresh: e.refresh, secret: e.client.secret });
  for (const c of held.clients) remember(null, { secret: c.secret });

  // --- writing the file: at once, and where that fails, again every WRITE_RETRY ms until it is written (X478); "unwritten" is above ---
  let retry = null;
  const write = () => writeState(o.tokens, sealTokens(key, held));
  const written = (agent) => {
    if (unwritten) log({ event: 'upstream-tokens-written', agent });
    unwritten = false;
    if (retry) clearInterval(retry);
    retry = null;
  };
  const save = (agent) => {
    try {
      write();
      written(agent);
      return true;
    } catch (e) {
      if (!unwritten) log({ event: 'upstream-tokens-not-written', agent, problem: e.code ?? e.message });
      unwritten = true;
      if (!retry) {
        retry = setInterval(() => {
          try {
            writeState(o.tokens, sealTokens(key, held), 0);
            written(agent);
          } catch {
            // Still not written: said once; tried again at the next turn.
          }
        }, WRITE_RETRY);
        retry.unref();
      }
      return false;
    }
  };

  // What is under way with an agent's connection (a call, a stream): {agent, connection, end}, ended where the agent is connected again or its tokens go (X519).
  const watched = new Set();
  const endWatched = (agent) => {
    const now_ = held.agents[agent]?.id ?? null;
    for (const w of [...watched]) {
      if (w.agent !== agent || w.connection === now_) continue;
      watched.delete(w);
      w.end();
    }
  };

  /**
   * The client an agent's connection signs in with at the token endpoint:
   * the one it was made with, kept with it (X515); for a client by hand, the
   * settings' secret where they still name that client for that issuer, so
   * that a new secret in its file is used. Never another client's, and never
   * no secret for a client that had one.
   */
  const clientOf = (e) => {
    if (e.registration === 'settings' && byHand && byHand.id === e.client.id && byHand.auth === e.client.auth && byHandIssuer === e.issuer) return byHand;
    return e.client;
  };
  /** The agent's connection waits for the owner again: its tokens go, from memory and from the file (X479); what is under way with it ends. */
  const needsOwner = (agent, why) => {
    delete held.agents[agent];
    save(agent);
    log({ event: 'upstream-needs-owner', agent, why });
    endWatched(agent);
  };
  /** A registration the provider no longer takes (invalid_client) is forgotten, that one alone, so the next connection registers again (X473, X515). */
  const dropRegistration = (issuerOf, id, agent) => {
    const at = held.clients.findIndex((c) => c.issuer === issuerOf && c.id === id);
    if (at === -1) return;
    held.clients.splice(at, 1);
    save(agent);
  };

  // One renewal at a time for each agent; that agent's calls that need it wait for it (X478).
  const renewing = new Map();
  const renew = (agent) => {
    if (renewing.has(agent)) return renewing.get(agent);
    const p = (async () => {
      const e = held.agents[agent];
      if (!e) return false;
      if (!e.refresh) {
        needsOwner(agent, 'no-refresh-token');
        return false;
      }
      const client = clientOf(e);
      const got = await tokenRequest(e.tokenEndpoint, { grant_type: 'refresh_token', refresh_token: e.refresh, resource: e.resource }, client, { now, fetch });
      // A new connection made meanwhile is not touched by the answer for the one before.
      if (held.agents[agent] !== e) return false;
      const t = got.tokens;
      const next = t ? { ...e, access: t.access, expires: t.expires, refresh: t.refresh ?? e.refresh, scope: t.scope !== undefined && t.scope !== null ? t.scope : e.scope } : null;
      const error = got.error ?? (agentOk(next) ? null : 'not-usable');
      if (error) {
        log({ event: 'upstream-refresh-failed', agent, code: error, ...(got.why ? { why: got.why } : {}) });
        if (error === 'invalid_client' && e.registration === 'registered') dropRegistration(e.issuer, e.client.id, agent);
        if (error === 'invalid_grant' || error === 'invalid_client') needsOwner(agent, error);
        return false;
      }
      Object.assign(e, next);
      issued.set(agent, now());
      remember(agent, t);
      // Used once the file holds them; where it cannot be written, used all the same, since the provider may have spent the old refresh token (X478).
      save(agent);
      log({ event: 'upstream-refreshed', agent });
      return true;
    })().finally(() => renewing.delete(agent));
    renewing.set(agent, p);
    return p;
  };

  // The links of the owner's page, each waiting for the provider's answer, by "state": in memory, for CONNECT_LIFE, used once (X475, X485).
  const waiting = new Map();
  const tidy = () => {
    for (const [k, w] of waiting) if (w.expires <= now()) waiting.delete(k);
  };
  const usable = (c) => c.redirect === callback && (c.expires === 0 || c.expires * 1000 > now());
  const signIn = (c) => ({ id: c.id, secret: c.secret, auth: c.auth });

  /** The client to sign in with at this server, registering where it must (X473): {client, registration} or {problem}. */
  async function clientFor(found) {
    const way = registrationWay(byHand, found.server);
    if (way === 'settings') {
      // Never another provider's: discovery holds the issuer to the settings' where they name a client (X514); this is the check where it is used.
      if (found.issuer !== byHandIssuer) return { problem: `the provider found (${found.issuer}) is not the one upstream.oauth.issuer names (${byHandIssuer}), so the client registered by hand there is not used with it.` };
      return { client: byHand, registration: 'settings' };
    }
    if (way === 'document') return { client: { id: clientDocumentUrl, auth: 'none', secret: null }, registration: 'document' };
    if (way === null) return { problem: `the provider offers no way for the executor to register itself, so the client must be registered by hand at the provider. Give it the redirect address ${callback}, then name the client it gives in the settings, as upstream.oauth.client, with upstream.oauth.issuer.` };
    const kept = held.clients.findLast((c) => c.issuer === found.issuer && usable(c));
    if (kept) return { client: signIn(kept), registration: 'registered' };
    const endpoint = found.server.registration_endpoint;
    if (!fetchable(endpoint, local)) return { problem: 'the server\'s registration_endpoint is not an https address.' };
    let got;
    try {
      got = await fetch(endpoint, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify({ ...clientDocument(), client_id: undefined, application_type: 'web' }), statuses: [200, 201], limit: FETCH_LIMIT, time: FETCH_TIME });
    } catch (e) {
      return { problem: `the provider did not register the executor (${e.message}).` };
    }
    const v = got.document;
    if (!isObject(v) || typeof v.client_id !== 'string' || v.client_id === '' || v.client_id.length > 1024 || !/^[\x20-\x7e]+$/.test(v.client_id)) return { problem: 'the provider\'s answer to the registration names no client_id.' };
    const secret = typeof v.client_secret === 'string' && v.client_secret !== '' ? v.client_secret : null;
    if (secret !== null && !TOKEN_TEXT.test(secret)) return { problem: 'the provider\'s answer to the registration holds a client_secret that cannot be sent.' };
    if (secret !== null && unsafeSecret(secret)) {
      log({ event: 'upstream-registration-refused', why: `the client secret ${unsafeSecret(secret)}` });
      return { problem: `the provider's answer to the registration holds a client_secret that the executor does not take: it ${unsafeSecret(secret)}, so the executor could not take it out reliably of what goes to an agent (X526).` };
    }
    const method = v.token_endpoint_auth_method ?? (secret === null ? 'none' : 'client_secret_basic');
    if (!AUTH_METHODS.includes(method) || (method === 'none') !== (secret === null)) return { problem: `the provider registered the executor for a way of signing in it does not use (${String(method).slice(0, 40)}).` };
    const client = { issuer: found.issuer, id: v.client_id, secret, auth: method, expires: Number.isInteger(v.client_secret_expires_at) && v.client_secret_expires_at >= 0 ? v.client_secret_expires_at : 0, redirect: callback };
    // Taken in by the rule it is read back by (X494): a registration the file could not hold is not kept, nor used.
    if (!clientOk(client)) return { problem: 'the provider\'s answer to the registration holds a client_id or a client_secret longer than the executor keeps.' };
    if (!usable(client)) return { problem: 'the provider registered the executor with a client_secret that has ended already (client_secret_expires_at).' };
    // The registrations of this issuer that can no longer be used go: kept only for new connections, since each connection keeps its own client (X515).
    held.clients = held.clients.filter((c) => c.issuer !== found.issuer || usable(c));
    held.clients.push(client);
    remember(null, { secret });
    save(null);
    return { client: signIn(client), registration: 'registered' };
  }

  /** The metadata document of the executor as a client (X473), served at CLIENT_PATH. */
  function clientDocument() {
    return { client_id: clientDocumentUrl, client_name: settings.name ?? 'provared-mcp-executor', redirect_uris: [callback], grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], token_endpoint_auth_method: 'none' };
  }

  return {
    /** The executor's three addresses for it: the connection page, the callback and the client's document. */
    paths: { page: UPSTREAM_PATH, callback: CALLBACK_PATH, client: CLIENT_PATH },
    page,
    callback,
    clientDocumentUrl,
    clientDocument,
    /**
     * Every token and secret to take out of what goes to an agent, longest
     * first (X481, X522): always each connected agent's access token and
     * refresh token, whatever their end. The very list of the call before
     * where nothing changed, so that the search is not built again (X529).
     */
    secrets() {
      prune();
      const all = new Set(otherSeen.keys());
      for (const list of accessSeen.values()) for (const a of list) all.add(a.token);
      for (const e of Object.values(held.agents)) {
        all.add(e.access);
        if (e.refresh) all.add(e.refresh);
      }
      const list = [...all].sort((a, b) => b.length - a.length);
      if (lastSecrets && lastSecrets.length === list.length && lastSecrets.every((s, i) => s === list[i])) return lastSecrets;
      lastSecrets = list;
      return list;
    },
    /** The id of the agent's connection, or null: what an upstream session is held to (X468). */
    connectionOf: (agent) => held.agents[agent]?.id ?? null,
    /** The names of the agents connected. */
    connected: () => [...settings.agents.keys()].filter((n) => held.agents[n]),
    /** Watch what is under way with an agent's connection: "end" is called where the agent is connected again or its tokens go (X519). Gives the function that stops the watch. */
    watch(agent, connection, end) {
      const w = { agent, connection, end };
      watched.add(w);
      return () => watched.delete(w);
    },
    /**
     * The access token for one of the agent's calls (X478): renewed first
     * where a refresh token is held and the time left is under the smaller
     * of RENEW_BEFORE and half the token's life (X530). Gives {token,
     * connection}, or {refusal} where the agent is not connected.
     */
    async tokenFor(agent) {
      let e = held.agents[agent];
      if (e && e.expires !== null && e.refresh && e.expires - now() < Math.min(RENEW_BEFORE, (e.expires - (issued.get(agent) ?? e.connected)) / 2)) {
        await renew(agent);
        e = held.agents[agent];
      }
      if (!e) {
        log({ event: 'upstream-not-connected', agent });
        return { refusal: NOT_CONNECTED(page) };
      }
      return { token: e.access, connection: e.id };
    },
    /**
     * The upstream answered 401 to a request that carried this token (X479):
     * renewed once, where it is still the agent's and of this connection.
     * Gives the token to send the request with once more, or null.
     */
    async refused(agent, sentToken, connection) {
      const e = held.agents[agent];
      if (!e || e.id !== connection) return null;
      if (e.access !== sentToken) return { token: e.access, connection: e.id };
      if (!e.refresh) {
        needsOwner(agent, 'no-refresh-token');
        return null;
      }
      if (!(await renew(agent))) return null;
      const f = held.agents[agent];
      return f && f.id === connection ? { token: f.access, connection: f.id } : null;
    },
    /**
     * The upstream answered 403 insufficient_scope (X480): the names it gave
     * that the connection's scope lacks are kept, for the owner to choose at
     * the next page; never more than isScope() takes (X518). Nothing is asked
     * for without the owner's choice. Gives the agent's message.
     */
    scopeNeeded(agent, scope) {
      const e = held.agents[agent];
      let kept = false;
      if (e && isScope(scope)) {
        const more = joinScopes(e.scopeNeeded, beyond(scope, e.scope));
        if (more !== null && more !== e.scopeNeeded && isScope(more)) {
          e.scopeNeeded = more;
          save(agent);
        }
        kept = e.scopeNeeded !== null && beyond(scope, joinScopes(e.scope, e.scopeNeeded)) === null;
      }
      log({ event: 'upstream-scope-needed', agent, kept });
      return `The upstream needs a wider scope for this agent's call. The owner can connect this agent again, at ${page}, and choose there to ask for more.`;
    },
    /**
     * The owner's page, once the owner's check has passed (X485): discovery,
     * once; registration where needed; then, for each agent, whether it is
     * connected, the scope that would be asked for, and a link to the
     * provider's authorisation page, its "state", PKCE and agent made now,
     * waiting CONNECT_LIFE ms and used once. Where a refusal for scope named
     * more, a second link asks for it too. The links of an earlier page end.
     * Gives {issuer, registration, agents: [{agent, connected, connectedTo,
     * links: [{kind, scope, more, href}], problem}]}, or {problem}.
     */
    async prepare() {
      const found = await discoverUpstream({ url: settings.upstream.url, issuer: o.issuer, local, fetch });
      if (found.problem) return { problem: found.problem };
      // Taken in by the rule the file is read by (X494): what a connection would keep of discovery fits it.
      if (!filled(found.issuer) || !filled(found.resource) || !filled(found.server.token_endpoint)) return { problem: 'the issuer, the resource or the token endpoint found is longer than 8,192 characters, the most the executor keeps.' };
      const reg = await clientFor(found);
      if (reg.problem) return { problem: reg.problem };
      // The links of an earlier page end: so at most two for each agent wait.
      waiting.clear();
      const challenge = (verifier) => createHash('sha256').update(verifier).digest('base64url');
      const linkFor = (agent, kind, scope, more) => {
        const verifier = randomBytes(32).toString('base64url');
        const state = randomBytes(32).toString('base64url');
        waiting.set(state, { agent, verifier, issuer: found.issuer, resource: found.resource, client: reg.client, registration: reg.registration, scope, tokenEndpoint: found.server.token_endpoint, issParameter: found.server.authorization_response_iss_parameter_supported === true, fallback: found.fallback, expires: now() + CONNECT_LIFE });
        const to = new URL(found.server.authorization_endpoint);
        const params = { response_type: 'code', client_id: reg.client.id, redirect_uri: callback, code_challenge: challenge(verifier), code_challenge_method: 'S256', state, resource: found.resource, ...(scope ? { scope } : {}) };
        for (const [k, v] of Object.entries(params)) to.searchParams.append(k, v);
        return { kind, scope, more, href: to.href };
      };
      const rows = [];
      for (const agent of settings.agents.keys()) {
        const e = held.agents[agent];
        const agentScope = settings.agents.get(agent)?.upstreamScope ?? null;
        const scope = scopeToAsk({ agentScope, settingsScope: o.scope, found });
        const row = { agent, connected: Boolean(e), connectedTo: e?.issuer ?? null, links: [], problem: null };
        if (scope !== null && !isScope(scope)) row.problem = 'The scope to ask for is longer than 1,024 characters, the most the executor sends. Name a shorter one in upstream.oauth.scope, or in the agent\'s upstreamScope.';
        else {
          row.links.push(linkFor(agent, 'settings', scope, null));
          const more = e?.scopeNeeded ? beyond(e.scopeNeeded, scope) : null;
          if (more) {
            const wider = scopeToAsk({ agentScope, settingsScope: o.scope, found, more });
            if (isScope(wider)) row.links.push(linkFor(agent, 'wider', wider, more));
            else row.problem = 'The wider scope the upstream named, with the one the settings name, is longer than 1,024 characters, the most the executor sends, so it is not offered.';
          }
        }
        rows.push(row);
      }
      log({ event: 'upstream-page-shown', issuer: found.issuer, registration: reg.registration, links: rows.reduce((n, r) => n + r.links.length, 0), ...(found.fallback ? { resourceMetadata: 'origin' } : {}) });
      return { issuer: found.issuer, registration: reg.registration, life: CONNECT_LIFE, agents: rows };
    },
    /**
     * The provider's answer at the callback (X475, X476): {status, title,
     * lines}, plain text for the owner's page. Nothing is sent anywhere
     * where "state" is not one waiting, or "iss" is not the issuer's.
     */
    async answer(query) {
      const twice = [...new Set(query.keys())].find((k) => query.getAll(k).length > 1);
      if (twice) return { status: 400, title: 'The connection was not made', lines: [`The answer names ${twice} more than once, so it is refused.`] };
      tidy();
      const st = query.get('state');
      const w = st === null ? undefined : waiting.get(st);
      if (!w) return { status: 400, title: 'The connection was not made', lines: ['This answer is not one the executor waits for: it was used already, or it ended, or it was never begun here. Begin again at the connection page.'] };
      // One link of the agent's taken: its other link, if any, ends with it.
      for (const [k, other] of waiting) if (other.agent === w.agent) waiting.delete(k);
      const iss = query.get('iss');
      if ((iss !== null && iss !== w.issuer) || (iss === null && w.issParameter)) {
        log({ event: 'upstream-connect-failed', agent: w.agent, code: iss === null ? 'iss-missing' : 'iss-differs' });
        return { status: 400, title: 'The connection was not made', lines: [iss === null ? 'The provider says it names itself in its answer (iss), and this answer does not, so it is refused.' : 'The answer names another issuer than the one the connection was begun with, so it is refused.'] };
      }
      const error = query.get('error');
      if (error !== null) {
        log({ event: 'upstream-connect-failed', agent: w.agent, code: ERROR_CODE.test(error) ? error : 'error' });
        const about = query.get('error_description');
        return { status: 400, title: 'The provider did not connect the agent', lines: [`The provider answered: ${error.slice(0, 200)}${about ? ` (${about.slice(0, 500)})` : ''}.`, 'Nothing was kept. Begin again at the connection page.'] };
      }
      const code = query.get('code');
      if (!code) return { status: 400, title: 'The connection was not made', lines: ['The answer holds no code.'] };
      // A client by hand goes to the provider that registered it alone (X514): checked again where its secret would be sent.
      if (w.registration === 'settings' && w.issuer !== byHandIssuer) {
        log({ event: 'upstream-connect-failed', agent: w.agent, code: 'issuer-not-the-clients' });
        return { status: 400, title: 'The connection was not made', lines: ['This connection was begun with another provider than the one upstream.oauth.issuer names, so the client registered by hand is not sent to it.'] };
      }
      const got = await tokenRequest(w.tokenEndpoint, { grant_type: 'authorization_code', code, redirect_uri: callback, code_verifier: w.verifier, resource: w.resource }, w.client, { now, fetch });
      const t = got.tokens;
      // A new connection replaces the agent's one before, with its tokens (X468); it keeps the client it was made with (X515).
      const e = t ? { id: randomBytes(16).toString('base64url'), issuer: w.issuer, resource: w.resource, tokenEndpoint: w.tokenEndpoint, registration: w.registration, client: signIn(w.client), scope: t.scope === undefined ? w.scope : t.scope, access: t.access, expires: t.expires, refresh: t.refresh, connected: now(), fallback: w.fallback, scopeNeeded: null } : null;
      // Taken in by the rule the file is read by (X494).
      const refused = got.error ?? (agentOk(e) ? null : 'not-usable');
      if (refused) {
        log({ event: 'upstream-connect-failed', agent: w.agent, code: refused, ...(got.why ? { why: got.why } : {}) });
        if (refused === 'unsafe-token') return { status: 502, title: 'The connection was not made', lines: [`The provider's answer gave a token the executor does not take: ${got.why}, so the executor could not take it out reliably of what goes to an agent. Nothing was kept.`, 'Begin again at the connection page.'] };
        if (refused === 'invalid_client' && w.registration === 'registered') dropRegistration(w.issuer, w.client.id, w.agent);
        return { status: 502, title: 'The connection was not made', lines: [`The provider's token endpoint refused the code (${refused}).${refused === 'invalid_client' && w.registration === 'registered' ? ' The executor registers itself again at the next connection.' : ''}`, 'Begin again at the connection page.'] };
      }
      held.agents[w.agent] = e;
      issued.set(w.agent, now());
      remember(w.agent, { ...t, secret: e.client.secret });
      const kept = save(w.agent);
      // What was under way with the connection before ends (X519).
      endWatched(w.agent);
      log({ event: 'upstream-connected', agent: w.agent, issuer: e.issuer, registration: e.registration, scope: e.scope });
      return {
        status: 200,
        title: `Agent ${w.agent} is connected to the upstream`,
        lines: [
          `Agent ${w.agent} now reaches ${settings.upstream.url} with the account you signed in with at ${e.issuer}.`,
          `Scope: ${e.scope ?? 'none named'}${t.scope === undefined ? ' (the scope asked for: the provider named none in its answer)' : ''}.`,
          `The access token ends ${e.expires === null ? 'when the upstream refuses it (the provider gave no end)' : `at ${new Date(e.expires).toISOString()}`}; ${e.refresh ? 'a refresh token is held, so the executor renews it itself' : 'no refresh token was given, so the agent must be connected again when it ends'}.`,
          ...(kept ? [] : ['The tokens file could not be written yet. The executor uses the tokens and tries the write again every second.']),
        ],
      };
    },
    /** At the executor's close: the write tried once more where the file is behind. Gives whether it is still unwritten (X478). */
    close() {
      if (retry) clearInterval(retry);
      retry = null;
      if (!unwritten) return false;
      try {
        write();
        unwritten = false;
      } catch (e) {
        log({ event: 'upstream-tokens-not-written', agent: null, problem: e.code ?? e.message, atClose: true });
      }
      return unwritten;
    },
  };
}
