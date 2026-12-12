// Placeholders for personal data in tool results (DESIGN.md, 18.6).
//
// Where a data rule says so, the personal data its detectors find in a
// tool's result is swapped for placeholders before the result reaches the
// agent: "[[EMAIL-1-k3f9xqab]]". The map from each placeholder to its value
// is kept in memory only, for one agent and one session, and is never
// written anywhere. A placeholder in a later call's arguments is put back
// only where the rule for that tool allows it (rules.mjs, restoreCall); a
// placeholder the session did not give, or one written differently, is
// refused, never guessed.

import { randomBytes } from 'node:crypto';
import { DETECTORS, View, findIn, lowerInPlace } from './detect.mjs';
import { repeatedName, unsafeInteger } from './jsonrpc.mjs';

/** The detectors whose finds have a place in the text, and so can be swapped (X640). */
export const SWAP_KINDS = [
  'email', 'uk-phone', 'card', 'iban', 'uk-sort-code-account', 'uk-ni', 'nhs', 'uk-postcode', 'uk-postcode-district', 'uk-utr',
  'passport', 'driving-licence', 'vehicle-registration', 'date-of-birth', 'reference', 'long-number', 'title-name', 'names',
];
/** The most placeholders one session holds, and the most sessions of one agent whose maps are kept (X643). */
export const MAX_PLACEHOLDERS = 4096;
export const MAX_SESSIONS = 256;
/** The most characters of text in one result that is read for placeholders (X644). */
export const MAX_RESULT_TEXT = 262144;
/** The most characters of values that all the maps of one agent hold, counted as they are searched for (X658). */
export const MAX_AGENT_VALUES = 262144;
/** The longest message handed to an agent whose maps hold a value: a longer one is not handed on (X658). */
export const MAX_MESSAGE_TEXT = 1048576;

const KIND_WORDS = DETECTORS.map((k) => k.toUpperCase());
const KIND_ALT = [...KIND_WORDS].sort((a, b) => b.length - a.length).join('|');
// A placeholder as the executor writes it: two brackets, the kind in capitals, a number from 1, a tag of 8 letters and digits.
// eslint-disable-next-line security/detect-unsafe-regex -- no repetition inside repetition can match the same text two ways (words of capitals split by hyphens the capitals cannot match), and a try starts only after two brackets, so matching takes time in proportion to the input.
const TOKEN_G = /\[\[([A-Z]+(?:-[A-Z]+)*)-([1-9]\d{0,5})-([a-z2-7]{8})\]\]/g;
// What is left of one written differently: a kind and a number inside two brackets ("[[EMAIL_1]]", "[[ UK-PHONE-2"); the session's tag is looked for too.
// Brackets alone ("[[1,2],[3,4]]") and a kind with a number outside them ("NHS111", "CARD-1234") are ordinary text (X656).
// eslint-disable-next-line security/detect-non-literal-regexp -- built from DETECTORS, the fixed list of kinds in detect.mjs (small letters and hyphens only), and fixed text written here; nothing in it comes from input.
const KIND_NUMBER = new RegExp(`\\[\\[\\s*(?:${KIND_ALT.replace(/-/g, '[-_ ]?')})[-_ ]\\d{1,6}(?!\\d)`, 'i');
const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';

/** 8 letters and digits of base 32 from 5 random bytes: the session's tag. */
function newTag() {
  const bytes = randomBytes(5);
  let bits = 0n;
  for (const b of bytes) bits = (bits << 8n) | BigInt(b);
  let out = '';
  for (let i = 7; i >= 0; i -= 1) out += BASE32[Number((bits >> BigInt(i * 5)) & 31n)];
  return out;
}

// Values and messages are lowered alike, each character on its own and in its place (X657, X663): see detect.mjs.
export { lowerInPlace };

/** The texts a value is searched for as: as it is and as JSON writes it inside a string, both lowered in place. */
function formsOf(value) {
  const raw = lowerInPlace(value);
  const json = lowerInPlace(JSON.stringify(value).slice(1, -1));
  return json === raw ? [raw] : [raw, json];
}

/** The map of one agent's session: placeholder to value, value to placeholder. In memory only. */
export class PlaceholderSession {
  /** "owner": what the agent's maps share, the count of their values' characters and a version for its index. */
  constructor(owner = null) {
    this.tag = newTag();
    this.next = 1;
    this.byToken = new Map();
    this.byKey = new Map();
    this.owner = owner ?? { chars: 0, version: 0 };
    this.chars = 0;
  }

  /** The placeholder for a value, the same for the same value written alike; null where the session or the agent's maps are full. */
  tokenFor(kind, original, key, rule) {
    const k = `${kind}\n${key}`;
    const had = this.byKey.get(k);
    if (had) return had;
    if (this.byToken.size >= MAX_PLACEHOLDERS) return null;
    const size = formsOf(original).reduce((n, f) => n + f.length, 0);
    if (this.owner.chars + size > MAX_AGENT_VALUES) return null;
    const token = `[[${kind.toUpperCase()}-${this.next}-${this.tag}]]`;
    this.next += 1;
    this.byKey.set(k, token);
    this.byToken.set(token, { kind, value: original, rule, key: k, size });
    this.chars += size;
    this.owner.chars += size;
    this.changed();
    return token;
  }

  changed() {
    this.needles = undefined;
    this.owner.version += 1;
  }

  /** Take placeholders out of the map again: those of a result that was not handed on (X652). */
  forget(tokens) {
    for (const t of tokens) {
      const e = this.byToken.get(t);
      if (!e) continue;
      this.byToken.delete(t);
      this.byKey.delete(e.key);
      this.chars -= e.size;
      this.owner.chars -= e.size;
    }
    this.changed();
  }

  /** The search for this session's values (null where it has none). */
  known() {
    if (this.needles === undefined) this.needles = matcher(needlesOf([this]));
    return this.needles;
  }

  /**
   * The placeholders in one text: {known: [token], unknown: boolean}, where
   * "unknown" is true for a placeholder this session did not give, or for
   * what is left of one written differently.
   */
  scan(text) {
    const known = [];
    let unknown = false;
    const rest = text.replace(TOKEN_G, (t, kind) => {
      if (this.byToken.has(t) && KIND_WORDS.includes(kind)) known.push(t);
      else unknown = true;
      return ' ';
    });
    if (!unknown) {
      const view = new View(rest).text;
      const squeezed = view.toLowerCase().replace(/[^a-z0-9]/g, '');
      unknown = KIND_NUMBER.test(view) || squeezed.includes(this.tag);
    }
    return { known, unknown };
  }
}

/** Every value of these sessions, in each form it is searched for, with its placeholder. */
function needlesOf(sessions) {
  const list = [];
  for (const s of sessions) for (const [token, e] of s.byToken) for (const text of formsOf(e.value)) if (text) list.push({ text, token });
  return list;
}

/** The session map of an agent for a session key, made where there is none; the oldest is let go beyond MAX_SESSIONS. */
export function sessionOf(agent, key) {
  agent.placeholderSessions ??= new Map();
  agent.placeholderOwner ??= { chars: 0, version: 0 };
  let s = agent.placeholderSessions.get(key);
  if (!s) {
    s = new PlaceholderSession(agent.placeholderOwner);
    agent.placeholderSessions.set(key, s);
    if (agent.placeholderSessions.size > MAX_SESSIONS) {
      const oldest = agent.placeholderSessions.keys().next().value;
      const gone = agent.placeholderSessions.get(oldest);
      agent.placeholderSessions.delete(oldest);
      agent.placeholderOwner.chars -= gone.chars;
      agent.placeholderOwner.version += 1;
    }
  }
  return s;
}

/** Forget every session map of an agent: when the executor stops. */
export function forgetAgent(agent) {
  agent.placeholderSessions?.clear();
  if (agent.placeholderOwner) agent.placeholderOwner = { chars: 0, version: 0 };
  agent.placeholderIndex = undefined;
}

/** Whether any of an agent's maps holds a placeholder: where none does, no message to it is read for known values. */
export function anyKnown(agent) {
  for (const s of agent?.placeholderSessions?.values() ?? []) if (s.byToken.size) return true;
  return false;
}

/** The search for every value of all an agent's maps, made again after any change to them. */
function agentMatcher(agent) {
  const version = agent.placeholderOwner?.version ?? 0;
  if (agent.placeholderIndex?.version !== version) agent.placeholderIndex = { version, m: matcher(needlesOf(agent.placeholderSessions?.values() ?? [])) };
  return agent.placeholderIndex.m;
}

// The search for known values (X658): one automaton of every value's characters (Aho and Corasick), read once over the
// text, one step a character, whatever the number or the lengths of the values. At each place it gives the longest
// value that ends there. Its size is the values' characters, at most MAX_AGENT_VALUES for one agent.

/** A search for the texts of [{text, token}]: {find(hay)} giving [start, end, token] for the longest at each end; null for none. */
function matcher(list) {
  if (!list.length) return null;
  const next = new Map();
  const fail = [0];
  const out = [-1];
  const children = [[]];
  for (let n = 0; n < list.length; n += 1) {
    const text = list[n].text;
    let s = 0;
    for (let i = 0; i < text.length; i += 1) {
      const key = s * 65536 + text.charCodeAt(i);
      let t = next.get(key);
      if (t === undefined) {
        t = fail.length;
        next.set(key, t);
        fail.push(0);
        out.push(-1);
        children.push([]);
        children[s].push([text.charCodeAt(i), t]);
      }
      s = t;
    }
    if (out[s] === -1) out[s] = n;
  }
  // Each place's failure link, in order of depth: the longest proper end of its text that is also a beginning.
  const queue = children[0].map(([, t]) => t);
  for (let q = 0; q < queue.length; q += 1) {
    const node = queue[q];
    for (const [c, child] of children[node]) {
      let f = fail[node];
      let t = next.get(f * 65536 + c);
      while (t === undefined && f !== 0) {
        f = fail[f];
        t = next.get(f * 65536 + c);
      }
      fail[child] = t !== undefined && t !== child ? t : 0;
      if (out[child] === -1) out[child] = out[fail[child]];
      queue.push(child);
    }
  }
  return {
    find(hay) {
      const hits = [];
      let s = 0;
      for (let i = 0; i < hay.length; i += 1) {
        const c = hay.charCodeAt(i);
        let t = next.get(s * 65536 + c);
        while (t === undefined && s !== 0) {
          s = fail[s];
          t = next.get(s * 65536 + c);
        }
        s = t ?? 0;
        if (out[s] !== -1) {
          const n = list[out[s]];
          hits.push([i + 1 - n.text.length, i + 1, n.token]);
        }
      }
      return hits;
    },
  };
}

// Character references a web page may write a value with, and what they stand for (X660).
const NAMED = { nbsp: ' ', amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", commat: '@', period: '.', sol: '/', colon: ':', comma: ',', plus: '+', num: '#', hyphen: '-', dash: '-', lowbar: '_', lpar: '(', rpar: ')', bsol: '\\' };
// And, spelt with their capitals, the named references of HTML 4.01 that stand for a letter, a space or a mark of
// punctuation (X665): those of ISO 8859-1 (U+00A0 to U+00FF, in order), the other letters and punctuation of its special
// set, and the Greek letters of its symbol set with the punctuation there. Not its arrows, mathematical signs and shapes.
const HTML4 = (() => {
  const out = {};
  const run = (from, names) => names.split(' ').forEach((n, i) => { if (n !== '-') out[n] = String.fromCodePoint(from + i); });
  run(0xa0, 'nbsp iexcl cent pound curren yen brvbar sect uml copy ordf laquo not shy reg macr deg plusmn sup2 sup3 acute micro para middot cedil sup1 ordm raquo frac14 frac12 frac34 iquest');
  run(0xc0, 'Agrave Aacute Acirc Atilde Auml Aring AElig Ccedil Egrave Eacute Ecirc Euml Igrave Iacute Icirc Iuml ETH Ntilde Ograve Oacute Ocirc Otilde Ouml times Oslash Ugrave Uacute Ucirc Uuml Yacute THORN szlig');
  run(0xe0, 'agrave aacute acirc atilde auml aring aelig ccedil egrave eacute ecirc euml igrave iacute icirc iuml eth ntilde ograve oacute ocirc otilde ouml divide oslash ugrave uacute ucirc uuml yacute thorn yuml');
  run(0x391, 'Alpha Beta Gamma Delta Epsilon Zeta Eta Theta Iota Kappa Lambda Mu Nu Xi Omicron Pi Rho - Sigma Tau Upsilon Phi Chi Psi Omega');
  run(0x3b1, 'alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron pi rho sigmaf sigma tau upsilon phi chi psi omega');
  const one = 'OElig 338 oelig 339 Scaron 352 scaron 353 Yuml 376 fnof 402 circ 710 tilde 732 thetasym 977 upsih 978 piv 982 ensp 8194 emsp 8195 thinsp 8201 zwnj 8204 zwj 8205 lrm 8206 rlm 8207 ndash 8211 mdash 8212 lsquo 8216 rsquo 8217 sbquo 8218 ldquo 8220 rdquo 8221 bdquo 8222 dagger 8224 Dagger 8225 bull 8226 hellip 8230 permil 8240 prime 8242 Prime 8243 lsaquo 8249 rsaquo 8250 oline 8254 frasl 8260 euro 8364'.split(' ');
  for (let i = 0; i < one.length; i += 2) out[one[i]] = String.fromCodePoint(Number(one[i + 1]));
  return out;
})();
const REFERENCE = /&(?:#(\d{1,7})|#[xX]([0-9a-fA-F]{1,6})|([a-zA-Z]{2,8}));?/g;
const ESCAPE = /\\(?:u([0-9a-fA-F]{4})|([\\"/bfnrt]))/g;
const ONE = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
// A character a reader shows as nothing (a soft hyphen, a zero-width space or joiner, a mark of direction, a byte order
// mark), written as an escape or a reference, is written out as nothing: the agent reads the value whole (X665).
const INVISIBLE = /^[\u00ad\u200b-\u200f\u2060\ufeff]$/;
const shown = (c) => (INVISIBLE.test(c) ? '' : c);
const fromCode = (n) => (n <= 0x10ffff && !(n >= 0xd800 && n <= 0xdfff) ? shown(String.fromCodePoint(n)) : '�');

/**
 * The text with JSON's escapes ("\/", "@") and character references
 * ("&#64;", "&nbsp;", "&euml;") written out, again and again up to 5 times;
 * null where it holds none (X660, X665).
 */
function writtenOut(text) {
  let s = text;
  for (let i = 0; i < 5; i += 1) {
    const before = s;
    s = s.replace(ESCAPE, (_, hex, c) => (hex ? shown(String.fromCharCode(parseInt(hex, 16))) : ONE[c]));
    s = s.replace(REFERENCE, (all, dec, hex, name) => (dec ? fromCode(Number(dec)) : hex ? fromCode(parseInt(hex, 16)) : NAMED[name.toLowerCase()] ?? (Object.hasOwn(HTML4, name) ? shown(HTML4[name]) : all)));
    if (s === before) break;
  }
  return s === text ? null : s;
}

/**
 * The text of a message to an agent with every value of that agent's maps,
 * as it is or as JSON writes it inside a string, swapped for its
 * placeholder, small and capital letters alike, wherever it stands as a word
 * (X650). Gives the text, the same text where nothing was found, or null
 * where the message is not to be handed on: a value inside a longer word or
 * number, a value written with escapes or character references (X660), a
 * text longer than MAX_MESSAGE_TEXT (X658), or, with "json", a swapped text
 * that is no longer JSON (the value stood as a JSON number, or across the
 * text's structure); also where two values overlap (X666). "agent" is
 * required: a call that names none throws, rather than search nothing.
 */
export function swapKnownText(text, json, agent) {
  if (agent === null || typeof agent !== 'object') throw new TypeError('swapKnownText needs the agent the message goes to');
  if (!anyKnown(agent)) return text;
  if (text.length > MAX_MESSAGE_TEXT) return null;
  const m = agentMatcher(agent);
  if (m === null) return text;
  const hay = lowerInPlace(text);
  const hits = m.find(hay);
  let out = text;
  if (hits.length) {
    hits.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
    out = '';
    let at = 0;
    for (const [a, b, token] of hits) {
      if (a < at) {
        // A value that runs on past the one before it ("14 Larkspur Close" and "Close KB7 4QT"): neither has a place of its
        // own, and the message is not handed on (X666). One wholly inside the one before it is swapped with it.
        if (b > at) return null;
        continue;
      }
      // A value inside a longer word or number ("mglasswick") has no place of its own: the message is not handed on (X650).
      if ((WORDLIKE.test(hay[a]) && WORDLIKE.test(charBefore(hay, a, json))) || (WORDLIKE.test(hay[b - 1]) && WORDLIKE.test(charAfter(hay, b, json)))) return null;
      out += text.slice(at, a) + token;
      at = b;
    }
    out += text.slice(at);
  }
  // A value written with escapes or character references is not swapped where it stands: the message is not handed on. The
  // text is read so both as it came, so that a part of the value swapped alone ("Zoë [[NAMES-4]]") does not hide the
  // whole (X664), and as swapped.
  const received = writtenOut(text);
  if (received !== null && moreIn(m.find(lowerInPlace(received)), hits, ([, , token]) => token)) return null;
  const plain = writtenOut(out);
  if (plain !== null && m.find(lowerInPlace(plain)).length) return null;
  if (!json || out === text) return out;
  try {
    JSON.parse(out);
  } catch {
    return null;
  }
  return out;
}

const WORDLIKE = /^[\p{L}\p{N}\p{M}]$/u;

/** Whether some key is found more often in "after" than in "before" (keys given by "keyOf"). */
function moreIn(after, before, keyOf) {
  const count = new Map();
  for (const x of before) count.set(keyOf(x), (count.get(keyOf(x)) ?? 0) + 1);
  for (const x of after) {
    const k = keyOf(x);
    const n = count.get(k) ?? 0;
    if (n === 0) return true;
    count.set(k, n - 1);
  }
  return false;
}

/** Whether the backslash at "i" begins an escape: an even number of backslashes stand before it. */
function escapeAt(s, i) {
  let n = 0;
  while (i - 1 - n >= 0 && s[i - 1 - n] === '\\') n += 1;
  return s[i] === '\\' && n % 2 === 0;
}

/** The character before "i", with JSON's escapes read where "json" is true; '' at the start. */
function charBefore(s, i, json) {
  if (i === 0) return '';
  if (json) {
    if (i >= 6 && s[i - 5] === 'u' && escapeAt(s, i - 6) && /^[0-9a-fA-F]{4}$/.test(s.slice(i - 4, i))) return String.fromCharCode(parseInt(s.slice(i - 4, i), 16));
    if (i >= 2 && escapeAt(s, i - 2)) return ' ';
  }
  return s[i - 1];
}

/** The character at "i", with JSON's escapes read where "json" is true; '' at the end. */
function charAfter(s, i, json) {
  if (i >= s.length) return '';
  if (json && escapeAt(s, i)) return s[i + 1] === 'u' && /^[0-9a-fA-F]{4}$/.test(s.slice(i + 2, i + 6)) ? String.fromCharCode(parseInt(s.slice(i + 2, i + 6), 16)) : ' ';
  return s[i];
}

/**
 * The same for a stream of events to an agent: each "data:" line that holds
 * JSON is swapped as swapKnownText swaps a message, and every other line as
 * text. Gives null where one line is not to be handed on.
 */
export function swapKnownEvents(text, agent) {
  if (agent === null || typeof agent !== 'object') throw new TypeError('swapKnownEvents needs the agent the events go to');
  if (!anyKnown(agent)) return text;
  if (text.length > MAX_MESSAGE_TEXT) return null;
  let failed = false;
  // eslint-disable-next-line security/detect-unsafe-regex -- the only repetition inside a repetition is one optional space after the fixed word "data:", and the rest is the line to its end, so each line is read once; the text is at most MAX_MESSAGE_TEXT characters.
  const out = text.replace(/^(data:[ ]?)?(.*)$/gm, (line, head, body) => {
    let json = head !== undefined;
    try {
      if (json) JSON.parse(body);
    } catch {
      json = false;
    }
    const swapped = swapKnownText(body, json, agent);
    if (swapped === null) failed = true;
    return `${head ?? ''}${swapped ?? body}`;
  });
  return failed ? null : out;
}

/**
 * Swap the finds of a rule's placeholder detectors in a result for
 * placeholders. "data" is the rule's data (kinds, names, allowed values);
 * "rule" its name. Gives {result, made, kinds} (a copy, with the number of
 * values swapped and their kinds), or {problem} where the result cannot be
 * swapped: a find in a member name or in a number, a find with no place
 * (a listed name inside a longer word, or split between two texts), too
 * much text, a full map, or anything that throws. A result not swapped
 * leaves nothing in the map (X651, X652).
 */
export function swapResult(data, rule, result, session) {
  const kinds = data.placeholders.kinds;
  let used = 0;
  let made = 0;
  const found = new Set();
  const added = [];
  const allowed = (f) => f.value !== null && data.allowed.has(f.value.toLowerCase().replace(/\s+/g, ''));
  // The values the session held before this result.
  const knownBefore = session.known();
  const read = (s) => {
    used += s.length;
    if (used > MAX_RESULT_TEXT) throw new SwapProblem(`the result holds more than ${MAX_RESULT_TEXT.toLocaleString('en-GB')} characters of text, more than the executor reads for placeholders`);
  };
  const swapText = (s) => {
    read(s);
    const view = new View(s);
    const spans = [];
    let placeless = false;
    const exact = new Map();
    // A value the session has swapped already is swapped again wherever it stands as a word, whether or not a detector
    // finds it here (a date of birth given back with no label); inside a longer word, the result is not handed on (X650).
    const low = lowerInPlace(s);
    const knownHits = knownBefore?.find(low) ?? [];
    for (const [a, b, token] of knownHits) {
      if ((WORDLIKE.test(low[a]) && WORDLIKE.test(charBefore(low, a, false))) || (WORDLIKE.test(low[b - 1]) && WORDLIKE.test(charAfter(low, b, false)))) throw new SwapProblem('the result holds a value already swapped for a placeholder inside a longer word, which is not swapped');
      spans.push({ a, b, kind: session.byToken.get(token).kind });
      exact.set(`${a},${b}`, token);
    }
    const finds = findIn(view, kinds, data.index).filter((f) => !allowed(f));
    // The text with its escapes and character references written out, as it came, must show no value, known or found, that
    // the text as written does not: else a part swapped alone ("Zo&#235; [[NAMES-1]]") would hide the whole (X664).
    const received = writtenOut(s);
    if (received !== null) {
      const plainView = new View(received);
      const plainFinds = findIn(plainView, kinds, data.index).filter((f) => !allowed(f));
      if (moreIn(knownBefore?.find(lowerInPlace(received)) ?? [], knownHits, ([, , token]) => token) || moreIn(findKeys(plainView, plainFinds), findKeys(view, finds), (k) => k)) {
        throw escapedProblem();
      }
    }
    for (const f of finds) {
      if (f.start < 0) {
        placeless = true;
        continue;
      }
      const [a, b] = view.span(f.start, f.end);
      spans.push({ a, b, kind: f.kind });
    }
    // A find with no place (a listed name inside a longer word) cannot be swapped, and is not handed on, unless the swap of
    // the finds with a place took it away ("marnie.glasswick@example.com" as an address) (X651).
    const noPlace = () => new SwapProblem('the result holds a listed name inside a longer word, which the executor cannot place, so it is not swapped');
    if (!spans.length) {
      if (placeless || (kinds.has('names') && data.index?.inWord(view.text))) throw noPlace();
      return writtenPlainly(s);
    }
    // Overlapping finds are one: the first by place, then the longest; the placeholder stands for all the text they cover (X653).
    spans.sort((x, y) => x.a - y.a || y.b - x.b);
    const merged = [];
    for (const sp of spans) {
      const last = merged[merged.length - 1];
      if (last && sp.a < last.b) last.b = Math.max(last.b, sp.b);
      else merged.push({ ...sp });
    }
    let out = '';
    let at = 0;
    for (const sp of merged) {
      const original = s.slice(sp.a, sp.b);
      const before = session.byToken.size;
      // Where the finds cover just a value already swapped, its own placeholder.
      const token = exact.get(`${sp.a},${sp.b}`) ?? session.tokenFor(sp.kind, original, new View(original).text.toLowerCase().replace(/\s+/g, ''), rule);
      // eslint-disable-next-line security/detect-possible-timing-attacks -- compares with null only, to learn whether the session gave a placeholder; no secret is compared with text from outside.
      if (token === null) throw new SwapProblem(`the session holds ${MAX_PLACEHOLDERS.toLocaleString('en-GB')} placeholders, or the agent's maps ${MAX_AGENT_VALUES.toLocaleString('en-GB')} characters of values, the most they keep`);
      if (session.byToken.size > before) added.push(token);
      out += s.slice(at, sp.a) + token;
      at = sp.b;
      made += 1;
      found.add(sp.kind);
    }
    out += s.slice(at);
    if (placeless && findIn(new View(out), kinds, data.index).some((f) => f.start < 0 && !allowed(f))) throw noPlace();
    if (kinds.has('names') && data.index?.inWord(new View(out).text)) throw noPlace();
    return writtenPlainly(out);
  };
  // A text that, with its escapes and character references written out, shows a value a detector finds or one already
  // swapped is not handed on: the value is not where it can be swapped (X660).
  const escapedProblem = () => new SwapProblem('the result holds personal data written with escapes or character references, which is not swapped');
  const writtenPlainly = (out) => {
    const plain = writtenOut(out);
    if (plain === null) return out;
    if (knownBefore?.find(lowerInPlace(plain)).length || findIn(new View(plain), kinds, data.index).some((f) => !allowed(f))) throw escapedProblem();
    return out;
  };
  // A find named by its kind and its text, small letters and no spaces; one with no place by its kind alone.
  const findKeys = (view, list) => list.map((f) => `${f.kind}\n${f.start < 0 ? '' : lowerInPlace(view.text.slice(f.start, f.end)).replace(/\s+/g, '')}`);
  // JSON held as text in a result is read as its value, as in the arguments (X649): its texts are swapped, and the text is
  // written again from the value swapped. A name given twice, an unsafe whole number, or JSON more than 4 deep is not.
  const asJson = (s, depth) => {
    const t = s.trim();
    if (!((t.startsWith('{') && t.endsWith('}')) || (t.startsWith('[') && t.endsWith(']')))) return undefined;
    let value;
    try {
      value = JSON.parse(t);
    } catch {
      return undefined;
    }
    if (depth >= 4) throw new SwapProblem('the result holds JSON held as text more than 4 deep, which is not read');
    if (repeatedName(t, true) !== null || unsafeInteger(t) !== null) throw new SwapProblem('the result holds JSON held as text that two readers would read differently, which is not swapped');
    const before = made;
    const swapped = walk(value, depth + 1);
    return made === before ? s : JSON.stringify(swapped);
  };
  const walk = (v, depth = 0) => {
    if (typeof v === 'string') {
      const inner = asJson(v, depth);
      if (inner !== undefined) {
        read(v);
        return inner;
      }
      return swapText(v);
    }
    // A number is read as JSON writes it; a value found in one cannot be swapped where it stands (X651).
    if (typeof v === 'number') {
      const t = JSON.stringify(v);
      read(t);
      if (findIn(new View(t), kinds, data.index).some((f) => !allowed(f))) throw new SwapProblem('a number in the result holds personal data, which is not swapped');
      return v;
    }
    if (Array.isArray(v)) return v.map((x) => walk(x, depth));
    if (v !== null && typeof v === 'object') {
      const out = {};
      for (const [k, x] of Object.entries(v)) {
        if (swapText(k) !== k) throw new SwapProblem('a member name of the result holds personal data, which is not swapped');
        Object.defineProperty(out, k, { value: walk(x, depth), enumerable: true, writable: true, configurable: true });
      }
      return out;
    }
    return v;
  };
  try {
    const swapped = walk(result);
    // A listed name split between two texts ("Marnie" in one, "Glasswick" in the next) has no one place (X651): the texts
    // as swapped, joined, must hold none.
    if (data.index && kinds.has('names')) {
      const joined = [];
      const again = (v) => {
        if (typeof v === 'string') joined.push(v);
        else if (Array.isArray(v)) v.forEach(again);
        else if (v !== null && typeof v === 'object') {
          // Member names are read on their own above; here they would stand between two halves of a name.
          for (const x of Object.values(v)) again(x);
        }
      };
      again(swapped);
      if (findIn(new View(joined.join(' ')), new Set(['names']), data.index).some((f) => !allowed(f))) throw new SwapProblem('a listed name is split between two texts of the result, which is not swapped');
    }
    return { result: swapped, made, kinds: data.placeholders.find.filter((k) => found.has(k)), added };
  } catch (e) {
    session.forget(added);
    if (e instanceof SwapProblem) return { problem: e.message };
    return { problem: `the result could not be swapped (${e?.message ?? String(e)})` };
  }
}

class SwapProblem extends Error {}
