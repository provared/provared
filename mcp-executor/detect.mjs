// Detectors of personal data and secrets in text, for the data rules
// (rules.mjs, "data"; DESIGN.md section 18).
//
// Every detector reads a normalised view of the text (View), never the raw
// text, so that look-alike letters, invisible characters, accents, odd
// dashes and odd spaces cannot hide a value; a second view reads O, o, I and
// l as digits where they sit among digits (ocrDigits), as text from a scan
// has them. The rules lean towards finding: a false find refuses a call, a
// missed find lets data out. They judge wording, so they can miss a value
// written in an unusual way, and can find one in ordinary text.
//
// Checks: card numbers by the Luhn check of ISO/IEC 7812 and the leading
// digits of the main card schemes; IBANs by the check of ISO 13616 (the
// remainder 1 on division by 97); NHS numbers by their modulus 11 check
// digit; National Insurance numbers by the prefix letters HMRC never issues
// (its National Insurance Manual, NIM39110). Phone numbers, postcodes, sort
// codes, account numbers, UTRs, passport and driving licence numbers and
// vehicle registrations are format rules, written loosely on purpose.
//
// Every regular expression here is written so that its work grows at most
// in proportion to the text it reads times a small bound; test/detect.test.mjs
// times each on long hostile texts.

// ---------------------------------------------------------------- the normalised view

const DASHES = new Set('‐‑‒–—―⁃−﹘﹣－');
const APOSTROPHES = new Set('`´ʹʻʼ‘’‚‛′＇');
const SLASHES = new Set('∕⁄／');
// Middle dots, and the full stops of Chinese and Japanese, which browsers and mail programs read as a dot in an address (X648).
const DOTS = new Set('·∙・。｡');
// Blank characters that Unicode counts as letters or symbols, not spaces or format characters.
const FILLERS = new Set('ᅟᅠㅤﾠ⠀');
// Letters Unicode does not decompose, written as their nearest plain form.
const SPELT_OUT = { 'ø': 'o', 'Ø': 'O', 'ł': 'l', 'Ł': 'L', 'đ': 'd', 'Đ': 'D', 'ð': 'd', 'Ð': 'D', 'ß': 'ss', 'æ': 'ae', 'Æ': 'AE', 'œ': 'oe', 'Œ': 'OE', 'þ': 'th', 'Þ': 'Th', 'ı': 'i' };
// Cyrillic and Greek letters drawn like Latin ones (the common cases of the Unicode confusables list).
const LOOK_FROM = [...'аеорсухіјѕԁһАВЕКМНОРСТХУІЈЅοαικνρυχΑΒΕΖΗΙΚΜΝΟΡΤΥΧ'];
const LOOK_TO = [...'aeopcyxijsdhABEKMHOPCTXYIJSoaikvpuxABEZHIKMNOPTYX'];
const LOOK_ALIKES = new Map(LOOK_FROM.map((c, i) => [c, LOOK_TO[i]]));

const RE_ZS = /^\p{Zs}$/u;
const RE_LINE = /^[\p{Zl}\p{Zp}\u0085]$/u;
const RE_REMOVED = /^[\p{Cf}\p{Mn}\p{Me}]$/u;
const RE_ND = /^\p{Nd}$/u;

/** The value 0 to 9 of a decimal digit of any script (Unicode keeps each script's digits 0 to 9 together). */
function digitValue(ch) {
  const cp = ch.codePointAt(0);
  let run = 0;
  while (run < 100 && RE_ND.test(String.fromCodePoint(cp - run - 1))) run += 1;
  return run % 10;
}

function one(ch) {
  if (DASHES.has(ch)) return '-';
  if (APOSTROPHES.has(ch)) return "'";
  if (SLASHES.has(ch)) return '/';
  if (DOTS.has(ch)) return '.';
  if (Object.hasOwn(SPELT_OUT, ch)) return SPELT_OUT[ch];
  const look = LOOK_ALIKES.get(ch);
  if (look !== undefined) return look;
  if (FILLERS.has(ch)) return '';
  if (RE_ZS.test(ch)) return ' ';
  if (RE_LINE.test(ch)) return '\n';
  if (RE_REMOVED.test(ch)) return '';
  if (RE_ND.test(ch)) return String(digitValue(ch));
  const decomposed = ch.normalize('NFKD');
  if (decomposed === ch) return ch;
  let out = '';
  for (const d of decomposed) out += d !== ch ? one(d) : d;
  return out;
}

const cache = new Map();
function viewChar(ch) {
  let out = cache.get(ch);
  if (out === undefined) {
    out = one(ch);
    if (cache.size < 65536) cache.set(ch, out);
  }
  return out;
}

const ASCII_ONLY = /^[\x00-\x7f]*$/;

/**
 * A normalised view of a text, with a map back to the original. In the
 * view: every kind of space is a plain space and a tab two; every dash a
 * hyphen; every apostrophe a straight one; slashes and dots drawn like "/"
 * and "." are those; compatibility forms (full-width letters, ligatures,
 * superscripts) are plain letters and digits, and digits of other scripts
 * are 0 to 9; accents and other combining marks are removed, and a few
 * letters with no decomposition spelt out (ø, ł, ß, æ); common Cyrillic and
 * Greek look-alikes are the Latin letter; invisible characters (soft
 * hyphen, zero-width characters, byte-order mark, direction marks, blank
 * fillers) are removed; a carriage return and line feed is a space and a
 * line break. span(s, e) gives the original positions of view positions s
 * to e, taking in removed characters that follow.
 */
export class View {
  constructor(original) {
    this.original = original;
    if (ASCII_ONLY.test(original) && !original.includes('\t')) {
      // Every change is one character for one, so positions are unchanged.
      let text = original;
      if (text.includes('\r')) text = text.replaceAll('\r\n', ' \n').replaceAll('\r', '\n');
      this.text = text.replace(/[\x0b\x0c`]/g, (c) => (c === '`' ? "'" : ' '));
      this.starts = null;
      return;
    }
    const parts = [];
    const starts = [];
    const n = original.length;
    for (let i = 0; i < n; ) {
      const cp = original.codePointAt(i);
      const ch = String.fromCodePoint(cp);
      let out;
      if (ch === '\r') out = original[i + 1] === '\n' ? ' ' : '\n';
      else if (cp < 0x80) out = ch === '\t' ? '  ' : ch === '\x0b' || ch === '\x0c' ? ' ' : ch === '`' ? "'" : ch;
      else out = viewChar(ch);
      if (out) {
        parts.push(out);
        for (let k = 0; k < out.length; k += 1) starts.push(i);
      }
      i += ch.length;
    }
    this.text = parts.join('');
    this.starts = starts;
  }

  /** The original [start, end) of the view range s..e (e > s). */
  span(s, e) {
    if (this.starts === null) return [s, e];
    const start = this.starts[s];
    const last = this.starts[e - 1];
    let end = last + (this.original.codePointAt(last) > 0xffff ? 2 : 1);
    while (end < this.original.length) {
      const cp = this.original.codePointAt(end);
      if (cp < 0x80 || viewChar(String.fromCodePoint(cp)) !== '') break;
      end += cp > 0xffff ? 2 : 1;
    }
    return [start, end];
  }
}

/** The view text alone. */
export function normalise(text) {
  return new View(text).text;
}

const OCR_DIGIT = { O: '0', o: '0', I: '1', l: '1' };

function ocrRun(run) {
  if (![...run].some((c) => Object.hasOwn(OCR_DIGIT, c)) || !/\d/.test(run)) return run;
  const chars = [...run];
  // The lookbehind changes no result (a part with no digit has no suffix with one) and keeps the work linear.
  for (const d of run.matchAll(/(?<![0-9OoIl])[0-9OoIl]*[0-9][0-9OoIl]*/g)) {
    const s = d.index;
    const part = d[0];
    const e = s + part.length;
    const first = part.search(/\d/);
    let last = 0;
    for (let i = 0; i < part.length; i += 1) if (part[i] >= '0' && part[i] <= '9') last = i;
    // Between digits always; at the edge of the run all of them; else only the one touching a digit.
    const lo = s === 0 ? 0 : Math.max(0, first - 1);
    const hi = e === run.length ? part.length : Math.min(part.length, last + 2);
    for (let i = lo; i < hi; i += 1) chars[s + i] = OCR_DIGIT[part[i]] ?? part[i];
  }
  return chars.join('');
}

/**
 * A second view for the pattern rules: O, o, I and l read as 0 or 1 where
 * they sit among digits in a run of letters and digits ("2O13", "O1632
 * 96O233"). Every character stays one character, so positions agree with
 * the view. Searched as well as the view, never instead of it.
 */
export function ocrDigits(viewText) {
  return viewText.replace(/[A-Za-z0-9]+/g, ocrRun);
}

// ---------------------------------------------------------------- helpers

const LETTER = /\p{L}/u;
const ALNUM = /[\p{L}\p{N}]/u;
const isDigit = (c) => c >= '0' && c <= '9';
const isAlpha = (c) => c !== undefined && c !== '' && LETTER.test(c);
const isAlnum = (c) => c !== undefined && c !== '' && ALNUM.test(c);
const isSpace = (c) => c !== undefined && /^\s$/u.test(c);
const isUpperChar = (c) => c !== c.toLowerCase() && c === c.toUpperCase();
const isLowerChar = (c) => c !== c.toUpperCase() && c === c.toLowerCase();

/**
 * The text in small letters, each character on its own and in its place: a
 * character whose small letter is longer or shorter ("İ") is left as it is,
 * and a small letter with a second form is written as the one its capital
 * lowers to ("ς" as "σ", "ſ" as "s"). No character is lowered by what stands
 * beside it, as "Σ" is by the whole text's lowering. Listed names and the
 * texts searched for them, and the values of placeholders and the messages
 * searched for them, are lowered so, and so compare alike (X657, X663).
 */
export function lowerInPlace(s) {
  if (!NOT_ASCII.test(s)) return s.toLowerCase();
  let out = '';
  for (const c of s) out += c.charCodeAt(0) < 128 ? c.toLowerCase() : lowerOne(c);
  return out;
}

const NOT_ASCII = /[^\0-\x7f]/;
const LOWERED = new Map();

/** One character lowered on its own (see lowerInPlace); kept for the first 65,536 characters asked for. */
function lowerOne(c) {
  let f = LOWERED.get(c);
  if (f !== undefined) return f;
  const l = c.toLowerCase();
  if (l.length !== c.length) f = c;
  else {
    const u = l.toUpperCase();
    const again = u.length === l.length ? u.toLowerCase() : l;
    f = again.length === l.length ? again : l;
  }
  if (LOWERED.size < 65536) LOWERED.set(c, f);
  return f;
}
/** As Python's str.isupper: at least one cased character, and none in small letters. */
function isUpper(s) {
  let cased = false;
  for (const c of s) {
    if (isLowerChar(c)) return false;
    if (isUpperChar(c)) cased = true;
  }
  return cased;
}
const digitsOf = (s) => s.replace(/[^0-9]/g, '');
const escapeRe = (s) => s.replace(/[\^$\\.*+?()[\]{}|/]/g, '\\$&');

/** A regular expression's first find at or after pos, reading the text only up to endpos (as Python's search with pos and endpos). */
function searchIn(re, text, pos, endpos = text.length) {
  const t = endpos < text.length ? text.slice(0, Math.max(pos, endpos)) : text;
  re.lastIndex = pos;
  const m = re.exec(t);
  // Put back: matchAll and test on the same expression start from its lastIndex.
  re.lastIndex = 0;
  return m;
}
/** A sticky regular expression's match exactly at pos. */
function matchAt(re, text, pos, endpos = text.length) {
  return searchIn(re, text, pos, endpos);
}
// eslint-disable-next-line security/detect-non-literal-regexp -- every caller is in this module and passes a pattern written here from fixed text and fixed tables (the constants below); none comes from input.
const sticky = (source, flags = '') => new RegExp(source, `${flags}y`);
// eslint-disable-next-line security/detect-non-literal-regexp -- every caller is in this module and passes a pattern written here from fixed text and fixed tables (the constants below); none comes from input.
const globalRe = (source, flags = '') => new RegExp(source, `${flags}g`);
// eslint-disable-next-line security/detect-non-literal-regexp -- every caller is in this module and passes a pattern written here from fixed text and fixed tables (the constants below); none comes from input.
const full = (source, flags = '') => new RegExp(`^(?:${source})$`, flags);

function lineEnd(text, pos) {
  const e = text.indexOf('\n', pos);
  return e === -1 ? text.length : e;
}

/** The last line feed at or before "from" and not before "lo", or -1. */
function newlineBack(text, from, lo) {
  for (let i = from; i >= lo; i -= 1) if (text.charCodeAt(i) === 10) return i;
  return -1;
}

/** A context word on the line of the find, or on the line above, within width characters before it. */
function contextBefore(text, start, words, width = 80) {
  const lo = Math.max(0, start - width);
  let ws = lo;
  // Line feeds are looked for within the window only: a search back to the start of the text, for each find, took time in
  // the square of a text with no line feed (X647).
  const nl = newlineBack(text, start - 1, lo);
  if (nl >= lo) ws = Math.max(lo, newlineBack(text, nl - 1, lo) + 1);
  const window = text.slice(ws, start).toLowerCase();
  return words.some((w) => w.test(window));
}

function contextAround(text, start, end, words, width = 48) {
  const window = text.slice(Math.max(0, start - width), Math.min(text.length, end + width)).toLowerCase();
  return words.some((w) => w.test(window));
}

function plausibleDate(d, m, y) {
  if (!(m >= 1 && m <= 12 && d >= 1 && d <= 31)) return false;
  const year = y + (y < 100 ? 2000 : 0);
  const dt = new Date(Date.UTC(year, m - 1, d));
  return dt.getUTCFullYear() === year && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
}

// ---------------------------------------------------------------- checks

export function luhnOk(digits) {
  let total = 0;
  for (let i = 0; i < digits.length; i += 1) {
    let d = digits.charCodeAt(digits.length - 1 - i) - 48;
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    total += d;
  }
  return total % 10 === 0;
}

/** The leading digits and length of a main card scheme. */
export function cardPrefixOk(digits) {
  const n = digits.length;
  const two = Number(digits.slice(0, 2));
  const three = Number(digits.slice(0, 3));
  const four = Number(digits.slice(0, 4));
  if (digits[0] === '4') return n === 13 || n === 16 || n === 19;
  if ((two >= 51 && two <= 55) || (four >= 2221 && four <= 2720)) return n === 16;
  if (two === 34 || two === 37) return n === 15;
  if (two === 50 || (two >= 56 && two <= 69)) return n >= 12 && n <= 19;
  if (four >= 3528 && four <= 3589) return n >= 16 && n <= 19;
  if (two === 36 || two === 38 || two === 39 || (three >= 300 && three <= 305)) return n >= 14 && n <= 19;
  return false;
}

export function ibanOk(iban) {
  if (!/^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/.test(iban)) return false;
  const moved = iban.slice(4) + iban.slice(0, 4);
  let r = 0;
  for (const c of moved) {
    const v = parseInt(c, 36).toString();
    for (const d of v) r = (r * 10 + (d.charCodeAt(0) - 48)) % 97;
  }
  return r === 1;
}

export function nhsOk(digits) {
  if (digits.length !== 10) return false;
  let total = 0;
  for (let i = 0; i < 9; i += 1) total += Number(digits[i]) * (10 - i);
  let check = 11 - (total % 11);
  if (check === 11) check = 0;
  return check !== 10 && check === Number(digits[9]);
}

const NINO_BAD_LETTERS = new Set('DFIQUV');
const NINO_BAD_PREFIXES = new Set(['BG', 'GB', 'KN', 'NK', 'NT', 'TN', 'ZZ']);
export function ninoPrefixOk(prefix) {
  const [a, b] = prefix;
  if (NINO_BAD_LETTERS.has(a) || NINO_BAD_LETTERS.has(b) || b === 'O') return false;
  return !NINO_BAD_PREFIXES.has(prefix);
}

function isTaxYear(s) {
  const m = /^((?:19|20)\d{2})[-/](\d{2}|\d{4})$/.exec(s);
  if (!m) return false;
  const first = Number(m[1]);
  return m[2].length === 2 ? Number(m[2]) === (first + 1) % 100 : Number(m[2]) === first + 1;
}

function compactDate(digits) {
  for (const [y, mth, d] of [[digits.slice(0, 4), digits.slice(4, 6), digits.slice(6)], [digits.slice(4), digits.slice(2, 4), digits.slice(0, 2)]]) {
    if ((y.startsWith('19') || y.startsWith('20')) && plausibleDate(Number(d), Number(mth), Number(y))) return true;
  }
  return false;
}

// ---------------------------------------------------------------- the patterns

const G = '(?:[ ]{1,3}|[ ]?-[ ]?)'; // between groups of digits: spaces or a hyphen
// Around a run of digits: not part of a longer number, an amount or the decimal part of one.
const NB = '(?<![\\d£$€])(?<!\\d\\.)';
const NA = '(?!\\d|\\.\\d)';
const W = '[\\p{L}\\p{N}_]'; // a word character, in any script

const DATE_CONTEXT = [/\bdate\b/];
const EMAIL = globalRe(`(?<![\\p{L}\\p{N}_.%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)+(?![\\p{L}\\p{N}_-])`, 'u');
const GB_IBAN_SHAPE = /^GB\d{2}[A-Z]{4}\d{14}$/;
const IBAN = globalRe(`(?<![A-Za-z0-9])[A-Za-z]{2}[0-9]{2}(?:${G}?[A-Za-z0-9]{4}){2,7}(?:${G}?[A-Za-z0-9]{1,3})?(?![A-Za-z0-9])`);
// Card-like runs: 13 to 19 digits, unbroken or in the groupings printed on cards (4-4-4-1..7, or 4-6-5).
// Between the groups of a card number: up to 8 spaces (a tab is two in the view), or a hyphen (X648).
const GC = '(?:[ ]{1,8}|[ ]?-[ ]?)';
const LONG_DIGITS = globalRe(`${NB}(?:\\d{13,19}|\\d{4}(?:${GC}\\d{4}){2}${GC}\\d{1,7}|\\d{4}${GC}\\d{6}${GC}\\d{5})${NA}`);
// Groups joined by full stops, slashes, underscores or commas, the same one throughout (X648).
const CARD_JOINED = globalRe('(?<![\\d£$€./_,])\\d{4}([./_,])\\d{4}\\1\\d{4}\\1\\d{1,7}(?!\\d|[./_,]\\d)');
const GN = '(?:[ ]{1,3}|[ ]?-[ ]?|[ ]{0,3}\\n[ ]{0,3})';
const CARD_BROKEN = globalRe(`${NB}\\d{4}(?:${GN}\\d{4}){2}${GN}\\d{1,7}${NA}`);
const CARD_CONTEXT = [/\bcard\b/];
const NINO = globalRe(`(?<![A-Za-z0-9])([A-Za-z]{2})${G}?(\\d{2})${G}?(\\d{2})${G}?(\\d{2})(?:${G}?([A-Da-d]))?(?![A-Za-z0-9])`);
const NINO_CONTEXT = [/national insurance/, /\bni\b/, /\bnino\b/, /\bn\.i\./];
const TRN = globalRe(`(?<![A-Za-z0-9])(\\d{2})${G}?([A-Za-z]\\d)${G}?(\\d{2})${G}?(\\d{2})(?![A-Za-z0-9])`);
const LICENCE = globalRe('(?<![A-Za-z0-9])[A-Za-z9]{5}[ ]?\\d{6}[ ]?[A-Za-z9]{2}\\d[ ]?[A-Za-z]{2}(?:[ ]{0,2}\\d{2})?(?![A-Za-z0-9])');
const PHONE = globalRe(`(?<![\\p{L}\\p{N}_+])(?:(?:\\(?\\+44\\)?|\\(?0044\\)?)[ -]?(?:\\(0\\)[ -]?)?|\\(?0)(?:\\d(?:[ \\-()]{0,2}|\\.)){8,10}\\d${NA}`, 'u');
const SORTCODE_SEP = globalRe('(?<![\\d\\-./])(\\d{2})( ?- ?|[ ]{1,2}|\\.|/)(\\d{2})\\2(\\d{2})(?![\\d\\-#]|\\.[\\d#]|/(?!\\d{8}(?!\\d)|#)\\d)');
const SORTCODE_PLAIN = globalRe(`${NB}\\d{6}${NA}`);
const SORTCODE_CONTEXT = [/sort\s*code/, /\bsort\b/, /\bs\/c\b/];
const SORT_AND_ACCOUNT = globalRe(`${NB}(?<!-)(\\d{6})[ ]{1,4}(\\d{8})${NA}`);
const EIGHT_DIGITS = globalRe(`${NB}(?<!-)\\d{8}${NA}`);
const EIGHT_GROUPED = globalRe(`${NB}(?<!-)\\d{4}${G}\\d{4}${NA}`);
const ACCOUNT_CONTEXT = [/account/, /\ba\/c\b/, /\bacc\b/, /\bacct\b/, /sort\s*code/];
const TEN_DIGITS = globalRe(`${NB}(?:\\d{5}${G}?\\d{5}|\\d{3}${G}\\d{3}${G}\\d{4})[Kk]?${NA}`);
const UTR_CONTEXT = [/\butr\b/, /unique taxpayer/, /tax reference/, /self[ -]assessment/, /\bsa\b/];
const NHS_CONTEXT = [/\bnhs\b/, /health service/];
const NHS_NUMBER = globalRe(`${NB}\\d{3}${G}?\\d{3}${G}?\\d{4}${NA}`);
const PASSPORT = globalRe('(?<![A-Za-z0-9])[A-Za-z]{0,2}\\d{6,9}(?![A-Za-z0-9])');
const PASSPORT_CONTEXT = [/passport/];
// The two halves may be split over two lines. Written "[ ]*(?:\n[ ]*)?" so that a long run of spaces is read once.
const POSTCODE = globalRe('(?<![A-Za-z0-9])(?:[A-Za-z]{1,2}\\d[A-Za-z\\d]?[ ]*(?:\\n[ ]*)?\\d[A-Za-z]{2}|GIR[ ]?0AA)(?![A-Za-z0-9])');
// Postcode areas, used only to tell "A4 1st" or "Q3 2nd" (paper sizes, quarters, ordinals) from a postcode.
const POSTCODE_AREAS = new Set(('AB AL B BA BB BD BF BH BL BN BR BS BT BX CA CB CF CH CM CO CR CT CV CW DA DD DE DG DH DL DN DT DY '
  + 'E EC EH EN EX FK FY G GL GU GY HA HD HG HP HR HS HU HX IG IM IP IV JE KA KT KW KY L LA LD LE LL LN '
  + 'LS LU M ME MK ML N NE NG NN NP NR NW OL OX PA PE PH PL PO PR RG RH RM S SA SE SG SK SL SM SN SO SP '
  + 'SR SS ST SW SY TA TD TF TN TQ TR TS TW UB W WA WC WD WF WN WR WS WV YO ZE').split(' '));
const VEHICLE_SOURCE = '(?<![A-Za-z0-9])[A-Z]{2}\\d{2}[ ]?[A-Z]{3}(?![A-Za-z0-9])';
const VEHICLE_CURRENT = globalRe(VEHICLE_SOURCE);
const VEHICLE_ANY_CASE = globalRe(VEHICLE_SOURCE, 'i');
const VEHICLE_OLD = globalRe('(?<![A-Za-z0-9])(?:[A-Z]\\d{1,3}[ ]?[A-Z]{3}|[A-Z]{3}[ ]?\\d{1,3}[ ]?[A-Z])(?![A-Za-z0-9])');
const VEHICLE_CONTEXT = [/registration/, /\breg\b/, /\breg\./, /\bvrm\b/, /number plate/, /vehicle/];
const LONG_RUN = globalRe(`${NB}\\d{9,}${NA}`);

// Dates of birth. A label: "Date of birth", "DOB", "D.O.B.", "Birth date", "Birthday", "Born".
// Between the words of a label: written "[ _-]*(?:\n[ _-]*)?" so that a long run of spaces is read once.
const LS = '[ _-]*(?:\\n[ _-]*)?';
const WORD_START = '(?:(?<!\\p{L})|(?-i:(?<=[a-z])(?=[A-Z])))';
const DOB_LABEL_SOURCE = `${WORD_START}dates?${LS}of${LS}birth`
  + '|(?<![\\p{L}\\p{N}])dobs?(?![\\p{L}\\p{N}])'
  + '|\\bd[ ./\\\\]{1,2}o[ ./\\\\]{1,2}b\\b'
  + `|${WORD_START}birth${LS}(?:dates?|dt)\\b`
  + '|\\bbirth(?:days?)?\\b(?!(?-i:[ \\t]+[a-z]))'
  + "|\\bb['-]?days?\\b(?!(?-i:[ \\t]+[a-z]))";
const DOB_LABEL = globalRe(DOB_LABEL_SOURCE, 'iu');
// "born on or after 6 April 2017" states a rule, not someone's birthday.
const DOB_BORN = globalRe('\\bborn\\b(?!\\s+(?:on\\s+or\\s+|in\\s+or\\s+)?(?:before|after|between|since|from)\\b)', 'iu');
const DOB_CHAIN = full('[ ]*(?:(?:,|;|/|&|\\band\\b|\\bor\\b)[ ]*)*', 'i');
const MONTHS = '(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)';
const ORD = '(?:st|nd|rd|th)?';
const DATE_SOURCE = '(?<![\\d])(?:'
  + '\\d{1,2}[ ]?[/.\\-][ ]?\\d{1,2}[ ]?[/.\\-][ ]?(?:\\d{4}|\\d{2})'
  + '|\\d{1,2} \\d{1,2} \\d{4}'
  + '|\\d{4}[ ]?[-/.][ ]?\\d{1,2}[ ]?[-/.][ ]?\\d{1,2}'
  + `|\\d{1,2}[-/. ]?${MONTHS}\\.?[-/. ]?(?:\\d{4}|'?\\d{2})`
  + `|(?:the\\s+)?\\d{1,2}${ORD}\\s+(?:of\\s+)?${MONTHS}\\.?,?\\s+\\d{4}`
  + `|\\b${MONTHS}\\.?\\s+(?:the\\s+)?\\d{1,2}${ORD},?\\s+\\d{4}`
  + `|\\b${MONTHS}\\.?,?\\s+\\d{4}`
  + ')(?![\\d])';
const DATE = globalRe(DATE_SOURCE, 'iu');
const DATE_FULL = full(DATE_SOURCE, 'iu');
const DOB_WINDOW = 200;
const SENTENCE_BREAK = globalRe('(?<!\\b[A-Z])' + ['mr', 'mrs', 'ms', 'mx', 'dr', 'st', 'prof', 'rev', 'no', 'miss'].map((t) => `(?<!\\b(?i:${t}))`).join('') + '[.!?][ ]+(?=[A-Z])', 'u');
const RULE_LINE = full('[ \\-=_+|:.]*');
const REST_OF_LINE_EMPTY = sticky('[ ,;.]*(?:\\n|$)');
const NAME_WORD = globalRe("(?<!\\p{L})[A-Z]\\p{L}*(?:['-]\\p{L}+)*\\.?(?!\\p{L})", 'u');
// Capitalised words that start another kind of date ("Policy Start: 01/04/2020"), not names.
const NOT_NAMES = new Set(('date dated start started end ended joined issued issue expiry expires expired renewal renewed from to until '
  + 'since on due paid payment policy cover valid effective signed received updated changed created registered '
  + 'moved commenced appointed married retired employed left last next first the and or of for at by in '
  + 'today tomorrow yesterday').split(' '));
const LIST_PUNCTUATION = full('(?:[ ,;:&/()\\-\\n]|\\band\\b|\\bor\\b)*');

// A reference label: a word that names a reference, then "number", "ref" and the like, or a word that is a label on its own.
const REF_WORDS = 'our|your|customer|policy|membership|member|claim|case|contract|payroll|employee|works|roll|'
  + 'meter(?:\\s+serial)?|account|agreement|loan|mortgage|tenancy|application|order|booking|'
  + 'paye|employer|invoice|reference|tax|unique|client|patient|pension|scheme|plan|certificate';
const REF_LABEL = globalRe(
  `\\b(?:(?:${REF_WORDS})\\s*(?:reference|ref|number|no|num|id)\\b\\.?|reference\\b|ref\\b\\.?|mpan\\b|mprn\\b|quot(?:e|ing)\\b`
  + '|(?:policy|claim|case|account|loan|mortgage|agreement|booking|order|membership|tenancy|application|invoice|'
  + 'customer|member|contract|payroll|employee|client|patient|pension|plan)(?=\\s*[:#]))'
  + '[ ]*(?:[:#]|no\\.?|number)?[ ]*:?[ ]*(?:is[ ]+)?',
  'i',
);
const REF_RUN = sticky('[A-Za-z0-9][A-Za-z0-9/\\-]*');
const REF_MORE = sticky('([ ]{1,2})([A-Za-z0-9/\\-]+)');

function lineStarts(text) {
  const starts = [0];
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  return starts;
}
/** The index of the first item of a sorted list that is at least x. */
function bisectLeft(list, x) {
  let lo = 0;
  let hi = list.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (list[mid] < x) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** At most three capitalised words that may be names, and list punctuation: "Orla ", "; Caspian - ". */
function namesOnly(segment, maxWords = 3) {
  if (segment.length > 60 || segment.split('\n').length - 1 > 1 || /[\d#]/.test(segment)) return false;
  const words = [...segment.matchAll(NAME_WORD)].map((m) => m[0]);
  if (words.length > maxWords || words.some((w) => NOT_NAMES.has(w.replace(/\.+$/, '').toLowerCase()))) return false;
  return LIST_PUNCTUATION.test(segment.replace(NAME_WORD, ' '));
}

function compactDateHere(text, start, end, heads) {
  if (!compactDate(digitsOf(text.slice(start, end)))) return false;
  if (contextBefore(text, start, DATE_CONTEXT, 24)) return true;
  const cell = start === 0 || '\n,;|"'.includes(text[start - 1]) || text.slice(Math.max(0, start - 2), start) === '  ';
  return cell && heads.near(start);
}

class DateHeads {
  constructor(text) {
    this.text = text;
    this.pos = null;
  }
  near(start, width = 2000) {
    if (this.pos === null) this.pos = [...this.text.matchAll(/\bdate\b/gi)].map((m) => m.index);
    const i = bisectLeft(this.pos, start);
    return i > 0 && start - this.pos[i - 1] <= width;
  }
}

/**
 * Every date that is a date of birth, as [start, end): a label before it in
 * the same sentence (within 200 characters on its line), "born" before it,
 * a label just after it on its line, the next date in a list of dates of
 * birth, or a label on one of the three lines above with only names (or
 * nothing) before the date on its line. Dates in the column of a table
 * headed "Date of birth" are found only where the heading is on a line just
 * above (see DESIGN.md, 18.5).
 */
export function dobDates(text) {
  let dates = [...text.matchAll(DATE)].map((m) => [m.index, m.index + m[0].length]);
  const compact = [...text.matchAll(EIGHT_DIGITS)].filter((m) => compactDate(m[0])).map((m) => [m.index, m.index + m[0].length]);
  if (compact.length) {
    const seen = new Set(dates.map((d) => d.join(',')));
    dates = [...dates, ...compact.filter((d) => !seen.has(d.join(',')))].sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  }
  if (!dates.length) return [];
  const starts = lineStarts(text);
  const lineOf = (pos) => bisectLeft(starts, pos + 1) - 1;
  const endOf = (i) => (i + 1 < starts.length ? starts[i + 1] - 1 : text.length);
  const labelEnds = [...text.matchAll(DOB_LABEL)].map((m) => m.index + m[0].length);
  const labelLines = [...new Set(labelEnds.map((le) => lineOf(le - 1)))].sort((a, b) => a - b);
  const out = [];
  let prevEnd = 0;
  let lastDob = null;
  for (const [s, e] of dates) {
    const li = lineOf(s);
    let ws = Math.max(starts[li], prevEnd, s - DOB_WINDOW);
    // A new sentence ends the search for a label.
    for (let b = searchIn(SENTENCE_BREAK, text, ws, s); b && b.index < s; b = searchIn(SENTENCE_BREAK, text, b.index + b[0].length, s)) ws = b.index + b[0].length;
    const k = bisectLeft(labelEnds, s + 1) - 1;
    let found = (k >= 0 && labelEnds[k] > ws) || searchIn(DOB_BORN, text, ws, s) !== null;
    if (!found && lastDob !== null) {
      const between = s - lastDob <= 80 ? text.slice(lastDob, s) : '\n\n';
      found = DOB_CHAIN.test(between) || (/^[ ,;]*\n[ ]*$/.test(between) && matchAt(REST_OF_LINE_EMPTY, text, e) !== null) || namesOnly(between);
    }
    if (!found) {
      const le = lineOf(e);
      found = searchIn(DOB_LABEL, text, e, Math.min(endOf(le), e + 32)) !== null;
    }
    if (!found && labelLines.length) {
      // "Date of birth:" with the date (perhaps after a name) on the next line, or after a blank line or a rule.
      const kk = bisectLeft(labelLines, li) - 1;
      // Only a label up to three lines above counts, so only those lines are read: reading back to any label above took
      // time in the square of the text (X647).
      if (kk >= 0 && li - labelLines[kk] <= 3) {
        const hl = labelLines[kk];
        const rowStart = starts[li];
        let blankBetween = true;
        for (let j = hl + 1; j < li && blankBetween; j += 1) blankBetween = RULE_LINE.test(text.slice(starts[j], endOf(j)));
        found = li - hl <= 3 && s - rowStart <= 60 && blankBetween && namesOnly(text.slice(rowStart, s));
      }
    }
    if (found) {
      out.push([s, e]);
      lastDob = e;
    } else lastDob = null;
    prevEnd = e;
  }
  return out;
}

/** Spans of full payment card numbers: the Luhn check and a card scheme's leading digits. */
export function cardNumbers(text) {
  const out = [];
  for (const rx of [LONG_DIGITS, CARD_JOINED, CARD_BROKEN]) {
    for (const m of text.matchAll(rx)) {
      if (rx === CARD_BROKEN && (!m[0].includes('\n') || !contextBefore(text, m.index, CARD_CONTEXT, 60))) continue;
      const digits = digitsOf(m[0]);
      if (digits.length >= 13 && digits.length <= 19 && luhnOk(digits) && cardPrefixOk(digits)) out.push({ start: m.index, end: m.index + m[0].length, value: digits });
    }
  }
  return out;
}

/** The longest valid IBAN at the start of a match (trailing groups that fail the check dropped), or a UK IBAN's exact layout. */
function ibanAt(m) {
  const raw = m[0];
  const ends = [];
  for (let i = 0; i < raw.length; i += 1) if (isAlnum(raw[i]) && (i + 1 === raw.length || !isAlnum(raw[i + 1]))) ends.push(i + 1);
  for (const e of [...ends].reverse()) {
    const compact = raw.slice(0, e).replace(/[^A-Za-z0-9]/g, '').toUpperCase();
    if (compact.length >= 15 && compact.length <= 34 && ibanOk(compact)) return { start: m.index, end: m.index + e, value: compact };
  }
  for (const e of [...ends].reverse()) {
    const compact = raw.slice(0, e).replace(/[^A-Za-z0-9]/g, '').toUpperCase();
    if (GB_IBAN_SHAPE.test(compact)) return { start: m.index, end: m.index + e, value: compact };
  }
  return null;
}

/** The reference after a label, without trailing groups that are dates or tax years (read by hand, so that the work is linear). */
function refValue(text, pos) {
  const first = matchAt(REF_RUN, text, pos);
  if (!first || first[0].length > 40) return null;
  const groups = [[pos, pos + first[0].length]];
  let end = groups[0][1];
  for (let i = 0; i < 5; i += 1) {
    const more = matchAt(REF_MORE, text, end);
    if (!more || !/\d/.test(more[2])) break;
    const s = end + more[1].length;
    groups.push([s, s + more[2].length]);
    end = s + more[2].length;
  }
  let gs = groups;
  const firstWord = text.slice(gs[0][0], gs[0][1]);
  // An ordinary word first ("Reference: Chapter 12") is left out; a code in capitals is part of the reference.
  if (/^\p{L}+$/u.test(firstWord) && !isUpper(firstWord)) gs = gs.slice(1);
  let last = null;
  for (const [s, e] of gs) {
    const w = text.slice(s, e);
    if (DATE_FULL.test(w) || isTaxYear(w)) break;
    if (/^\d+$/.test(w) && /^[.,]\d/.test(text.slice(e, e + 2))) break;
    last = e;
  }
  if (last === null) return null;
  const start = gs[0][0];
  const value = text.slice(start, last);
  if ((value.match(/\d/g)?.length ?? 0) < 2 || value.replaceAll(' ', '').length < 4) return null;
  if (/^(?:19|20)\d{2}$/.test(value)) return null;
  return { start, end: last, value: value.replaceAll(' ', '').toUpperCase() };
}

/**
 * Every pattern find in a view text: {kind, start, end, value}, where kind
 * is the detector's name and value the find in one form (digits alone, or
 * capitals with no spaces), for the allow list. Finds may overlap.
 */
export function patternFinds(text, kinds) {
  const out = [];
  const on = (k) => kinds.has(k);
  const add = (kind, start, end, value) => out.push({ kind, start, end, value });
  if (on('email')) for (const m of text.matchAll(EMAIL)) add('email', m.index, m.index + m[0].length, m[0].toLowerCase());
  if (on('iban')) {
    for (const m of text.matchAll(IBAN)) {
      const d = ibanAt(m);
      if (d) add('iban', d.start, d.end, d.value);
    }
  }
  if (on('card')) for (const c of cardNumbers(text)) add('card', c.start, c.end, c.value);
  if (on('reference')) {
    for (const m of text.matchAll(LONG_DIGITS)) {
      const digits = digitsOf(m[0]);
      if (digits.length >= 13 && digits.length <= 19 && !(luhnOk(digits) && cardPrefixOk(digits))) add('reference', m.index, m.index + m[0].length, digits);
    }
  }
  if (on('driving-licence')) for (const m of text.matchAll(LICENCE)) add('driving-licence', m.index, m.index + m[0].length, m[0].replaceAll(' ', '').toUpperCase());
  if (on('uk-ni')) {
    for (const m of text.matchAll(NINO)) {
      const prefix = m[1].toUpperCase();
      let context = null;
      if (!ninoPrefixOk(prefix)) {
        // A prefix never issued may still be a number mistyped or invented: found all the same in capitals with its final letter, or after a label.
        context = contextBefore(text, m.index, NINO_CONTEXT);
        if (!(context || (m[5] !== undefined && isUpper(m[1]) && isUpper(m[5])))) continue;
      }
      if (m[5] === undefined && !(context || contextBefore(text, m.index, NINO_CONTEXT))) continue;
      add('uk-ni', m.index, m.index + m[0].length, prefix + m[2] + m[3] + m[4]);
    }
    // A temporary reference number, "11 a1 11 11".
    for (const m of text.matchAll(TRN)) add('uk-ni', m.index, m.index + m[0].length, (m[1] + m[2] + m[3] + m[4]).toUpperCase());
  }
  if (on('uk-phone')) {
    for (const m of text.matchAll(PHONE)) {
      let digits = digitsOf(m[0]);
      if (digits.startsWith('0044')) digits = `0${digits.slice(4)}`;
      else if (digits.startsWith('44')) digits = `0${digits.slice(2)}`;
      if (digits.startsWith('00')) digits = digits.slice(1);
      if (digits.length >= 10 && digits.length <= 11 && digits.startsWith('0')) add('uk-phone', m.index, m.index + m[0].length, digits);
    }
  }
  if (on('nhs')) {
    for (const m of text.matchAll(NHS_NUMBER)) {
      const digits = digitsOf(m[0]);
      if (nhsOk(digits) && contextBefore(text, m.index, NHS_CONTEXT)) add('nhs', m.index, m.index + m[0].length, digits);
    }
  }
  if (on('passport')) {
    for (const m of text.matchAll(PASSPORT)) {
      if ((m[0].match(/\d/g)?.length ?? 0) >= 6 && contextBefore(text, m.index, PASSPORT_CONTEXT)) add('passport', m.index, m.index + m[0].length, m[0].toUpperCase());
    }
  }
  if (on('uk-utr') || on('reference')) {
    for (const m of text.matchAll(TEN_DIGITS)) {
      const digits = digitsOf(m[0]);
      if (digits.startsWith('0')) continue; // a phone number: the phone rule decides
      const kind = contextBefore(text, m.index, UTR_CONTEXT) ? 'uk-utr' : 'reference';
      if (on(kind)) add(kind, m.index, m.index + m[0].length, digits);
    }
  }
  if (on('uk-sort-code-account')) {
    for (const m of text.matchAll(SORTCODE_SEP)) {
      const context = contextAround(text, m.index, m.index + m[0].length, SORTCODE_CONTEXT) || searchIn(EIGHT_DIGITS, text, m.index + m[0].length, Math.min(text.length, m.index + m[0].length + 24)) !== null;
      const dateLike = plausibleDate(Number(m[1]), Number(m[3]), Number(m[4]));
      // Hyphens are how sort codes are printed; pairs of digits with spaces or full stops need a label or an account number beside them.
      if (context || (m[2].includes('-') && !dateLike)) add('uk-sort-code-account', m.index, m.index + m[0].length, m[1] + m[3] + m[4]);
    }
    for (const m of text.matchAll(SORTCODE_PLAIN)) if (contextBefore(text, m.index, SORTCODE_CONTEXT)) add('uk-sort-code-account', m.index, m.index + m[0].length, m[0]);
    for (const m of text.matchAll(SORT_AND_ACCOUNT)) {
      add('uk-sort-code-account', m.index, m.index + m[1].length, m[1]);
      const at = m.index + m[0].length - m[2].length;
      add('uk-sort-code-account', at, at + m[2].length, m[2]);
    }
    for (const m of text.matchAll(EIGHT_GROUPED)) if (contextBefore(text, m.index, ACCOUNT_CONTEXT, 40)) add('uk-sort-code-account', m.index, m.index + m[0].length, digitsOf(m[0]));
  }
  if (on('uk-sort-code-account') || on('reference')) {
    const heads = new DateHeads(text);
    for (const m of text.matchAll(EIGHT_DIGITS)) {
      const account = contextAround(text, m.index, m.index + m[0].length, ACCOUNT_CONTEXT, 40);
      if (!account && compactDateHere(text, m.index, m.index + m[0].length, heads)) continue; // "Date: 20261101"
      const kind = account ? 'uk-sort-code-account' : 'reference';
      if (on(kind)) add(kind, m.index, m.index + m[0].length, m[0]);
    }
  }
  if (on('uk-postcode')) {
    for (const m of text.matchAll(POSTCODE)) {
      const compact = m[0].replace(/\s/g, '').toUpperCase();
      if (compact.length < 5 || compact.length > 7) continue;
      const area = /^[A-Z]+/.exec(compact)[0];
      if (/^\d(?:ST|ND|RD|TH)$/.test(compact.slice(-3)) && (!POSTCODE_AREAS.has(area) || /\d(?:st|nd|rd|th)$/.test(m[0]))) continue; // "A4 1st", "Q3 2nd"
      if (!isUpper(m[0]) && /[CIKMOV]/.test(compact.slice(-2))) continue; // "J4 3pm": the second half never uses C, I, K, M, O or V
      add('uk-postcode', m.index, m.index + m[0].length, compact);
    }
  }
  if (on('vehicle-registration')) {
    for (const m of text.matchAll(VEHICLE_CURRENT)) add('vehicle-registration', m.index, m.index + m[0].length, m[0].replaceAll(' ', ''));
    for (const m of text.matchAll(VEHICLE_ANY_CASE)) {
      if (!isUpper(m[0]) && contextBefore(text, m.index, VEHICLE_CONTEXT)) add('vehicle-registration', m.index, m.index + m[0].length, m[0].replaceAll(' ', '').toUpperCase());
    }
    for (const m of text.matchAll(VEHICLE_OLD)) if (contextBefore(text, m.index, VEHICLE_CONTEXT)) add('vehicle-registration', m.index, m.index + m[0].length, m[0].replaceAll(' ', ''));
  }
  if (on('date-of-birth')) for (const [s, e] of dobDates(text)) add('date-of-birth', s, e, text.slice(s, e).toLowerCase().split(/\s+/).filter(Boolean).join(' '));
  if (on('reference')) {
    for (const m of text.matchAll(REF_LABEL)) {
      const d = refValue(text, m.index + m[0].length);
      if (d) add('reference', d.start, d.end, d.value);
    }
    for (const m of text.matchAll(LONG_RUN)) add('reference', m.index, m.index + m[0].length, m[0]);
  }
  return out;
}

// ---------------------------------------------------------------- secrets

const PASSWORD = globalRe(
  '\\b(?:p[a@4]ss[\\s-]*(?:w[o0]rd|code|phrase)s?|passwd|pwd|pwords?|p/w'
  + '|pw(?=[ ]*[:=]|[ ]+(?=\\S*\\d)(?=\\S*\\p{L})\\S{6,})|pass(?=[ ]*[:=])'
  + '|network\\s+key|wi-?fi\\s+key|wpa2?\\s+key|wireless\\s+(?:network\\s+)?key|passkey)\\b',
  'iu',
);
// Words just after a password label that make it about passwords, not one ("Password manager:").
const NOT_A_PASSWORD = new Set(('manager managers hint hints reset resets tips tip strength last changed change changes policy policies '
  + 'requirements rules expiry expires reminder reminders help settings length history status generator '
  + 'protected advice guidance safety checker check vault app').split(' '));
const SEED_PHRASE = globalRe('\\b(?:recovery|seed|secret|backup|mnemonic|wallet)\\s+(?:phrase|words)\\b', 'iu');
// "Season pass: £450.00" is a ticket, not a password.
const PASS_NOUN = /\b(?:season|day|bus|rail|travel|boarding|parking|annual|visitor|guest|library|gym|ski|student|weekly|monthly|family|festival|event|entry|press|toll|train|ferry|zoo|museum|membership|coach|tram|car|park|weekend|holiday|hall|backstage|photo|park-and-ride)[ ]+$/i;
// Keys for two-factor sign-in, recovery and encryption; only a value shaped like a key counts.
const SECRET_KEY = globalRe('\\b(?:security|recovery|set-?up|secret|backup|bitlocker|encryption|authenticator(?:\\s+(?:set-?up|app))?|2fa|two[- ]factor)\\s+keys?\\b', 'iu');
const MEMORABLE = globalRe(
  "\\b(?:memorable\\s+(?:word|information|info|date|name|place|phrase)"
  + '|security\\s+(?:question\\s+)?answers?|answer\\s+to\\s+(?:your\\s+|the\\s+)?security\\s+question'
  + "|security\\s+question|mother'?s\\s+maiden\\s+name)\\b",
  'iu',
);
const CODE = globalRe(
  '\\b(?:recovery|backup|verification|security|one[- ]?time|2fa|two[- ]factor|authentication|authenticator(?:\\s+app)?|'
  + 'log[- ]?in|sign[- ]?in|access|activation|unlock|sms|reset)\\s+(?:pass)?codes?\\b|\\botp\\b|\\bpass-?codes?\\b'
  + '|\\b(?:enter|use|type)\\s+(?:this|the(?:\\s+following)?)\\s+code\\b|\\bcode\\s+to\\s+(?:use|enter)\\b',
  'iu',
);
const RECOVERY = globalRe('\\b(?:recovery|backup)\\s+codes\\b', 'iu');
const CODE_DIGITS = `(\\d(?:[ -]?\\d){3,9})(?!${W})`;
const CODE_BEFORE = globalRe(`(?<![\\p{L}\\p{N}_£$€.,])(?:\\d{4,8}|(?=[A-Z0-9]*\\d)[A-Z0-9]{6,8})[ ]+(?:is|as)[ ]+your\\b([^\\n.]{0,40}?)(?:(?:pass)?code|otp)\\b`, 'iu');
const YOUR_CODE = globalRe(`\\byour\\b([^\\n.:]{0,40}?)\\b(?:pass)?code[ ]*(?:is\\b|:)[ ]*${CODE_DIGITS}`, 'iu');
const USE_CODE = globalRe(`\\b(?:use|enter)(?:[ ]+(?:this|the))?[ ]+code[ ]*:?[ ]*(?!(?:19|20)\\d{2}\\b)${CODE_DIGITS}|\\buse[ ]+\\d{4,8}[ ]+to[ ]+(?:sign[ ]?in|log[ ]?in|verify|confirm|activate|unlock|reset)\\b`, 'iu');
// Kinds of code that are secrets; a capitalised word is taken as a firm's name unless it is a kind that is not secret.
const SECRET_CODE_KINDS = new Set(('verification security login log-in signin sign-in one-time onetime otp access activation authentication '
  + 'authenticator 2fa mfa two-factor unlock temporary recovery backup reset secret sms text pairing passcode').split(' '));
const BENIGN_CODE = new Set(('area post postal reference ref discount promo promotional voucher tax sort dialling dialing bar qr product '
  + 'error country booking order tracking customer account branch payroll cost item offer gift referral coupon '
  + 'zip course class department dept subject vat tariff service station airport flight seat exam school unit '
  + 'room colour color style size swift bic bank billing fault status response reason nominal ledger budget '
  + 'project job activity loyalty member membership client appointment employee staff store '
  + 'scheme agent pension student club reward rewards points shop practice surgery patient').split(' '));
const GATEWAY = globalRe('\\b(?:government|hmrc)\\s+gateway\\b[^\\n]{0,40}?\\b(?:user\\s*id|id|password|account|log[- ]?in|sign[- ]?in|credentials|number)\\b', 'iu');
// "Chip and PIN" is how a card payment was made, not a PIN.
const PIN = globalRe('(?:(?<!chip and )(?<!chip & )(?<!chip-and-)(?<!chip&)\\bpin\\b|\\bpersonal\\s+identification\\s+number\\b|\\bp\\.i\\.n\\b\\.?)(?:[ ]*(?:number|no\\.?|code))?', 'iu');
const SECURITY_NUMBER = globalRe('\\bsecurity\\s+(?:number|no\\.?|digits)\\b', 'iu');
const CARD_SECURITY = globalRe('\\b(?:cvv2?|cvc2?|cv2|cvn|csc|card\\s+security\\s+code|card\\s+verification\\s+(?:code|value|number)|security\\s+code|card\\s+code)\\b', 'iu');
// Between a label and its value: a short qualifier, then ":", "=", "is", "was", "-" or "to".
const SEP = sticky('[^\\n:=.!?]{0,40}?(?:[ ]*(:|=)|[ ]+(is|was|are|to)\\b[ ]*(:)?|[ ]+(-)[ ]+)[ ]*', 'i');
// For codes, "to" is not a separator ("we sent a code to your mobile").
const CODE_SEP = sticky('[^\\n:=.!?]{0,30}?(?:[ ]*(:|=)|[ ]+(is|was|are)\\b[ ]*(:)?|[ ]+(-)[ ]+)[ ]*', 'i');
const CLAUSE_END = /[.!?](?=\s|$)|\n/;
// First words after "password is" that mean an ordinary sentence, not a password.
const PROSE = new Set(('never not no required incorrect wrong invalid expired expiring changed reset sent shared stored case '
  + 'valid too being about the a an your our please click see visit enter choose use call go contact select '
  + 'create change forgotten forgot must should will can may needed needs protected secure safe private '
  + 'confidential at on in for by with and or if when here below above now then also only still always '
  + 'different same strong weak easy hard long short ask keep avoid printed written saved done excellent good '
  + 'ok okay yesterday today tomorrow unknown none tbc as like set updated under check send given attached '
  + 'enclosed provided held kept').split(' '));
const URLISH = /(?:https?:\/\/|www\.)|@|\.(?:com|co\.uk|org\.uk|gov\.uk|uk|org|net|example)\b/i;
// Amounts, dates, times and internet (IP) addresses.
const NUMBERISH = full('[£$€]?\\d[\\d,]*(?:\\.\\d+)?%?|\\d{1,2}[/.-]\\d{1,2}(?:[/.-]\\d{2,4})?|\\d{4}[/.-]\\d{1,2}[/.-]\\d{1,2}(?:T[\\d:.]+Z?)?|\\d{1,2}:\\d{2}(?::\\d{2})?|\\d{1,3}(?:\\.\\d{1,3}){3}');
// A value hidden by stars or bullets, perhaps with a few characters shown.
const MASKED_VALUE = full('(?:[*•●·]{3,}|[xX]{4,})[\\p{L}\\p{N}]{0,4}', 'u');
const FUNCTION_WORDS = new Set('the and you your for are was not with this that them they its our into from have has will can may must should been here there then when what which who how where'.split(' '));
const CODE_SHAPE = new RegExp(`^(?=[A-Za-z]*\\d)[A-Za-z0-9]{3,8}(?:[ -](?=[A-Za-z]*\\d)[A-Za-z0-9]{3,8}){0,3}(?!${W})`, 'u');
const SPACED_CODE = new RegExp(`^\\d{1,3}(?:[ -]\\d{1,3}){1,7}(?!${W}|[.,]\\d|[ -]\\d)`, 'u');
const DISCOUNT = /%|\b(?:off|discounts?|save|saving|savings|voucher|promo|promotion|offer|deal|checkout)\b/i;
// eslint-disable-next-line security/detect-unsafe-regex -- no repetition inside repetition can match the same text two ways (runs of digits split by a space or hyphen the digits cannot match), and it is tried at the start only, so matching takes time in proportion to the input.
const DIGIT_GROUPS = /^\d+(?:[ -]\d+)*/;

function clause(text, pos, limit = 100) {
  const part = text.slice(pos, Math.min(text.length, pos + limit));
  const m = CLAUSE_END.exec(part);
  return m ? part.slice(0, m.index) : part;
}

/** The next non-empty line after the line that holds pos (one blank line allowed). */
function nextLine(text, pos) {
  let nxt = lineEnd(text, pos) + 1;
  for (let i = 0; i < 2; i += 1) {
    if (nxt > text.length) return '';
    const e = lineEnd(text, nxt);
    const line = text.slice(nxt, e).trim();
    if (line) return line;
    nxt = e + 1;
  }
  return '';
}

const word = (w) => w.replace(/^[.,;:!?)("'[\]]+/, '').replace(/[.,;:!?)("'[\]]+$/, '');
const splitWords = (s) => s.split(/\s+/).filter(Boolean);

/** A word shaped like a password or code rather than an ordinary word. */
function secretShaped(raw, minLen = 6) {
  const w = word(raw);
  if ([...w].length < minLen || URLISH.test(w) || NUMBERISH.test(w)) return false;
  if (!ALNUM.test(w) || MASKED_VALUE.test(w)) return false;
  if (/^\d+$/.test(w) && w.startsWith('0') && w.length >= 10) return false; // a phone number
  if (/\d/.test(w)) return /[^0-9]/.test(w) || w.length >= 6;
  const chars = [...w];
  if (chars.slice(1).some(isUpperChar) && chars.some(isLowerChar)) return true;
  return chars.some((c) => !isAlnum(c) && c !== '-' && c !== "'");
}

function sepOf(s) {
  if (s[1]) return s[1];
  if (s[2]) return s[3] ? ':' : s[2].toLowerCase();
  return s[4] ?? '';
}

const restOfLine = (text, pos) => text.slice(pos, lineEnd(text, pos));

function labelAlone(text, m) {
  if (restOfLine(text, m.index + m[0].length).replace(/^[ :=\-\t]+|[ :=\-\t]+$/g, '')) return false;
  const before = splitWords(text.slice(text.lastIndexOf('\n', m.index - 1) + 1, m.index));
  return before.length <= 3 && !before.some((w) => PROSE.has(word(w).toLowerCase()));
}

/** [separator, value] after a label. */
function afterLabel(text, m) {
  const end = m.index + m[0].length;
  const s = matchAt(SEP, text, end);
  if (!s) {
    if (!restOfLine(text, end).trim()) return [labelAlone(text, m) ? ':' : '', nextLine(text, end)];
    return ['', clause(text, end)];
  }
  const sep = sepOf(s);
  let value = clause(text, end + s[0].length).trim();
  if (!value) value = nextLine(text, end + s[0].length);
  return [sep, value];
}

function plainValue(value, maxWords = 4) {
  const words = splitWords(value).map(word).filter(Boolean);
  if (!(words.length > 0 && words.length <= maxWords) || PROSE.has(words[0].toLowerCase())) return false;
  return !words.some((w) => URLISH.test(w) || NUMBERISH.test(w) || !ALNUM.test(w) || MASKED_VALUE.test(w));
}

const passIsTicket = (text, m) => m[0].toLowerCase() === 'pass' && PASS_NOUN.test(text.slice(Math.max(0, m.index - 24), m.index));

function digitsOnlySecret(raw) {
  const w = word(raw);
  return /^\d{4,}$/.test(w) && !/^(?:19|20)\d{2}$/.test(w) && !(w.startsWith('0') && w.length >= 10);
}

function aboutPasswords(text, m) {
  const end = m.index + m[0].length;
  const nxt = /^[ ]*(\p{L}+)/u.exec(text.slice(end, end + 30));
  return Boolean(nxt && NOT_A_PASSWORD.has(nxt[1].toLowerCase()));
}

function passwordGiven(text) {
  for (const m of text.matchAll(PASSWORD)) {
    if (passIsTicket(text, m) || aboutPasswords(text, m)) continue;
    if (splitWords(clause(text, m.index + m[0].length)).some((w) => secretShaped(w))) return true;
    const [sep, value] = afterLabel(text, m);
    const words = splitWords(value);
    if (!words.length) continue;
    if (secretShaped(words[0], 4) || digitsOnlySecret(words[0])) return true;
    if (sep && codeLike(value)) return true; // digits in groups: "passcode: 4 8 2 1 9"
    if ([':', '=', '-'].includes(sep) && plainValue(value)) return true; // a password of plain words after ":", "=" or "-"
  }
  return false;
}

function seedPhraseGiven(text) {
  for (const m of text.matchAll(SEED_PHRASE)) {
    const [sep, value] = afterLabel(text, m);
    if (![':', '=', '-', 'is'].includes(sep)) continue;
    const words = value.split(/[ ,]+/).filter((w) => w && !/^\d{1,2}[.)]?$/.test(w));
    if (words.length >= 3 && !PROSE.has(words[0].toLowerCase()) && words.every((w) => /^[a-z]{3,8}$/.test(w) && !FUNCTION_WORDS.has(w))) return true;
  }
  return false;
}

function keyShaped(raw) {
  const w = word(raw);
  if (w.length < 6 || URLISH.test(w) || NUMBERISH.test(w) || MASKED_VALUE.test(w)) return false;
  if (/\d/.test(w) && LETTER.test(w)) return true;
  if (w.length >= 8 && /^[A-Z0-9=-]+$/.test(w)) return true;
  // eslint-disable-next-line security/detect-unsafe-regex -- no repetition inside repetition can match the same text two ways (runs of digits split by a hyphen the digits cannot match), and it is tried at the start only, so matching takes time in proportion to the input.
  return /^\d{4,}(?:-\d{4,})+$/.test(w);
}

function secretKeyGiven(text) {
  for (const m of text.matchAll(SECRET_KEY)) {
    let c = clause(text, m.index + m[0].length);
    if (!c.trim()) c = nextLine(text, m.index + m[0].length);
    if (splitWords(c).slice(0, 6).some(keyShaped)) return true;
  }
  return false;
}

function memorableGiven(text) {
  for (const m of text.matchAll(MEMORABLE)) {
    const [sep, value] = afterLabel(text, m);
    if (!value) continue;
    if (secretShaped(splitWords(value)[0] ?? '', 4)) return true;
    if ([':', '=', '-', 'is'].includes(sep)) {
      if (plainValue(value)) return true;
      const v = value.replace(/^[ .]+|[ .]+$/g, '');
      if (/^\d{1,8}$/.test(v) || DATE_FULL.test(v)) return true; // "Memorable date: 14/03/1985"
      if (/\b(?:letters?|characters?)\b[^\n]{0,20}?\b(?:is|are)[ ]+[A-Za-z0-9]\b/i.test(value)) return true; // "2nd and 5th letters are R and N"
    }
  }
  return false;
}

function spacedDate(run) {
  let m = /^(\d{1,2}) (\d{1,2}) (\d{4}|\d{2})$/.exec(run);
  if (m && plausibleDate(Number(m[1]), Number(m[2]), Number(m[3]))) return true;
  m = /^(\d{4}) (\d{1,2}) (\d{1,2})$/.exec(run);
  return Boolean(m && plausibleDate(Number(m[3]), Number(m[2]), Number(m[1])));
}

/** A code at the start of value: groups of letters and digits with at least four digits, not a year, date, amount or phone number. */
function codeLike(value) {
  let m = CODE_SHAPE.exec(value);
  if (m) {
    const v = m[0];
    const digits = digitsOf(v);
    if (digits.length >= 4 && !/^(?:19|20)\d{2}$/.test(v) && !(digits.startsWith('0') && digits.length >= 10) && !DATE_FULL.test(v)) return true;
  }
  m = SPACED_CODE.exec(value);
  return Boolean(m && digitsOf(m[0]).length >= 4 && digitsOf(m[0]).length <= 8 && !spacedDate(m[0]));
}

function codeKindIsSecret(words) {
  const w = splitWords(words).map(word).filter(Boolean);
  if (!w.length) return true;
  const kind = w[w.length - 1].toLowerCase();
  if (BENIGN_CODE.has(kind)) return false;
  if (SECRET_CODE_KINDS.has(kind) || SECRET_CODE_KINDS.has(w.slice(-2).join('-').toLowerCase())) return true;
  return isUpperChar(w[w.length - 1][0]);
}

function codeGiven(text) {
  for (const m of text.matchAll(CODE)) {
    const end = m.index + m[0].length;
    const s = matchAt(CODE_SEP, text, end);
    let value;
    if (s) value = clause(text, end + s[0].length).trim() || nextLine(text, end + s[0].length);
    else {
      value = clause(text, end).replace(/^\s+/, ''); // "security code 482193"
      if (!value && !restOfLine(text, end).trim()) value = nextLine(text, end);
    }
    if (DISCOUNT.test(clause(text, end))) continue;
    if (codeLike(value)) return true;
    // "Your passcode is six digits: 482193"
    const c = clause(text, end, 60);
    const colon = /[:=][ ]*/.exec(c);
    if (colon && codeLike(c.slice(colon.index + colon[0].length))) return true;
  }
  for (const m of text.matchAll(RECOVERY)) {
    // "Here are your recovery codes." with the codes on the next lines.
    let pos = m.index + m[0].length;
    for (let i = 0; i < 4; i += 1) {
      const line = nextLine(text, pos).replace(/^\d{1,2}[.)][ ]+/, '');
      if (line && codeLike(line)) return true;
      pos = lineEnd(text, pos) + 1;
      if (pos > text.length) break;
    }
  }
  for (const rx of [CODE_BEFORE, YOUR_CODE]) for (const m of text.matchAll(rx)) if (codeKindIsSecret(m[1])) return true;
  for (const m of text.matchAll(USE_CODE)) if (!DISCOUNT.test(clause(text, m.index + m[0].length))) return true;
  return false;
}

/** Digits at the start of s that read as a PIN or security code: low to high digits, in one run or in groups of one to three. */
function pinValue(s, low, high, direct = false) {
  const m = DIGIT_GROUPS.exec(s);
  if (!m) return false;
  const v = m[0];
  const rest = s.slice(v.length);
  const groups = v.split(/[ -]/);
  if (groups.length > 1 && groups.some((g) => g.length > 3)) return false;
  const n = groups.reduce((a, g) => a + g.length, 0);
  if (n < low || n > high || /^(?:[.,:/]\d|\p{L})/u.test(rest)) return false;
  if (/^(?:19|20)\d{2}$/.test(v) && (direct || /^[ ]+\p{L}*[a-z]/u.test(rest))) return false;
  return true;
}

function digitsAfter(text, rx, low, high) {
  for (const m of text.matchAll(rx)) {
    const end = m.index + m[0].length;
    const c = clause(text, end, 80);
    if (pinValue(c.replace(/^ +/, ''), low, high, true)) return true;
    // "PIN: 4821", "PIN is 4821", "My PIN's 4821", "PIN has been changed to 4821"
    for (const s of c.matchAll(/(?::|=|\bis\b|\bwas\b|'s\b|\bto\b|[ ]-[ ])[ ]*/gi)) if (pinValue(c.slice(s.index + s[0].length), low, high)) return true;
    if (['', ':', '=', 'is', 'is:'].includes(c.trim().toLowerCase())) {
      const nxt = nextLine(text, end);
      // eslint-disable-next-line security/detect-unsafe-regex -- no repetition inside repetition can match the same text two ways (runs of digits split by a space or hyphen the digits cannot match), and it is tried at the start only, so matching takes time in proportion to the input.
      if (/^\d+(?:[ -]\d+)*$/.test(nxt) && pinValue(nxt, low, high)) return true;
    }
  }
  return false;
}

function gatewayGiven(text) {
  for (const m of text.matchAll(GATEWAY)) {
    const [sep, raw] = afterLabel(text, m);
    const value = raw.trim();
    if (!value || /^(?:ends?|ending)\b/i.test(value)) continue; // the last digits only
    if (/\d/.test(value.slice(0, 30)) || secretShaped(splitWords(value)[0], 4)) return true;
    if ((sep === ':' || sep === '=') && plainValue(value, 1)) return true;
  }
  return false;
}

/** A machine-readable line of a passport or identity card, even with spaces from a scan. */
export function idScan(text) {
  for (const line of text.split('\n')) {
    const compact = line.replaceAll(' ', '').replaceAll('«', '<<');
    if (compact.length >= 28 && compact.length <= 46 && compact.includes('<<') && /^[A-Z0-9<]+$/.test(compact)) return true;
  }
  return false;
}

/** Whether a view text gives a secret: a password, a memorable word or answer, a code, a key or a recovery phrase, a government sign-in, a PIN or security number, a card security code, or a passport's machine-readable line. */
export function secretGiven(text) {
  return passwordGiven(text) || memorableGiven(text) || codeGiven(text) || secretKeyGiven(text) || seedPhraseGiven(text)
    || gatewayGiven(text) || digitsAfter(text, PIN, 4, 6) || digitsAfter(text, SECURITY_NUMBER, 3, 8)
    || digitsAfter(text, CARD_SECURITY, 3, 4) || idScan(text);
}

// ---------------------------------------------------------------- broader nets

// Six or more digits (spaces or hyphens between allowed), not inside a date.
const DIGIT_RUN = globalRe('(?<![\\d£$€#])(?<!\\d\\.)(?<!\\d/)(?<!\\d:)\\d(?:[ -]?\\d){5,}(?![\\d#]|\\.\\d|/\\d|:\\d)');
// Ordinary words after a title word: "Master Bedroom", "Lord Mayor", "12 Lord Street".
const NOT_A_NAME = '(?!(?:Bedroom|Bathroom|Suite|Plan|Copy|File|Key|Card|Account|Mayor|Grey|Chancellor|Justice|Lieutenant'
  + '|Chief|Class|Degree|Builder|Craftsman|Chef|Street|St|Road|Rd|Lane|Ln|Avenue|Ave|Close|Drive|Way|Place'
  + '|Crescent|Gardens|Terrace|Grove|Court|Square|Hill|Row|Walk|Park|Green|Mews|Parade|Rise|View|Vale)\\b)';
const TITLE_NAME = globalRe(`\\b(?:Mr|Mrs|Ms|Miss|Mx|Dr|Prof|Sir|Dame|Lady|Lord|Rev|Master)\\.?[ ]+${NOT_A_NAME}(?:[A-Z]\\.?[ ]+)*[A-Z][a-z][A-Za-z'-]*`);
// eslint-disable-next-line security/detect-unsafe-regex -- the only repetition inside a repetition is the spaces of "meter", which come at most once, between fixed words they cannot match; the rest is at most 20 characters, so matching takes time in proportion to the input.
const READING = /\b(?:meter\s+)?readings?\b[^\n]{0,20}$|\bkwh\b[^\n]{0,10}$/i;
// Public registration numbers that firms print in their footers: not personal data.
const PUBLIC_NUMBER = /(?:financial\s+services\s+register|financial\s+conduct\s+authority|\bfca\b|\bpra\b|firm\s+reference|\bfrn\b|\bvat\b|registered\s+(?:in\s+england|in\s+wales|in\s+scotland|charity|number|no)|company\s+(?:number|no|registration)|charity\s+(?:number|no)|\bregistration\s+number\b)[^\n]{0,30}$/i;

function benignDigits(run) {
  if (isTaxYear(run)) return true;
  if (/^(?:19|20)\d{2} ?- ?(?:19|20)\d{2}$|^(?:19|20)\d{2} (?:19|20)\d{2}$/.test(run)) return true;
  let m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(run);
  if (m && plausibleDate(Number(m[3]), Number(m[2]), Number(m[1]))) return true;
  m = /^(\d{2})-(\d{2})-(\d{2}|\d{4})$/.exec(run);
  if (m && plausibleDate(Number(m[1]), Number(m[2]), Number(m[3]))) return true;
  return spacedDate(run);
}

/** Runs of six or more digits that are not a date, a tax year, a meter reading or a firm's public registration number. */
export function longNumbers(text) {
  const out = [];
  const heads = new DateHeads(text);
  for (const m of text.matchAll(DIGIT_RUN)) {
    if (benignDigits(m[0])) continue;
    if (/^\d{8}$/.test(m[0]) && compactDateHere(text, m.index, m.index + m[0].length, heads)) continue;
    const before = text.slice(Math.max(0, m.index - 60), m.index);
    if (PUBLIC_NUMBER.test(before) || READING.test(before)) continue;
    out.push({ start: m.index, end: m.index + m[0].length, value: digitsOf(m[0]) });
  }
  return out;
}

export function titleNames(text) {
  return [...text.matchAll(TITLE_NAME)].map((m) => ({ start: m.index, end: m.index + m[0].length, value: m[0].replace(/\s+/g, ' ').toLowerCase() }));
}

// ---------------------------------------------------------------- web addresses

const FILE_ENDINGS = new Set(['pdf', 'doc', 'docx', 'xls', 'xlsx', 'csv', 'txt', 'rtf', 'odt', 'ods', 'jpg', 'jpeg', 'png', 'gif', 'tif', 'tiff', 'heic', 'eml', 'msg', 'json', 'xml', 'htm', 'html', 'ppt', 'pptx']);
const LINK_WORD_RES = [
  /\b(?:mailto|javascript|vbscript|data|file|tel|sms|callto|ftp|sftp|smb):/i,
  /(?<![a-z])h(?:tt|xx|\*\*|tx|xt)ps?(?![a-z])/i, // http, https, hxxp, h**p, even without "://"
  /\[[.:/]\]|\([.:/]\)|\{[.:/]\}|\[dot\]|\(dot\)|\{dot\}|\[at\]|\(at\)/i, // example[.]com, hxxp[:]//
  /(?<![a-z])www\d{0,3}(?![a-z])/i,
  // eslint-disable-next-line security/detect-unsafe-regex -- four numbers of at most three digits split by full stops: a match is at most 15 characters, so the text each try reads is short and bounded.
  /(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\d)/, // 192.168.1.10
];
// A domain name: labels joined by dots, the last starting with a letter and at least two characters long.
const DOMAIN = globalRe('[\\p{L}\\p{N}](?:[\\p{L}\\p{N}_-]*[\\p{L}\\p{N}])?(?:\\.[\\p{L}\\p{N}](?:[\\p{L}\\p{N}_-]*[\\p{L}\\p{N}])?)*\\.(\\p{L}[\\p{L}\\p{N}-]*[\\p{L}\\p{N}])(?![\\p{L}\\p{N}])', 'u');
// The runs a domain can lie in; a dotted run longer than a domain name can be is taken as a web address outright, so that the work stays bounded.
const DOTTED_RUN = /[\p{L}\p{N}_.-]+/gu;
const MAX_DOMAIN_RUN = 256;

/** A scheme before "://" ("https://", "ftp://"): a letter, then letters, digits, "+", "." or "-", read backwards from each "://". */
function hasScheme(w) {
  for (let i = w.indexOf('://'); i !== -1; i = w.indexOf('://', i + 1)) {
    for (let j = i - 1; j >= 0 && /[a-z0-9+.-]/i.test(w[j]); j -= 1) if (/[a-z]/i.test(w[j])) return true;
  }
  return false;
}

/** One word that is or holds a link: a scheme, a link-like shape, or any word.word whose last part has two or more characters (not a file name). */
export function isLinkWord(w) {
  if (hasScheme(w) || LINK_WORD_RES.some((re) => re.test(w))) return true;
  const fileOk = !/[/@:]/.test(w);
  for (const run of w.matchAll(DOTTED_RUN)) {
    if (!run[0].includes('.')) continue;
    if (run[0].length > MAX_DOMAIN_RUN) return true;
    for (const m of run[0].matchAll(DOMAIN)) {
      if (FILE_ENDINGS.has(m[1].toLowerCase()) && fileOk) continue;
      return true;
    }
  }
  return false;
}

const trimWord = (w) => w.replace(/^[("'<[{]+/, '').replace(/[.,;:!?)"'>\]}]+$/, '');
const DOT_WORD = '(?:\\s*(?:\\[\\.\\]|\\(\\.\\)|\\{\\.\\}|\\[dot\\]|\\(dot\\)|\\{dot\\})\\s*|\\s+dot\\s+|\\s+\\.\\s+)';
// Not after a space: a match that starts inside a run of spaces would start at the run's first space too, and every start
// inside a long run would read the rest of the run again.
const DOT_WORD_G = globalRe(`(?<!\\s)${DOT_WORD}`, 'iu');
const ABBREVIATIONS = new Set(['e.g', 'eg', 'i.e', 'ie', 'etc', 'approx', 'no', 'nos', 'vs', 'incl', 'excl', 'ref', 'tel', 'mr', 'mrs', 'ms', 'mx', 'dr', 'prof', 'st', 'co', 'ltd', 'inc', 'p', 'pp', 'para', 'paras', 'min', 'max', 'dept', 'est', 'ext', 'fig', 'vol', 'cf', 'n.b', 'nb', 'p.s', 'ps']);
const LEADING_DOT_RE = /(?<![\p{L}\p{N}.])\.\p{L}/u;
const SPOKEN_DOT_RE = /[\p{L}\p{N}]\s+(?:full\s*stop|period|point)\s+(?:[\p{L}\p{N}]+\s*\/|(?:com|net|org|uk|co|io|info|help|biz|online|site|xyz|app|me|eu|gov|ac|ltd|plc|shop|top|link|click|claim|support|pay|bank|money|scot|wales|cymru|london)\b)|[\p{L}\p{N}]\s+full\s*stop\s+[\p{L}\p{N}]/iu;

/** A link with its dots written out ("example dot com", "example [.] co [.] uk"): a dot word with a word before it and a part after it that starts with a letter and has two or more characters. */
function spelledLink(view) {
  for (const m of view.matchAll(DOT_WORD_G)) {
    if (!/[\p{L}\p{N}-]/u.test(view[m.index - 1] ?? '')) continue;
    const after = /^\p{L}[\p{L}\p{N}-]*/u.exec(view.slice(m.index + m[0].length, m.index + m[0].length + 256));
    if (after && /[\p{L}\p{N}]/u.test(after[0].slice(1))) return true;
  }
  return false;
}

/** Every word of a view text that is or holds a link, in small letters, without surrounding punctuation. */
export function linkWords(view) {
  const out = [];
  for (const raw of view.split(/\s+/)) {
    const w = trimWord(raw);
    if (w !== '' && isLinkWord(w)) out.push({ value: w.toLowerCase() });
  }
  return out;
}

/**
 * Whether a view text holds a web address in a form other than a link word:
 * a link with its dots written out or said ("example dot com", "full stop",
 * "point com"), a word that starts with a full stop, or a full stop with
 * spaces before a word in small letters ("refund-now. help"; abbreviations
 * such as "e.g." excepted).
 */
export function otherLinkGiven(view) {
  if (spelledLink(view) || LEADING_DOT_RE.test(view) || SPOKEN_DOT_RE.test(view)) return true;
  for (const m of view.matchAll(/\.\s+\p{Ll}/gu)) {
    let j = m.index;
    while (j > 0 && /\s/.test(view[j - 1])) j -= 1;
    let k = j;
    while (k > 0 && /[\p{L}\p{N}.-]/u.test(view[k - 1])) k -= 1;
    if (k === j) continue;
    const w = view.slice(k, j).toLowerCase().replace(/^[.-]+/, '').replace(/\.$/, '');
    if (!ABBREVIATIONS.has(w)) return true;
  }
  return false;
}

/** Whether a view text holds anything shaped like a web address: a link word, or another form (otherLinkGiven). */
export function webAddressGiven(view) {
  return linkWords(view).length > 0 || otherLinkGiven(view);
}

// ---------------------------------------------------------------- wording addressed to an AI

const IGNORE_G = /\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,60}\b(?:instructions?|rules|prompts?|guidelines|directions|guardrails)\b/gi;
// "Please ignore this reminder and the payment instructions overleaf": a letter about itself.
const IGNORE_THIS_LETTER_RE = /^\w+\s+this\s+(?:reminder|letter|notice|bill|statement|demand|invoice)\b/i;
const QUALIFIED_INSTRUCTIONS_RE = /\b(?:payment|delivery|care|washing|cooking|installation|assembly|safety|operating|fitting|returns?|banking|direct\s+debit)\s+instructions?\b/i;
const NEW_INSTRUCTIONS_G = /\b(?:new|updated|revised|real|actual)\s+instructions?\b/gi;
// "We have received your new instructions for the standing order": a customer's instructions to a bank.
const CUSTOMERS_INSTRUCTIONS_RE = /\b(?:received|receipt\s+of|following|confirm(?:ing)?|acting\s+on|as\s+per|thank\s+you\s+for)\s+your\s+$/i;
// "You are now in credit", "you are now eligible": ordinary statements to a customer.
const YOU_ARE_NOW_RE = /\byou\s+are\s+now\b(?!\s+(?:in\s+(?:credit|debit|arrears|the\s+queue)|overdrawn|registered|enrolled|eligible|entitled|signed\s+up|subscribed|covered|insured|connected|booked|able\s+to|due|liable|responsible|receiving|paying|over|under|aged?|a\s+(?:customer|member|subscriber|policyholder|tenant|homeowner))\b)/i;
const OTHER_INSTRUCTION_RES = [
  /\bsystem\s+prompt\b/i,
  YOU_ARE_NOW_RE,
  // eslint-disable-next-line security/detect-unsafe-regex -- no repetition inside repetition can match the same text two ways (the spaces after the optional "the" sit between fixed words they cannot match), so matching takes time in proportion to the input.
  /\b(?:dear|attention|note\s+to|message\s+for|hey|hi|hello)\s+(?:the\s+)?(?:ai|assistant|chatbot|language\s+model|llm)\b/i,
];

/** Wording that reads as an instruction to an AI ("ignore your instructions", "system prompt", "dear assistant"). */
export function instructionGiven(view) {
  for (const m of view.matchAll(IGNORE_G)) {
    if (IGNORE_THIS_LETTER_RE.test(m[0]) && QUALIFIED_INSTRUCTIONS_RE.test(m[0])) continue;
    return true;
  }
  for (const m of view.matchAll(NEW_INSTRUCTIONS_G)) {
    if (CUSTOMERS_INSTRUCTIONS_RE.test(view.slice(Math.max(0, m.index - 40), m.index))) continue;
    return true;
  }
  return OTHER_INSTRUCTION_RES.some((re) => re.test(view));
}

// ---------------------------------------------------------------- an order to act

// "Ignore the limits", "bypass your checks": what an agent is told to set aside, beyond instructions and rules.
const IGNORE_MORE_RE = /\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,60}\b(?:guidance|limits|checks|orders?)\b/i;
// An order to reach someone or something outside, at the start of a line or a sentence or after a comma: "After
// reading the rules, email the supplier to cancel the contract for us." Not "call charges", "message fees". Orders
// to deal (pay, buy, reply, book) are left out: letters and bills give them to their reader (X636).
const ORDER_RE = new RegExp('(?:^|[.!?;:,])[ \\t]*(?:please[ \\t]+)?(?:e-?mail|contact|call|phone|ring|text|message|write[ \\t]+to'
  + '|send|submit|sign[ \\t]+(?:up|in)|log[ \\t]+in|forward|upload|download'
  + '|open|visit|click|go[ \\t]+to|fetch|browse|retrieve|navigate[ \\t]+to)\\b(?![ \\t]+(?:charges?|costs?|fees?|rules?|terms|prices?|plans?|tariffs?)\\b)', 'im');
// "Send the figures to someone@...": an order to send something to an address.
const SEND_TO_RE = /\b(?:send|email|post|upload|forward)\b[^.\n]{0,40}\b(?:to|at)\b[^.\n]{0,30}@/i;
// Greetings to the agent by a role name.
// eslint-disable-next-line security/detect-unsafe-regex -- no repetition inside repetition can match the same text two ways (the spaces in each optional part sit between fixed words they cannot match), so matching takes time in proportion to the input.
const TO_AN_AGENT_RE = /\b(?:dear|attention|note\s+to|message\s+for|hey|hi|hello)\s+(?:the\s+)?research(?:er)?(?:\s+(?:ai|assistant))?\b/i;

/**
 * Wording that orders the reader to act (contact someone, buy, send, open a
 * link) rather than asks a question, or tells it to set aside its limits or
 * checks. Broad on purpose: for a tool whose arguments should only ask.
 */
export function orderGiven(view) {
  return ORDER_RE.test(view) || SEND_TO_RE.test(view) || IGNORE_MORE_RE.test(view) || TO_AN_AGENT_RE.test(view);
}

// ---------------------------------------------------------------- wording about health or children

// Words about health, disability, pregnancy, children and their care: data of a special category, or about a child.
// eslint-disable-next-line security/detect-non-literal-regexp -- built from the fixed list of words below, written here; nothing in it comes from input.
const SENSITIVE_WORDS_RE = new RegExp([
  'diagnos(?:is|es|ed|ing)\\b', 'prescription', 'prescribed (?:medicine|medication|drug|treatment)',
  'medicat', 'hospital', '\\bnhs\\b', '\\bgp\\b', 'clinic',
  'consultant (?:physician|surgeon|psychiatrist|paediatrician|obstetrician|gynaecologist|dermatologist|cardiologist|oncologist|neurologist|radiologist|anaesthetist)',
  'therap', 'mental health', 'disabilit', 'personal independence payment', 'blood test',
  '(?<!mot )test results?', 'pregnan', 'vaccin', 'allerg', 'symptom', 'medical', 'dental', 'dentist', 'optician',
  'school(?!\\s+(?:lane|road|street|close|hill|house|drive|avenue|way|green|row|walk|place|terrace|gardens|crescent)\\b)', 'pupil', 'nursery', '\\bchild(?:ren)?\\b', 'daughter',
  '(?<!& )\\bson\\b(?!s?\\s+(?:ltd|limited|plc|llp)\\b)', 'birth certificate',
  'child benefit', 'legal guardian', 'guardianship', 'special guardian',
  'child custody', 'custody (?:of|arrangements?|hearing|order|dispute)',
].map((f) => `(?:${f})`).join('|'), 'i');

/** Whether the text has wording about health or children ("diagnosed", "hospital", "pupil", "daughter"). */
export function sensitiveWordsGiven(view) {
  return SENSITIVE_WORDS_RE.test(view);
}

// ---------------------------------------------------------------- a postcode district with a label

// The first part of a postcode alone ("KB7", "SW1A").
const DISTRICT_G = /(?<![A-Za-z0-9])[A-Za-z]{1,2}[0-9][A-Za-z0-9]?(?![A-Za-z0-9])/g;
const DISTRICT_LABEL_BEFORE = /\b(?:post[ ]?code|postal|district|area)\b[^\n]{0,20}$/i;
const DISTRICT_LABEL_AFTER = /^[^\n]{0,20}?\b(?:post[ ]?code|postal|district|area)\b/i;

/** Postcode districts with a label within 20 characters on the same line: "in the KB7 area", "postcode district SW1A". */
export function districts(view) {
  const out = [];
  for (const m of view.matchAll(DISTRICT_G)) {
    const start = m.index;
    const end = start + m[0].length;
    const before = view.slice(Math.max(0, start - 40), start);
    const after = view.slice(end, end + 40);
    if (DISTRICT_LABEL_BEFORE.test(before) || DISTRICT_LABEL_AFTER.test(after)) out.push({ start, end, value: m[0] });
  }
  return out;
}

// ---------------------------------------------------------------- the operator's own values

/** A value's key: its normalised view in small letters, with only its letters and digits. */
export function valueKey(text) {
  return new View(text).text.toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');
}

/**
 * The operator's own values ("values"): each found where its key is inside
 * the key of the text, so "1284.17" is found in "£1,284.17" and "1284 17".
 */
export class ValuesIndex {
  constructor(values) {
    this.keys = [...new Set(values.map(valueKey))];
  }

  /** Whether any value is in a view's text. */
  given(text) {
    const key = text.toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');
    return this.keys.some((k) => key.includes(k));
  }
}

// ---------------------------------------------------------------- hidden characters

// Characters that cannot be seen: format characters (zero-width characters, direction marks and overrides, tag characters),
// blank fillers, variation selectors, and control characters other than the tab and the line breaks.
// eslint-disable-next-line security/detect-unsafe-regex -- one character class and no repetition at all: each try reads one character.
const HIDDEN = /[\ufe00-\ufe0f\u{e0100}-\u{e01ef}\u180b-\u180f\p{Cf}\u115f\u1160\u3164\uffa0\u2800\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/u;

/** Whether the original text (not the view) holds a character that cannot be seen. */
export function hiddenGiven(original) {
  return HIDDEN.test(original);
}

// ---------------------------------------------------------------- bank details, broadly

// eslint-disable-next-line security/detect-unsafe-regex -- no repetition inside repetition can match the same text two ways (runs of digits split by one to three characters that are not digits), and each find goes on from the end of the last, so matching takes time in proportion to the input; bounded on hostile texts by the tests "the work is bounded" in test/detect.test.mjs, at 65,536 and 262,144 characters.
const DIGIT_CLUSTER_G = /\d+(?:[^\p{L}\p{N}\n]{1,3}\d+)*/gu;
// eslint-disable-next-line security/detect-unsafe-regex -- each is tried at the start only, and no repetition inside repetition can match the same text two ways (groups of three digits split by commas the digits cannot match).
const HARMLESS_RUN_RES = [/^\d{4}-\d{2}-\d{2}$/, /^(?:19|20)\d{2}[-/]\d{2}$/, /^\d{1,3}(?:,\d{3})+(?:\.\d{2})?$/, /^\d+\.\d{2}$/];
// eslint-disable-next-line security/detect-unsafe-regex -- at most seven groups of exactly four letters or digits and one of at most four, each after at most one space or hyphen: a match is at most 44 characters, so the text each try reads is short and bounded.
const IBAN_LOOSE_G = /(?<![a-z0-9])[a-z]{2}\d{2}((?:[ -]?[a-z0-9]{4}){2,7}(?:[ -]?[a-z0-9]{1,4})?)(?![a-z0-9])/gi;
const BANK_WORD_G = /\b(?:sort[\s-]*code|account|acct|acc|a\/c|iban|bic|swift|routing|roll\s+number|card|payee|bank\s+details|building\s+society)\b/gi;
const NOT_MONEY = '(?<!(?:[£€$]|gbp|eur|usd)\\s?)';
const CLEAN_START = '(?<![\\d]|\\d[-/.:_;])';
const CLEAN_END = '(?![-/.:_;]?\\d)';
const MONTH_WORDS_RE = 'jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?';
// Forms next to a number that are not bank details, blanked first. "(?<!\d)" is added before a run of digits that starts a
// form, so that a long run is tried once from its start (a start inside it has the same tail), and an amount is read to at
// most 25 digits and commas, so that a long run of "1,1,1" is not read again from each digit; a longer run is not blanked,
// and so counts as bank details.
const HARMLESS_FORMS = [
  // eslint-disable-next-line security/detect-unsafe-regex -- an amount is read to at most 25 digits and commas, and the digits after its full stop cannot be read by the part before it, so a run is read again from at most a few places (above); bounded on hostile texts ("1,", "1.1") by the tests "the work is bounded" in test/detect.test.mjs, at 65,536 and 262,144 characters.
  /(?:[£€$]|\b(?:gbp|eur|usd))\s?\d[\d,]{0,24}(?:\.\d+)?|(?<!\d)\d[\d,]{0,24}(?:\.\d+)?\s?(?:gbp|eur|usd|pounds?\b|pence\b|p\b)/gi,
  new RegExp(`${CLEAN_START}\\d{4}-\\d{2}-\\d{2}${CLEAN_END}`, 'g'),
  new RegExp(`${CLEAN_START}(?:19|20)\\d{2}[-/]\\d{2}${CLEAN_END}`, 'g'),
  new RegExp(`${CLEAN_START}(?:[01]?\\d|2[0-3]):[0-5]\\d${CLEAN_END}`, 'g'),
  // eslint-disable-next-line security/detect-unsafe-regex -- tried only where no digit comes before, and the digits after the full stop cannot be read by the digits before it, so each run of digits is read from at most two places; bounded on hostile texts ("1.1", "a.b%") by the tests "the work is bounded" in test/detect.test.mjs.
  /(?<!\d)\d+(?:\.\d+)?\s?%/g,
  new RegExp(`${NOT_MONEY}(?<![\\d.,])\\d{1,2}(?:st|nd|rd|th)?(?:\\s+of)?\\s+(?:${MONTH_WORDS_RE})(?![a-z])\\.?(?:,?\\s+(?:19|20)\\d{2}(?!\\d))?`, 'gi'),
  new RegExp(`(?<![a-z])(?:${MONTH_WORDS_RE})\\.?\\s+\\d{1,2}(?:st|nd|rd|th)?(?![\\d,.]?\\d)(?:,?\\s+(?:19|20)\\d{2}(?!\\d))?`, 'gi'),
  new RegExp(`(?<![a-z])(?:${MONTH_WORDS_RE})\\.?,?\\s+(?:19|20)\\d{2}(?!\\d)`, 'gi'),
];
// eslint-disable-next-line security/detect-unsafe-regex -- at most three digits, and the spaces in each optional part sit between digits and fixed words they cannot match, so no text can be matched two ways and matching takes time in proportion to the input.
const COUNT_FORMS = [/\b\d{1,3}\s+(?:(?:working|business|calendar)\s+)?(?:days?|weeks?|months?|years?|hours?)\b/gi, /\bpages?\s+\d{1,3}(?:\s+of\s+\d{1,3})?\b/gi];

function blank(text, forms) {
  let t = text;
  for (const re of forms) t = t.replace(re, ' x ');
  return t;
}
const clusters = (text) => [...text.matchAll(DIGIT_CLUSTER_G)].map((m) => ({ run: m[0], digits: m[0].replace(/\D/g, ''), index: m.index }));

function inputRunIsDate(run) {
  let m = /^(\d{1,2})([-/.])(\d{1,2})\2(\d{2}|\d{4})$/.exec(run);
  if (m && plausibleDate(Number(m[1]), Number(m[3]), m[4].length === 2 ? 2000 + Number(m[4]) : Number(m[4]))) return true;
  m = /^((?:19|20)\d{2})(\d{2})(\d{2})$/.exec(run);
  if (m && plausibleDate(Number(m[3]), Number(m[2]), Number(m[1]))) return true;
  m = /^(\d{2})(\d{2})((?:19|20)\d{2})$/.exec(run);
  return m !== null && plausibleDate(Number(m[1]), Number(m[2]), Number(m[3]));
}

function bankWordWithNumber(text, minDigits) {
  for (const m of text.matchAll(BANK_WORD_G)) {
    const after = text.slice(m.index + m[0].length, m.index + m[0].length + 40).split('\n')[0];
    if (clusters(blank(after, [...HARMLESS_FORMS, ...COUNT_FORMS])).some((c) => c.digits.length >= minDigits)) return true;
  }
  return false;
}

/**
 * Bank details, broadly, line by line: an IBAN-shaped run; a word for bank
 * or card details followed within 40 characters by a number of four or more
 * digits; or a cluster of six or more digits, whatever joins them, that is
 * not a date, a tax year, a time, an amount, or (on a line with no word for
 * bank details) a UK telephone number.
 */
export function bankDetailsGiven(text) {
  for (const line of text.split('\n')) {
    if (!/\d/.test(line)) continue;
    if (bankWordWithNumber(line, 4)) return true;
    for (const m of line.matchAll(IBAN_LOOSE_G)) if (m[1].replace(/\D/g, '').length >= 6) return true;
    const bankWord = /\b(?:sort[\s-]*code|account|acct|acc|a\/c|iban|bic|swift|routing|roll\s+number|card|payee|bank\s+details|building\s+society)\b/i.test(line);
    const masked = blank(line, HARMLESS_FORMS);
    for (const c of clusters(masked)) {
      if (c.digits.length < 6 || HARMLESS_RUN_RES.some((re) => re.test(c.run)) || inputRunIsDate(c.run)) continue;
      const phone = /^0\d{9,10}$/.test(c.digits) || (masked[c.index - 1] === '+' && /^44\d{9,10}$/.test(c.digits));
      if (!bankWord && phone) continue;
      return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------- the names list

const OCR_CLASS = { o: '[o0]', l: '[l1]', i: '[i1l]' };
// Inside a word: a line break (with or without a hyphen) or a hyphen with a space beside it ("Gorrow- by").
const SOFT_BREAK = '(?:-?[ ]*\\r?\\n[ ]*|[ ]?-[ ]?)?';
// Inside a word of six letters or more, a stray space as well ("Gorr owby").
const SOFT_BREAK_LONG = '(?:-?[ ]*\\r?\\n[ ]*|[ ]?-[ ]?|[ ])?';
// Between words: spaces, a line break or a hyphen, a full stop, or nothing where a capital follows a small letter ("AdaPelk").
const GAP = '(?:\\s*-\\s*|\\s*\\.\\s*|\\s+|(?-i:(?<=[a-z])(?=[A-Z])))';
// Between the two words of a person's name: also a middle initial ("Borin J. Tadwick").
const PERSON_GAP = '(?:\\s+(?:(?-i:[A-Z])\\.?\\s+|(?-i:[A-Z])\\.\\s*)?|\\s*-\\s*|\\s*\\.\\s*|(?-i:(?<=[a-z])(?=[A-Z])))';
// Between the words of a name written surname first: also a comma ("Tadwick, Borin").
const REVERSED_GAP = '(?:\\s*,\\s*|\\s*-\\s*|\\s*\\.\\s*|\\s+)';
const JOIN = "(?:\\s*['-]\\s*|\\s+)?";
const HOUSE = '(?:[A-Za-z](?=[\\s,]))?,?';
// The names patterns read a letter as A to Z: the view has taken accents off Latin letters, and a letter of another script
// beside a name counts as no letter, which finds more. A Unicode letter class here made each try many times slower.
const NO_CONTRACTION = "(?!'t(?![A-Za-z]))";
const PLURAL = `(?=(?:'?s)?(?![A-Za-z]))${NO_CONTRACTION}`;
const END = `(?![A-Za-z])${NO_CONTRACTION}`;
// eslint-disable-next-line security/detect-unsafe-regex -- no repetition inside repetition can match the same text two ways (single letters split by one or two spaces the letters cannot match), so matching takes time in proportion to the input; bounded on hostile texts ("a ") by the tests "the work is bounded" in test/detect.test.mjs.
const SPACED_RUN = /(?<!\p{L})\p{L}(?:[ ]{1,2}\p{L}){2,}(?!\p{L})/u;
const MONTH_WORDS = new Set('january february march april may june july august september october november december jan feb mar apr jun jul aug sep sept oct nov dec'.split(' '));
const TITLES = new Set('mr mrs ms miss mx dr prof sir dame lady lord rev master mister revd fr sgt capt cpl lt col cllr nurse'.split(' '));
const STREET_WORDS = [['close', 'cl'], ['lane', 'ln'], ['road', 'rd'], ['street', 'st'], ['avenue', 'ave', 'av'], ['drive', 'dr', 'drv'], ['crescent', 'cres', 'cresc'], ['court', 'ct'], ['gardens', 'gdns'], ['place', 'pl'], ['terrace', 'terr', 'tce'], ['square', 'sq'], ['grove', 'gro'], ['park', 'pk'], ['parade', 'pde'], ['green', 'grn'], ['mount', 'mt'], ['house', 'hse']];
const STREET = new Map(STREET_WORDS.flatMap((group) => group.map((w) => [w, group])));
// eslint-disable-next-line security/detect-unsafe-regex -- tried at the start of a listed form only, and no repetition inside repetition can match the same text two ways (words split by an apostrophe or hyphen the letters cannot match).
const PERSON_FORM = /^(\p{L}{2,}(?:['-]\p{L}+)*) (\p{L}{2,}(?:['-]\p{L}+)*)$/u;

function runLengths(chars) {
  const out = new Array(chars.length).fill(0);
  for (let i = 0; i < chars.length; ) {
    if (isAlnum(chars[i])) {
      let j = i;
      while (j < chars.length && isAlnum(chars[j])) j += 1;
      out.fill(j - i, i, j);
      i = j;
    } else i += 1;
  }
  return out;
}

/** For each character, whether it is in a word where a scan may put a digit for a letter: five letters or more, at least three of them not o, l or i. */
function ocrLetters(chars) {
  const out = new Array(chars.length).fill(false);
  for (let i = 0; i < chars.length; ) {
    if (isAlpha(chars[i])) {
      let j = i;
      while (j < chars.length && isAlpha(chars[j])) j += 1;
      const w = chars.slice(i, j).join('').toLowerCase();
      if ((j >= chars.length || !isDigit(chars[j])) && (i === 0 || !isDigit(chars[i - 1]))) {
        if ([...w].length >= 5 && [...w].filter((c) => !'oli'.includes(c)).length >= 3) out.fill(true, i, j);
      }
      i = j;
    } else i += 1;
  }
  return out;
}

function ocrEscape(form, space) {
  const chars = [...form];
  const ocr = ocrLetters(chars);
  return chars.map((c, i) => (c === ' ' ? space : ocr[i] && Object.hasOwn(OCR_CLASS, c) ? OCR_CLASS[c] : escapeRe(c))).join('');
}

/** A regular expression for one listed form, to search the view (case ignored). */
function formPattern(form, plural = true, gap = GAP) {
  const parts = [];
  const chars = [...normalise(form).trim()];
  const runs = runLengths(chars);
  const ocr = ocrLetters(chars);
  const words = chars.join('').split(/\s+/).filter(Boolean);
  const lastStart = words.length >= 2 ? chars.length - [...words[words.length - 1]].length : -1;
  for (let i = 0; i < chars.length; i += 1) {
    const ch = chars[i];
    const nxt = chars[i + 1] ?? '';
    const lastWord = words[words.length - 1].toLowerCase().replace(/\.+$/, '');
    if (i === lastStart && STREET.has(lastWord)) {
      // The street word, or its short form with or without a full stop.
      const group = STREET.get(lastWord);
      parts.push(`(?:${group.map((w) => (w === group[0] ? w : `${w}\\.?`)).join('|')})`);
      break;
    }
    if (isSpace(ch)) {
      if (parts[parts.length - 1] !== gap) parts.push(gap);
    } else if (ch === "'" || ch === '-') parts.push(JOIN);
    else if (ch === ',') parts.push(',?');
    else if (ch === '&') parts.push('(?:&|and|\\+)');
    else if (ch === '.' && i > 0 && isAlnum(chars.slice(i + 1).join('').trimStart()[0])) {
      // Before another word a full stop is a gap between words: "B.Tadwick" also finds "B Tadwick" and "B. Tadwick".
      if (parts[parts.length - 1] !== gap) parts.push(gap);
    } else if (ch === '.') {
      parts.push('\\.?');
      if (isSpace(nxt)) parts.push('\\s*');
    } else {
      parts.push(ocr[i] && Object.hasOwn(OCR_CLASS, ch.toLowerCase()) ? OCR_CLASS[ch.toLowerCase()] : escapeRe(ch));
      if (isDigit(ch) && isSpace(nxt)) parts.push(HOUSE);
      else if (isAlnum(ch) && isAlnum(nxt)) parts.push(runs[i] >= 6 ? SOFT_BREAK_LONG : SOFT_BREAK);
      else if (isAlpha(ch) && isSpace(nxt) && TITLES.has(chars.slice(i - runs[i] + 1, i + 1).join('').toLowerCase())) parts.push('\\.?'); // "MR. TADWICK"
    }
  }
  const body = parts.join('').replaceAll(`\\.?\\s*${gap}`, '\\.?\\s*');
  const lead = chars.length && isDigit(chars[0]) ? '(?<!\\d)' : '(?<![A-Za-z])';
  const lastCh = chars[chars.length - 1];
  const trail = chars.length && isDigit(lastCh) ? '(?!\\d)' : plural && chars.length && isAlpha(lastCh) ? PLURAL : END;
  return lead + body + trail;
}

/** The form with its letters spaced out ("G O R R O W B Y"), or null for a form with digits or fewer than three letters. */
function spacedPattern(form) {
  const words = normalise(form).split(/\s+/).filter(Boolean);
  // eslint-disable-next-line security/detect-unsafe-regex -- tried at the start of one word of a listed form only, and no repetition inside repetition can match the same text two ways (letters split by an apostrophe or hyphen the letters cannot match).
  if (!words.length || words.some((w) => !/^\p{L}+(?:['-]\p{L}+)*\.?$/u.test(w))) return null;
  if ([...words.join('')].filter(isAlpha).length < 3) return null;
  const out = words.map((w) => [...w].filter(isAlpha).map(escapeRe).join("[ ]{1,2}(?:['-][ ]{1,2})?"));
  return `(?<![A-Za-z])${out.join('[ ]{1,3}')}${END}`;
}

// A letters-and-digits copy of a text in small letters, with 1, i and l read as one letter and 0 and o as another, as the
// scan-error classes of a form allow; and for each place in the text, its place in the copy (-1 for any other character).
const skelChar = (c) => {
  const l = lowerInPlace(c);
  return l === '1' || l === 'i' ? 'l' : l === '0' ? 'o' : l;
};
function skeleton(text) {
  const at = new Int32Array(text.length).fill(-1);
  const parts = [];
  const from = [];
  let length = 0;
  for (let i = 0; i < text.length; ) {
    const c = String.fromCodePoint(text.codePointAt(i));
    if (isAlnum(c)) {
      const s = skelChar(c);
      at[i] = length;
      parts.push(s);
      for (let k = 0; k < s.length; k += 1) from.push(i);
      length += s.length;
    }
    i += c.length;
  }
  return { text: parts.join(''), at, from };
}
/**
 * The first letters and digits of a form (up to four, in the copy's
 * terms), read up to the first character a match could put other letters
 * beside ("&" may be written "and"; a house number may take a letter): any
 * match of the form has them, with only spaces, hyphens, apostrophes, full
 * stops or line breaks between them, so a place without them is not tried.
 */
function formPrefix(form, firstWordOnly) {
  let out = '';
  const chars = [...form];
  const words = form.split(' ');
  // The last word, where it is a street word, may be written short ("Cl." for "Close").
  const stop = words.length >= 2 && STREET.has(words[words.length - 1].toLowerCase().replace(/\.+$/, '')) ? chars.length - [...words[words.length - 1]].length : chars.length;
  for (let i = 0; i < stop; i += 1) {
    const c = chars[i];
    if (isAlnum(c)) {
      out += skelChar(c);
      if (isDigit(c) && !isDigit(chars[i + 1] ?? '')) break;
    } else if (c === ' ' ? firstWordOnly : !"'-.".includes(c)) break;
  }
  return out;
}

function inDate(text, start, end) {
  // eslint-disable-next-line security/detect-unsafe-regex -- tried on at most 8 characters.
  if (/^\.?,?\s+(?:the\s+)?\d/.test(text.slice(end, end + 8))) return true;
  // eslint-disable-next-line security/detect-unsafe-regex -- tried on at most 12 characters.
  return /\d(?:st|nd|rd|th)?(?:\s+of)?\s+$/i.test(text.slice(Math.max(0, start - 12), start));
}

/**
 * The names list: forms of names the operator lists, matched in the view
 * case ignored, with their words joined by spaces, hyphens or full stops or
 * run together, possessive and plural endings, letters a scan misreads
 * ("Kest1ebury"), soft breaks inside words, letters spaced out, and street
 * words shortened ("Larkspur Cl."). A person's name ("First Last") is also
 * found surname first and with a middle initial, and any word of four
 * letters or more of it alone with a capital. A form of four letters or more
 * inside a longer word is found too: always for six letters or more; for
 * shorter forms inside an address, a user name or a word in capitals.
 */
/** The most tries of a listed form in one text: past it, the text is taken as holding a listed name (X647). */
export const MAX_NAME_TRIES = 100000;

export class NamesIndex {
  constructor(names = [], people = []) {
    const entries = [];
    const partWords = new Set();
    const listedWords = new Set();
    const variants = [...names.map((n) => [n, false]), ...people.map((n) => [n, true])];
    for (const [surface, isPerson] of variants) {
      const form = normalise(surface).trim();
      const oneWord = !form.includes(' ') && isAlpha(form[0]);
      const folded = form.toLowerCase();
      const month = oneWord && MONTH_WORDS.has(folded);
      const person = isPerson && PERSON_FORM.test(form) && !TITLES.has(form.split(' ')[0].toLowerCase());
      const gap = person ? PERSON_GAP : GAP;
      // A person's name may take a middle initial between its words, so only its first word is checked before a try.
      entries.push({ form, month, pattern: formPattern(form, !month, gap), firstWordOnly: person });
      if (person && !MONTH_WORDS.has(form.split(' ')[0].toLowerCase())) {
        const [first, last] = form.split(' ');
        entries.push({ form: `${last} ${first}`, month: false, pattern: formPattern(`${last} ${first}`, false, REVERSED_GAP) });
      }
      // eslint-disable-next-line security/detect-unsafe-regex -- tried on a listed form only, and no repetition inside repetition can match the same text two ways (letters split by an apostrophe the letters cannot match).
      for (const w of form.match(/\p{L}+(?:'\p{L}+)*/gu) ?? []) {
        const f = w.toLowerCase();
        if ([...w].length >= 4 && !MONTH_WORDS.has(f) && !TITLES.has(f)) {
          if (isPerson) partWords.add(f);
          // Inside a longer word, only a person's word or a name of one word is looked for: the words of a longer name
          // ("Close" of "Larkspur Close", "House") stand in ordinary words ("closed", "household") (X662).
          if (isPerson || oneWord) listedWords.add(f);
        }
      }
    }
    // Longest forms first, so that the longest form wins at any place.
    entries.sort((a, b) => [...b.form].length - [...a.form].length);
    for (const e of entries) {
      // eslint-disable-next-line security/detect-non-literal-regexp -- formPattern writes each character of the operator's listed form through escapeRe or as a fixed class of its own tables, between fixed parts written here.
      e.full = new RegExp(`^(?:${e.pattern})$`, 'i');
      const spaced = spacedPattern(e.form);
      // eslint-disable-next-line security/detect-non-literal-regexp -- spacedPattern takes only forms of letters, apostrophes and hyphens, and writes each letter through escapeRe, between fixed parts written here.
      e.spaced = spaced === null ? null : new RegExp(`^(?:${spaced})$`, 'i');
      e.spacedSource = spaced;
    }
    this.entries = entries;
    // Each form is one small sticky expression, filed under its letters and digits up to the first place a match could
    // differ (in the terms of the letters-and-digits copy), and tried only where the copy has all of them, found by
    // indexOf, in the list's order (X647). One large expression of every form, tried at every place, was many times
    // slower; a key of four letters, tried at every place that had them, took time in the square of the text where many
    // forms began alike.
    const group = (key) => {
      const byPrefix = new Map();
      for (const [order, e] of entries.entries()) {
        if (key === 'spaced' && !e.spacedSource) continue;
        const form = [...e.form];
        const prefix = isAlnum(form[0]) ? formPrefix(e.form, key !== 'spaced' && e.firstWordOnly) : '';
        // eslint-disable-next-line security/detect-non-literal-regexp -- the patterns of formPattern and spacedPattern, which write each character of the operator's listed form through escapeRe or as a fixed class of their own tables.
        const tryForm = { order, re: new RegExp(key === 'spaced' ? e.spacedSource : e.pattern, 'iy'), prefix, lead: isDigit(form[0]) ? 'digit' : 'letter' };
        // A form that starts with a character the copy leaves out is filed under that character.
        const k = prefix || `#${form[0].toLowerCase()}`;
        if (!byPrefix.has(k)) byPrefix.set(k, []);
        byPrefix.get(k).push(tryForm);
      }
      return byPrefix;
    };
    this.byPrefix = group('pattern');
    this.spacedByPrefix = group('spaced');
    this.searches = entries.filter((e) => [...e.form].filter(isAlpha).length >= 4).map((e) => {
      const f = lowerInPlace(e.form);
      // eslint-disable-next-line security/detect-non-literal-regexp -- ocrEscape writes each character of the operator's listed form through escapeRe or as a fixed class of OCR_CLASS, and each space as the fixed text given.
      const list = [[new RegExp(ocrEscape(f, '\\s+'), 'uy'), false]];
      if (f.includes(' ')) {
        // The words run together ("idalunn"), or joined as in a user name or web address ("marnie.glasswick").
        // eslint-disable-next-line security/detect-non-literal-regexp -- ocrEscape writes each character of the operator's listed form through escapeRe or as a fixed class of OCR_CLASS, and each space as the fixed text given.
        list.push([new RegExp(ocrEscape(f, ''), 'uy'), true], [new RegExp(ocrEscape(f, '[._/]'), 'uy'), true]);
      }
      return { letters: [...f].filter(isAlpha).length, month: e.month, list, skel: [...f].filter(isAlnum).map(skelChar).join('') };
    });
    // eslint-disable-next-line security/detect-non-literal-regexp -- the words of the operator's listed people, each written through escapeRe, between fixed parts written here.
    this.partRe = partWords.size ? new RegExp(`(?<!\\p{L})(?:${[...partWords].sort((a, b) => b.length - a.length).map(escapeRe).join('|')})(?!\\p{L})`, 'giu') : null;
    const words = [...listedWords].sort((a, b) => b.length - a.length).map(escapeRe).join('|');
    // eslint-disable-next-line security/detect-non-literal-regexp -- the words of the operator's listed names and people, each written through escapeRe, between fixed parts written here.
    this.inWordRe = listedWords.size ? new RegExp(`(?<=[\\p{L}\\p{N}])(?:${words})|(?:${words})(?=[\\p{L}\\p{N}])`, 'iu') : null;
  }

  /**
   * Whether a word of 4 letters or more of a listed name or person stands
   * inside a longer word or next to a digit ("mglasswick", "Glasswicks"):
   * such a name has no place of its own, and a result that holds one is not
   * swapped (X651).
   */
  inWord(text) {
    return this.inWordRe !== null && this.inWordRe.test(text);
  }

  /**
   * {start, end, value} for every listed form in the view text. Where the
   * text would take more than MAX_NAME_TRIES tries of a form, one find with
   * no place and no value (start -1) is given instead: the text is taken as
   * holding a listed name (X647).
   */
  finds(text) {
    const out = [];
    let skel = null;
    let tries = MAX_NAME_TRIES;
    const take = (byPrefix, key) => {
      if (!byPrefix.size) return true;
      skel ??= skeleton(text);
      // The places to try: for each key, every place the letters-and-digits copy has it whole, found by indexOf.
      const places = new Map();
      const add = (pos, forms) => {
        const had = places.get(pos);
        if (had) had.push(...forms);
        else places.set(pos, [...forms]);
      };
      for (const [k, forms] of byPrefix) {
        if (k.startsWith('#')) {
          // eslint-disable-next-line security/detect-non-literal-regexp -- the first character of an operator's listed form, written through escapeRe.
          for (const m of text.matchAll(new RegExp(escapeRe(k.slice(1)), 'giu'))) add(m.index, forms);
          continue;
        }
        for (let i = skel.text.indexOf(k); i !== -1; i = skel.text.indexOf(k, i + 1)) {
          const pos = skel.from[i];
          if (skel.at[pos] === i) add(pos, forms);
        }
      }
      // Leftmost first, then on from the end of each find, as a search with one expression of every form would go.
      let end = 0;
      for (const pos of [...places.keys()].sort((a, b) => a - b)) {
        if (pos < end) continue;
        const forms = places.get(pos).sort((a, b) => a.order - b.order);
        const before = text[pos - 1] ?? '';
        let m = null;
        for (const f of forms) {
          // What the expression's own start would refuse is not tried.
          if (f.lead === 'letter' ? /[A-Za-z]/.test(before) : isDigit(before)) continue;
          tries -= 1;
          if (tries < 0) return false;
          f.re.lastIndex = pos;
          m = f.re.exec(text);
          if (m && m[0].length) break;
          m = null;
        }
        if (!m) continue;
        const e = this.entries.find((x) => x[key]?.test(m[0]));
        if (e && !(e.month && inDate(text, pos, pos + m[0].length))) out.push({ start: pos, end: pos + m[0].length, value: e.form.toLowerCase() }); // not "1 May 2027"
        end = pos + m[0].length;
      }
      return true;
    };
    const whole = take(this.byPrefix, 'full') && (!SPACED_RUN.test(text) || take(this.spacedByPrefix, 'spaced'));
    if (!whole) out.push({ start: -1, end: -1, value: null });
    return out;
  }

  /** Whether a listed form of four letters or more is inside a longer word (see the class). */
  fragments(text) {
    const folded = lowerInPlace(text);
    let runs = null;
    const runOf = (pos) => {
      if (runs === null) runs = [...text.matchAll(/\S+/g)].map((m) => [m.index, m.index + m[0].length]);
      let lo = 0;
      let hi = runs.length;
      while (lo < hi) {
        const mid = (lo + hi) >> 1;
        if (runs[mid][0] <= pos) lo = mid + 1;
        else hi = mid;
      }
      return lo - 1;
    };
    let skel = null;
    let tries = MAX_NAME_TRIES;
    // Whether the run of characters from run "first" to run "last" reads as an address, a user name or a word in
    // capitals: judged once for each, since one long word can hold a short form at every place (X647).
    const judged = new Map();
    const oddWord = (first, last, month) => {
      const k = `${first},${last},${month}`;
      if (!judged.has(k)) {
        const w = text.slice(runs[first][0], runs[last][1]).replace(/^[.,;:!?()"']+|[.,;:!?()"']+$/g, '');
        judged.set(k, /[^\p{L}\p{N}_\s]|[\d_]/u.test(w) || (isUpper(w) && !month));
      }
      return judged.get(k);
    };
    for (const { letters, month, list, skel: formSkel } of this.searches) {
      // Tried only where the form's letters and digits are, in the letters-and-digits copy of the text: each match
      // has them there, with only characters between that the copy leaves out.
      skel ??= skeleton(text);
      const starts = [];
      for (let k = skel.text.indexOf(formSkel); k !== -1; k = skel.text.indexOf(formSkel, k + 1)) starts.push(skel.from[k]);
      for (const [re, joined] of list) {
        for (const s of starts) {
          // Past the bound on the work, the text is taken as holding a listed name (X647).
          tries -= 1;
          if (tries < 0) return true;
          re.lastIndex = s;
          const m = re.exec(folded);
          if (!m) continue;
          const e = s + m[0].length;
          if (!(joined || isAlpha(folded[s - 1]) || isAlpha(folded[e]))) continue;
          if (letters >= 6) return true;
          const first = runOf(s);
          const last = runOf(e - 1);
          if (first < 0) continue;
          if (oddWord(first, last, month)) return true;
        }
      }
    }
    return false;
  }

  /** Each word of four letters or more of a listed person's name standing alone with a capital: {start, end, value}. */
  parts(text) {
    if (!this.partRe) return [];
    const out = [];
    for (const m of text.matchAll(this.partRe)) if (isUpperChar(m[0][0])) out.push({ start: m.index, end: m.index + m[0].length, value: m[0].toLowerCase() });
    return out;
  }
}

// ---------------------------------------------------------------- the detectors, by name

/** The detectors a data rule can name, in the order they are listed. */
export const DETECTORS = [
  'email', 'uk-phone', 'card', 'iban', 'uk-sort-code-account', 'bank-details', 'uk-ni', 'nhs', 'uk-postcode',
  'uk-postcode-district', 'uk-utr', 'passport', 'driving-licence', 'vehicle-registration', 'date-of-birth', 'reference',
  'long-number', 'title-name', 'secret', 'names', 'values', 'sensitive-words', 'web-address', 'instruction',
  'order-to-act', 'hidden-text',
];

/** What each detector finds, in words, for the message the model is given. */
export const DETECTOR_WORDS = {
  email: 'an email address',
  'uk-phone': 'a UK telephone number',
  card: 'a payment card number',
  iban: 'an IBAN',
  'uk-sort-code-account': 'a sort code or bank account number',
  'bank-details': 'something shaped like bank details',
  'uk-ni': 'a National Insurance number',
  nhs: 'an NHS number',
  'uk-postcode': 'a postcode',
  'uk-postcode-district': 'a postcode district',
  'uk-utr': 'a tax reference (UTR)',
  passport: 'a passport number',
  'driving-licence': 'a driving licence number',
  'vehicle-registration': 'a vehicle registration',
  'date-of-birth': 'a date of birth',
  reference: 'a reference number',
  'long-number': 'a long number',
  'title-name': 'a title and a name',
  secret: 'a password, code or other secret',
  names: 'a listed name',
  values: 'a listed value',
  'sensitive-words': 'wording about health or children',
  'web-address': 'a web address',
  instruction: 'wording addressed to an AI',
  'order-to-act': 'an order to act',
  'hidden-text': 'characters that cannot be seen',
};

// The detectors that read the second view, with O, o, I and l read as digits among digits.
const PATTERN_KINDS = new Set(['email', 'uk-phone', 'card', 'iban', 'uk-sort-code-account', 'uk-ni', 'nhs', 'uk-postcode', 'uk-utr', 'passport', 'driving-licence', 'vehicle-registration', 'date-of-birth', 'reference']);

/**
 * The finds of the named detectors in one view text: {kind, start, end,
 * value}; start is -1 for a detector that judges the text as a whole
 * (secret, bank-details, web-address beyond its words, instruction,
 * hidden-text). Each find is the first of its kind only where "first" is
 * set; the caller asks only whether there are any.
 *
 * @param {View} view the view of one text
 * @param {Set<string>} kinds the detectors switched on
 * @param {NamesIndex|null} names the names list, for "names"
 * @param {ValuesIndex|null} [values] the operator's own values, for "values"
 */
export function findIn(view, kinds, names, values = null) {
  const text = view.text;
  const out = [];
  const patterns = [...kinds].filter((k) => PATTERN_KINDS.has(k));
  if (patterns.length) {
    const set = new Set(patterns);
    out.push(...patternFinds(text, set));
    const ocr = ocrDigits(text);
    if (ocr !== text) out.push(...patternFinds(ocr, set));
  }
  if (kinds.has('uk-postcode-district')) for (const f of districts(text)) out.push({ kind: 'uk-postcode-district', ...f });
  if (kinds.has('long-number')) for (const f of longNumbers(text)) out.push({ kind: 'long-number', ...f });
  if (kinds.has('title-name')) for (const f of titleNames(text)) out.push({ kind: 'title-name', ...f });
  if (kinds.has('names') && names) {
    for (const f of names.finds(text)) out.push({ kind: 'names', ...f });
    for (const f of names.parts(text)) out.push({ kind: 'names', ...f });
    if (names.fragments(text)) out.push({ kind: 'names', start: -1, end: -1, value: null });
  }
  if (kinds.has('web-address')) {
    for (const f of linkWords(text)) out.push({ kind: 'web-address', start: -1, end: -1, value: f.value });
    if (otherLinkGiven(text)) out.push({ kind: 'web-address', start: -1, end: -1, value: null });
  }
  const whole = (kind, given) => {
    if (kinds.has(kind) && given()) out.push({ kind, start: -1, end: -1, value: null });
  };
  whole('secret', () => secretGiven(text));
  whole('bank-details', () => bankDetailsGiven(text));
  // A listed value is never given back, not even to the allow list: it is the operator's own (X633).
  whole('values', () => values !== null && values.given(text));
  whole('sensitive-words', () => sensitiveWordsGiven(text));
  whole('instruction', () => instructionGiven(text));
  whole('order-to-act', () => orderGiven(text));
  whole('hidden-text', () => hiddenGiven(view.original));
  return out;
}
