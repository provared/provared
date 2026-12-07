// The wire: one JSON-RPC message to a line, as the stdio transport of the
// Model Context Protocol frames it (specification 2026-07-28, "stdio":
// "Messages are delimited by newlines, and MUST NOT contain embedded
// newlines"). This file reads lines from a stream, reads each line strictly,
// and says what kind of message it is. It sends nothing and decides nothing.

/** The longest line the executor reads, in bytes: 16 MiB. A longer one is refused, or dropped, not read. */
export const MAX_LINE_BYTES = 16 * 1024 * 1024;

/** JSON-RPC error codes the executor itself answers with. The standard ones first; then its own, outside the reserved range (-32768 to -32000), as the specification asks. */
export const CODES = Object.freeze({
  parse: -32700,
  invalidRequest: -32600,
  methodNotFound: -32601,
  invalidParams: -32602,
  // The server's list of tools could not be read, so it was not handed on.
  internal: -32603,
  // The executor's own: a receipt could not be written, so the call was not taken.
  notRecorded: 1001,
  // The tool server gave no answer within the time allowed, or ended before it answered.
  noAnswer: 1002,
});

/** The refusal of a message with a member name written with an escape, on a Node.js whose reader fails the start's test (X576). */
export const NAME_ESCAPED = 'A member name is written with an escape (a backslash in the name), which the JSON reader of this Node.js may read as another name, so the executor does not read the message. Write each name without escapes (letters beyond ASCII as UTF-8); a name that holds a quote mark, a backslash or a control character cannot be written so, and for it the executor must run on a Node.js whose JSON reader passes its test.';

/**
 * Split a readable stream into lines. Each whole line (without its line
 * feed, and without one carriage return before it) is handed to "onLine"
 * as a Buffer. A line longer than "limit" is handed to "onTooLong" once,
 * with its length so far, and the rest of it is dropped until its end.
 * "onEnd" is called when the stream ends, with any last bytes that had no
 * line feed (handed to "onLine" first, if there are any).
 */
export function readLines(stream, { onLine, onTooLong, onEnd, limit = MAX_LINE_BYTES }) {
  let pieces = [];
  let held = 0;
  let dropping = false;
  stream.on('data', (chunk) => {
    let start = 0;
    for (;;) {
      const at = chunk.indexOf(0x0a, start);
      if (at === -1) {
        const rest = chunk.subarray(start);
        if (dropping || rest.length === 0) break;
        held += rest.length;
        if (held > limit) {
          dropping = true;
          pieces = [];
          onTooLong(held);
          held = 0;
          break;
        }
        pieces.push(rest);
        break;
      }
      const piece = chunk.subarray(start, at);
      start = at + 1;
      if (dropping) {
        dropping = false;
        continue;
      }
      held += piece.length;
      if (held > limit) {
        pieces = [];
        onTooLong(held);
        held = 0;
        continue;
      }
      pieces.push(piece);
      let line = pieces.length === 1 ? pieces[0] : Buffer.concat(pieces);
      pieces = [];
      held = 0;
      if (line.length > 0 && line[line.length - 1] === 0x0d) line = line.subarray(0, line.length - 1);
      onLine(line);
    }
  });
  stream.on('end', () => {
    if (!dropping && pieces.length > 0) {
      let line = Buffer.concat(pieces);
      if (line.length > 0 && line[line.length - 1] === 0x0d) line = line.subarray(0, line.length - 1);
      pieces = [];
      held = 0;
      onLine(line);
    }
    onEnd();
  });
  stream.on('error', () => onEnd());
}

/**
 * Names that some readers take as one: the same once put in small letters,
 * then capitals, then small letters again (so "ID" and "id", the long s
 * and "s", the Kelvin sign and "k"), as the gateway folds them. This is
 * wider than capitals alone: it also makes one of the sharp s and "ss", of
 * the dotless i, the dotted capital I and "i", and of the ligatures (ff, fi,
 * fl, ffi, ffl, st) and their letters. It errs on the side of refusing.
 */
export function foldName(name) {
  return name.toLowerCase().toUpperCase().toLowerCase().replace(/i̇/g, 'i');
}

/**
 * The first member name given twice in one object of a JSON text, or null.
 * With "fold", two names that foldName makes one count as one name. The
 * text must already be known to be JSON (JSON.parse accepted it).
 */
export function repeatedName(text, fold = false) {
  const stack = [];
  let expectKey = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '{') {
      stack.push(new Set());
      expectKey = true;
    } else if (c === '[') {
      stack.push(null);
      expectKey = false;
    } else if (c === '}' || c === ']') {
      stack.pop();
      expectKey = false;
    } else if (c === ',') {
      expectKey = stack.at(-1) instanceof Set;
    } else if (c === ':') {
      expectKey = false;
    } else if (c === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      if (expectKey) {
        const key = JSON.parse(text.slice(i, j + 1));
        const names = stack.at(-1);
        const seen = fold ? foldName(key) : key;
        if (names.has(seen)) return key;
        names.add(seen);
        expectKey = false;
      }
      i = j;
    }
  }
  return null;
}

/**
 * The first name of an object that is not one of "names" as written, yet
 * is one of them once folded (foldName): "Name" or "NAME" for "name". Null
 * where there is none. A reader that ignores capitals would take such a
 * member for the one the executor reads, and the executor would not.
 */
export function misspelt(object, names) {
  const folded = new Set(names.map(foldName));
  for (const key of Object.keys(object)) {
    if (!names.includes(key) && folded.has(foldName(key))) return key;
  }
  return null;
}

/**
 * The first member name that, once folded (foldName), is given twice in
 * one object within the value of the top-level "params" of a JSON object
 * text, or null. It walks the text as it came and calls nothing that calls
 * itself, so that no depth of nesting can overflow the stack. The text must
 * already be known to be JSON with no name given twice exactly.
 */
export function foldedInParams(text) {
  const stack = [];
  let expectKey = false;
  let inside = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '{') {
      stack.push(new Set());
      expectKey = true;
    } else if (c === '[') {
      stack.push(null);
      expectKey = false;
    } else if (c === '}' || c === ']') {
      stack.pop();
      expectKey = false;
    } else if (c === ',') {
      expectKey = stack.at(-1) instanceof Set;
    } else if (c === ':') {
      expectKey = false;
    } else if (c === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      if (expectKey) {
        const key = JSON.parse(text.slice(i, j + 1));
        if (stack.length === 1) inside = key === 'params';
        else if (inside) {
          const names = stack.at(-1);
          const seen = foldName(key);
          if (names.has(seen)) return key;
          names.add(seen);
        }
        expectKey = false;
      }
      i = j;
    }
  }
  return null;
}

/** The members of a JSON-RPC message. A message with any other member at its top level is refused. */
const MEMBERS = new Set(['jsonrpc', 'id', 'method', 'params', 'result', 'error']);

/** The members of "params" that the executor itself reads, by method: each must be spelt exactly. */
const READ_IN_PARAMS = new Map([
  ['tools/call', ['name', 'arguments', '_meta']],
  ['notifications/cancelled', ['requestId']],
]);

/** The methods the executor itself acts on (a call it checks, a list it filters, a session it begins, a cancellation it renames). A method of the agent's that is one of them once folded (foldName), and is not written so, is refused: a server that reads a method without regard to capitals would act on it, and the executor would pass it by (X253). */
const READ_METHODS = ['tools/call', 'tools/list', 'initialize', 'notifications/cancelled', 'server/discover'];
/** The methods the executor acts on only where the settings name "pins" (DESIGN.md, section 17): with "pins", the same refusal holds for them (X607). */
const PINNED_READ_METHODS = ['prompts/list', 'prompts/get', 'resources/list', 'resources/read', 'resources/templates/list'];

const SAFE = BigInt(Number.MAX_SAFE_INTEGER);

/**
 * The first whole-number literal in a JSON text that lies outside what every
 * reader holds exactly (beyond 2^53 - 1 either way), or null. Two readers
 * would hold such a number differently (as a float, as a big integer, or
 * refused), so the executor refuses the line. The text must already be
 * known to be JSON.
 */
export function unsafeInteger(text) {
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
      if (/^-?[0-9]+$/.test(token)) {
        const magnitude = BigInt(token.startsWith('-') ? token.slice(1) : token);
        if (magnitude > SAFE) return token;
      }
      i = j - 1;
    }
  }
  return null;
}

/** Whether a value is a JSON-RPC id: text, or a whole number (the specification: "a string or integer ID", never null). */
export function isId(value) {
  return typeof value === 'string' || (typeof value === 'number' && Number.isInteger(value));
}

/** One key for a Map, for an id of either kind, so that 1 and "1" stay apart. */
export function idKey(id) {
  return `${typeof id}:${id}`;
}

/**
 * Read one line as a JSON-RPC message, strictly. Gives
 * {kind, message, text} or {refused: {code, message}, id}: "kind" is
 * "request" (a method and an id), "notification" (a method and no id) or
 * "response" (a result or an error and an id). Refused: text that is not
 * UTF-8 or not JSON; a list (a batch could carry a tools/call past the
 * executor to a server that still reads batches); anything but an object
 * with "jsonrpc": "2.0"; a member name given twice anywhere in the message
 * (two readers may take the first or the last, so the method the executor
 * reads could differ from the one the server acts on); an id that is not
 * text or a whole number; a message that is neither request, notification
 * nor response; a member at the top level other than "jsonrpc", "id",
 * "method", "params", "result" and "error" (a reader that ignores capitals
 * takes "Method" for "method", so a message with both, or with "Method"
 * beside a result, is one message to the executor and another to such a
 * reader). With "strictNumbers" (the default, for the agent's lines) three
 * more are refused: a whole number beyond 2^53 - 1 anywhere in the line;
 * "params" that hold, in one object at any depth, two names that are one
 * once folded (foldName); and, in the "params" of a tools/call or of a
 * notifications/cancelled, a name that is one of those the executor reads
 * once folded but is not written as the executor reads it ("Arguments").
 * The server's lines are read without those three, and handed on as raw
 * bytes. "elements" is the most elements a message may hold (MAX_ELEMENTS
 * by default, for the agent's lines and the server's alike): a message past
 * it is refused before it is read. With "pinned" (the settings name "pins"),
 * a method that is one of the five only pins act on once folded, and is not
 * written so, is refused too (X607).
 */
export function readMessage(line, options) {
  try {
    return readStrictly(line, options);
  } catch {
    // No line is known to reach this. It is here so that no line, whatever it holds, can end the executor from where its lines are read.
    return { refused: { code: CODES.invalidRequest, message: 'The message could not be read.' }, id: null };
  }
}

/**
 * The most levels of nesting, of objects and lists together, in a message
 * the executor reads: the message itself is the first. A deeper message is
 * refused where the agent sent it, and is a line the executor cannot read
 * where the server did.
 */
export const MAX_DEPTH = 256;

/**
 * The most elements, list items and member names together at every depth,
 * in one message, an agent's or a server's. A message of many small
 * elements costs far more memory once read than its bytes, so the count is
 * taken from the text, before it is read. 100,000 is well past what a tool's
 * arguments hold, and keeps what one message can cost when read to a few
 * tens of MiB. A server's message past it is not read: a call's answer is
 * then handed on as it came, its receipt saying it could not be read; a
 * tools/list that is to be filtered is answered with an error (X453).
 */
export const MAX_ELEMENTS = 100_000;

/**
 * The characters a terminal may show as nothing, or that change how it
 * shows the text around them (X523, widened by X587): a format character
 * (Cf: U+00AD, U+200B to U+200F, U+202A to U+202E, U+2066 to U+2069,
 * U+FEFF, the tag characters and the like), a line or paragraph separator
 * (Zl, Zp), half of a surrogate pair alone (Cs), a mark drawn on the
 * character before it (Mn, Me: the variation selectors U+FE00 to U+FE0F
 * and U+E0100 to U+E01EF, and U+034F, among them), a space other than
 * U+0020 (Zs: U+00A0 and U+3000 among them), a code point Unicode marks as
 * shown as nothing (Default_Ignorable_Code_Point: the fillers U+115F,
 * U+1160, U+3164 and U+FFA0 among them), and the blank braille pattern
 * U+2800. Each matches one character. With DEL and the C1 controls, as
 * escapeUnseen writes them.
 */
const UNSEEN = /[\x7f-\x9f\p{Cf}\p{Zl}\p{Zp}\p{Cs}\p{Mn}\p{Me}\p{Default_Ignorable_Code_Point}\u{2800}]|(?! )\p{Zs}/gu;
const escapeOne = (c) => [...Array(c.length).keys()].map((k) => `\\u${c.charCodeAt(k).toString(16).padStart(4, '0')}`).join('');

/** A text for the terminal or the log: each control character (C0, DEL, C1) and each character UNSEEN names written as \u and four hex digits, as JSON would (X517, X523, X587). */
export function printable(text) {
  let out = '';
  for (const c of String(text)) out += c.codePointAt(0) < 0x20 ? escapeOne(c) : c;
  return out.replace(UNSEEN, escapeOne);
}

/**
 * A JSON text with each character UNSEEN names written as \u escapes (X562,
 * X587). They can stand only inside strings, so the parsed value, and with
 * it every fingerprint, is the same; a person who opens the file sees them.
 * The C0 controls are left as they are: JSON escapes those inside strings,
 * and the line ends between members are its own.
 */
export function escapeUnseen(text) {
  return text.replace(UNSEEN, escapeOne);
}

/**
 * One walk of a text: whether it is nested more than "depth" levels deep,
 * and whether it holds more than "elements" elements (each item of a list
 * and each member name of an object, at every depth), {deep, many}: it
 * stops at the first of the two limits it passes. It calls nothing
 * that calls itself, and stops at the end of the text whatever the text
 * is, so it may be given a text not yet known to be JSON; the answer is
 * then of no meaning, but it comes. Where it passes both limits it also
 * gives "elements", the number it counted.
 */
export function walkText(text, { depth: maxDepth = Infinity, elements: maxElements = Infinity } = {}) {
  let depth = 0;
  let elements = 0;
  // Just after "[" or "{": the next value or name, if any, is the first of its list or object.
  let fresh = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === ' ' || c === '\t' || c === '\n' || c === '\r') continue;
    if (fresh && c !== ']' && c !== '}') elements += 1;
    fresh = false;
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      i = j;
    } else if (c === '{' || c === '[') {
      depth += 1;
      fresh = true;
      if (depth > maxDepth) return { deep: true, many: false };
    } else if (c === '}' || c === ']') depth -= 1;
    else if (c === ',' && depth > 0) elements += 1;
    if (elements > maxElements) return { deep: false, many: true };
  }
  return { deep: false, many: false, elements };
}

/** Whether a JSON text is nested more than "limit" levels deep. It walks the text and calls nothing that calls itself. */
export function deeperThan(text, limit) {
  return walkText(text, { depth: limit }).deep;
}

/** The id a refusal may be answered under: the top-level "id" of the text, where it is there once, is text or a whole number, and is a number every reader holds exactly; else null. */
function answerableId(text) {
  const at = topLevelId(text);
  if (!at || !isId(at.value) || unsafeInteger(text.slice(at.start, at.end)) !== null) return null;
  return at.value;
}

/**
 * A message from the tool server, read as strictly as readMessage reads
 * one, save that a whole number beyond 2^53 - 1 is taken (a result may hold
 * one; X51) and that a request or a notification with "params": null is
 * read as one with no params (X566). Every message of the server's that
 * reaches the agent is read here first, and then written afresh
 * (writtenAgain).
 */
export function readServerMessage(line) {
  return readMessage(line, { strictNumbers: false, nullParams: true });
}

/**
 * The executor's own text of a message it read strictly: written afresh
 * from what was read, every number as the sender wrote it (JSON.rawJSON, as
 * X51), with "id" put in place of the sender's where it is given, without a
 * "params" of null, and one line (oneLine). "text" is the text readMessage
 * or readServerMessage gave. So no byte the server wrote goes on as it was
 * written: what is not JSON's one way of writing the value it read (white
 * space, a carriage return between values, a second value after the first)
 * is not in it (X566).
 */
export function writtenAgain(text, id) {
  return oneLine(JSON.stringify(valueAgain(text, id)));
}

/** The value writtenAgain writes: "text" read again with every number as written, "id" put in, a "params" of null left out. Throws as JSON.parse does. */
function valueAgain(text, id) {
  const value = exactValue(text);
  if (id !== undefined) value.id = id;
  if (Object.hasOwn(value, 'method') && value.params === null) delete value.params;
  return value;
}

/** A JSON text read with every number kept as written (JSON.rawJSON, X51). Throws as JSON.parse does. */
export function exactValue(text) {
  return JSON.parse(text, (k, v, context) => (typeof v === 'number' ? JSON.rawJSON(context.source) : v));
}

/**
 * Whether two JSON values are the same value, as RFC 8785 would write them
 * (X567): the same type; numbers equal as numbers (a number kept as written
 * with JSON.rawJSON counts as the number it reads as, and -0 as 0); texts
 * equal; lists of the same length, item by item; objects with the same set
 * of names, the order not counting, name by name. It walks with a list of
 * its own and calls nothing that calls itself.
 */
export function sameJson(a, b) {
  const plain = (v) => (v !== null && typeof v === 'object' && JSON.isRawJSON(v) ? Number(v.rawJSON) : v);
  const pairs = [[a, b]];
  while (pairs.length > 0) {
    const [first, second] = pairs.pop();
    const x = plain(first);
    const y = plain(second);
    if (x === null || y === null || typeof x !== 'object' || typeof y !== 'object') {
      if (x !== y) return false;
      continue;
    }
    if (Array.isArray(x) !== Array.isArray(y)) return false;
    if (Array.isArray(x)) {
      if (x.length !== y.length) return false;
      for (let i = 0; i < x.length; i++) pairs.push([x[i], y[i]]);
      continue;
    }
    const names = Object.keys(x);
    if (names.length !== Object.keys(y).length) return false;
    for (const name of names) {
      if (!Object.hasOwn(y, name)) return false;
      pairs.push([x[name], y[name]]);
    }
  }
  return true;
}

/**
 * The executor's own text of a message for the agent, checked (X567):
 * "value" written on one line, then read back with the strict reader of the
 * server's messages, and given only where what is read back is the same
 * value as "expected" (by default "value" itself: the value the receipt, or
 * the filter, used). Null where it is not, where the reader refuses it, or
 * where anything throws: the message is then one the executor could not
 * read. "value" itself is compared with "expected" first, with no reading
 * between, so that a reader at fault cannot make a difference look like
 * none. A sound JSON reader always reads back what JSON.stringify wrote;
 * this holds the executor to it on a reader that does not.
 */
export function agentText(value, expected = value) {
  try {
    if (expected !== value && !sameJson(value, expected)) return null;
    const out = oneLine(JSON.stringify(value));
    const again = readServerMessage(Buffer.from(out));
    return !again.refused && sameJson(again.message, expected) ? out : null;
  } catch {
    return null;
  }
}

/**
 * writtenAgain, checked (X567): the message "read" (as readServerMessage
 * gave it: its text and the value read from it, which a receipt or a filter
 * uses) written again under "id" where it is given, and read back; its text
 * where that is the value read, with "id" in place of the sender's, and
 * null otherwise, or where anything throws.
 */
export function writtenChecked(read, id) {
  try {
    return agentText(valueAgain(read.text, id), id === undefined ? read.message : { ...read.message, id });
  } catch {
    return null;
  }
}

let readerChecks = 0;

/**
 * The start's test of the JSON reader (X571), the second re-check's cases 1
 * and 8. Node.js 24.19.0 reads a member name written with an escape as a
 * name it saw before in that place, so that one text read twice can give
 * two values; 24.22.3 does not. Case 1: an object whose second name is one
 * backslash, then one with the same first name whose second name is "b"
 * written as an escape, which must come back as "b". Case 8: one text,
 * read twice, must give the value it holds both times. Gives null where
 * the reader passes, or the warning to log. Each case uses a first name
 * of its own, so that no earlier reading has set the reader up for it.
 */
export function jsonReaderFault() {
  const fresh = () => `provared-reader-test-${process.pid}-${readerChecks++}`;
  const warning = `This Node.js (${process.version}) reads one JSON text in two ways: a member name written with an escape (a backslash in the name, such as \\u00fc) can be read as a name seen before in that place, in any text or object of this process, an earlier part of the same message among them. So on it the executor reads no message, the agent's or the server's, in which a member name is written with an escape: such a line of the agent's is refused, such an answer to a call is one the executor could not read (1002, and its receipt says so), and such a request or notification of the server's is dropped and logged. A message of the server's with U+2028, U+2029 or U+0085 in a member name is not handed on either: the executor writes those characters as escapes and reads its own text back, so it is taken as one read in two ways. A name that holds a quote mark, a backslash or a control character cannot be written without an escape, so a message with such a name cannot be sent at all. Other messages are read as on a Node.js without the fault, as far as the fault is known. Use a Node.js that passes this test.`;
  try {
    const one = fresh();
    JSON.parse(`{"${one}":1,"\\\\":2}`);
    const caseOne = JSON.stringify(JSON.parse(`{"${one}":1,"\\u0062":2}`)) === JSON.stringify({ [one]: 1, b: 2 });
    const eight = fresh();
    const text = `[{"${eight}":1,"\\u0062":2},{"${eight}":1,"\\\\":2}]`;
    const want = JSON.stringify([{ [eight]: 1, b: 2 }, { [eight]: 1, '\\': 2 }]);
    const first = JSON.stringify(JSON.parse(text));
    const second = JSON.stringify(JSON.parse(text));
    return caseOne && first === want && second === want ? null : warning;
  } catch (e) {
    return `${warning} (The test itself failed: ${e.message}.)`;
  }
}

/** Whether messages with a member name written with an escape are refused in this process (X576): set once the start's test of the reader fails, and never unset, since the fault is the Node.js's. */
let namesEscapedRefused = false;

/**
 * The start's test of the JSON reader (jsonReaderFault), and what follows
 * from it (X576): where it fails, from then on in this process no message
 * is read, the agent's or the server's, in which a member name is written
 * with an escape. The fault known today misreads only such names, so what
 * is read is then what was written. Gives null where the reader passes, or
 * the warning to log. Every start calls it: stdio, HTTP, the tools command.
 */
export function testReader() {
  const fault = jsonReaderFault();
  if (fault !== null) namesEscapedRefused = true;
  return fault;
}

/** Whether this process reads no message with a member name written with an escape (X576): true once testReader has found the fault. For tests, "on" sets it, and the earlier value is given back. */
export function refusingEscapedNames(on) {
  const was = namesEscapedRefused;
  if (typeof on === 'boolean') namesEscapedRefused = on;
  return was;
}

/**
 * Whether a JSON text holds a member name written with an escape: a
 * backslash between the quotes of a name, at any depth (X576). It walks the
 * text once and calls nothing that calls itself; a string that is a value,
 * not a name, does not count. The text must already be known to be JSON.
 */
export function escapedName(text) {
  const stack = [];
  let expectKey = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '{') {
      stack.push(true);
      expectKey = true;
    } else if (c === '[') {
      stack.push(false);
      expectKey = false;
    } else if (c === '}' || c === ']') {
      stack.pop();
      expectKey = false;
    } else if (c === ',') {
      expectKey = stack.at(-1) === true;
    } else if (c === ':') {
      expectKey = false;
    } else if (c === '"') {
      let j = i + 1;
      let escape = false;
      while (j < text.length && text[j] !== '"') {
        if (text[j] === '\\') {
          escape = true;
          j += 2;
        } else j += 1;
      }
      if (expectKey && escape) return true;
      expectKey = false;
      i = j;
    }
  }
  return false;
}

function readStrictly(line, { strictNumbers = true, elements = MAX_ELEMENTS, nullParams = false, pinned = false } = {}) {
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(line);
  } catch {
    return { refused: { code: CODES.parse, message: 'The line is not text in UTF-8.' }, id: null };
  }
  // One walk of the text, before it is read: a message nested too deeply, or of too many elements, is refused before anything of it is built. Nothing after this point, here or in what uses the message, has to walk a value deeper than MAX_DEPTH: much that walks a value calls itself once for each level, and would overflow the stack.
  const walked = walkText(text, { depth: MAX_DEPTH, elements });
  if (walked.deep) return { refused: { code: CODES.invalidRequest, message: `The message is nested more than ${MAX_DEPTH} levels deep, which the executor does not read.` }, id: answerableId(text) };
  if (walked.many) return { refused: { code: CODES.invalidRequest, message: `The message holds more than ${elements.toLocaleString('en-GB')} elements (list items and member names together), which the executor does not read.` }, id: answerableId(text) };
  let message;
  try {
    message = JSON.parse(text);
  } catch {
    return { refused: { code: CODES.parse, message: 'The line is not JSON.' }, id: null };
  }
  if (Array.isArray(message)) return { refused: { code: CODES.invalidRequest, message: 'A list of messages (a batch) is not accepted: one message to a line.' }, id: null };
  if (!message || typeof message !== 'object') return { refused: { code: CODES.invalidRequest, message: 'A message is a JSON object.' }, id: null };
  // On a Node.js whose reader fails the start's test, a name written with an escape may have been read as another (X576): the message is not read. "logCode" is the word the log gives in place of the JSON-RPC code.
  if (namesEscapedRefused && escapedName(text)) return { refused: { code: CODES.invalidRequest, message: NAME_ESCAPED, logCode: 'name-escaped' }, id: answerableId(text) };
  const repeated = repeatedName(text);
  // These two refusals name the request where its id can be found, so that a client is not left waiting for an answer.
  if (repeated !== null) return { refused: { code: CODES.invalidRequest, message: 'A member name is given twice in one object of the message, which two readers may read differently.' }, id: answerableId(text) };
  if (strictNumbers && unsafeInteger(text) !== null) return { refused: { code: CODES.invalidRequest, message: 'The message holds a whole number beyond 9,007,199,254,740,991, which two readers may hold differently.' }, id: answerableId(text) };
  const id = Object.hasOwn(message, 'id') ? message.id : undefined;
  const knownId = isId(id) ? id : null;
  if (Object.keys(message).some((name) => !MEMBERS.has(name))) return { refused: { code: CODES.invalidRequest, message: 'The message has a member at its top level other than "jsonrpc", "id", "method", "params", "result" and "error", written exactly so. A reader that ignores capitals may take such a member for one of them, so the message is not read.' }, id: knownId };
  if (strictNumbers && message.params !== null && typeof message.params === 'object' && !Array.isArray(message.params)) {
    // The text is walked as it came, and not written afresh, so that no depth of nesting can overflow the stack.
    if (foldedInParams(text) !== null) return { refused: { code: CODES.invalidRequest, message: 'The params hold two member names in one object that differ only in capitals, or in letters that some readers take as the same, which two readers may read differently.' }, id: knownId };
    const read = READ_IN_PARAMS.get(message.method);
    if (read && misspelt(message.params, read) !== null) return { refused: { code: CODES.invalidRequest, message: `The params hold a member whose name differs only in capitals, or in letters that some readers take as the same, from one the executor reads (${read.join(', ')}), which two readers may read differently.` }, id: knownId };
  }
  if (message.jsonrpc !== '2.0') return { refused: { code: CODES.invalidRequest, message: 'The message does not say "jsonrpc": "2.0".' }, id: knownId };
  if (id !== undefined && !isId(id)) return { refused: { code: CODES.invalidRequest, message: 'The id must be text or a whole number.' }, id: null };
  const hasMethod = Object.hasOwn(message, 'method');
  const hasResult = Object.hasOwn(message, 'result');
  const hasError = Object.hasOwn(message, 'error');
  if (hasMethod) {
    if (typeof message.method !== 'string') return { refused: { code: CODES.invalidRequest, message: 'The method must be text.' }, id: knownId };
    if (hasResult || hasError) return { refused: { code: CODES.invalidRequest, message: 'A message with a method carries no result or error.' }, id: knownId };
    const acted = pinned ? [...READ_METHODS, ...PINNED_READ_METHODS] : READ_METHODS;
    if (strictNumbers && misspelt({ [message.method]: true }, acted) !== null) return { refused: { code: CODES.invalidRequest, message: `The method differs only in capitals, or in letters that some readers take as the same, from one the executor acts on (${acted.join(', ')}), which two readers may read differently.` }, id: knownId };
    // A server's "params": null is read as no params (X566); an agent's is refused.
    if (nullParams && message.params === null) delete message.params;
    if (Object.hasOwn(message, 'params') && (message.params === null || typeof message.params !== 'object' || Array.isArray(message.params))) {
      return { refused: { code: CODES.invalidRequest, message: 'The params must be an object.' }, id: knownId };
    }
    return { kind: id === undefined ? 'notification' : 'request', message, text };
  }
  if (id === undefined || hasResult === hasError) return { refused: { code: CODES.invalidRequest, message: 'A message is a request, a notification or a response.' }, id: knownId };
  return { kind: 'response', message, text };
}

/**
 * The span of the value of the top-level "id" member of a JSON object text:
 * {start, end, value} (value as JSON.parse reads it), or null where the text
 * does not begin with an object or has no top-level "id". It walks the text
 * once, skipping strings and nested values, so it works on a line that
 * JSON.parse would refuse elsewhere (a repeated name deeper in). A text
 * with "id" more than once at the top level gives null: two readers could
 * take either, so the executor matches it with nothing.
 */
export function topLevelId(text) {
  let i = 0;
  while (i < text.length && ' \t\r\n'.includes(text[i])) i++;
  if (text[i] !== '{') return null;
  i++;
  const skipSpace = () => {
    while (i < text.length && ' \t\r\n'.includes(text[i])) i++;
  };
  const stringEnd = (from) => {
    let j = from + 1;
    while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
    return j + 1;
  };
  const valueEnd = (from) => {
    const c = text[from];
    if (c === '"') return stringEnd(from);
    if (c === '{' || c === '[') {
      let depth = 0;
      let j = from;
      while (j < text.length) {
        const d = text[j];
        if (d === '"') j = stringEnd(j);
        else {
          if (d === '{' || d === '[') depth++;
          else if (d === '}' || d === ']') {
            depth--;
            if (depth === 0) return j + 1;
          }
          j++;
        }
      }
      return j;
    }
    let j = from;
    while (j < text.length && !',}] \t\r\n'.includes(text[j])) j++;
    return j;
  };
  let found = null;
  for (;;) {
    skipSpace();
    if (text[i] === '}' || i >= text.length) return found;
    if (text[i] !== '"') return null;
    const keyEnd = stringEnd(i);
    let key;
    try {
      key = JSON.parse(text.slice(i, keyEnd));
    } catch {
      return null;
    }
    i = keyEnd;
    skipSpace();
    if (text[i] !== ':') return null;
    i++;
    skipSpace();
    const start = i;
    const end = valueEnd(start);
    if (key === 'id') {
      if (found) return null;
      let value;
      try {
        value = JSON.parse(text.slice(start, end));
      } catch {
        return null;
      }
      found = { start, end, value };
    }
    i = end;
    skipSpace();
    if (text[i] === ',') i++;
    else if (text[i] === '}') return found;
    else return null;
  }
}

/**
 * The text with its top-level "id" value replaced by "newId", and nothing
 * else changed: numbers and spellings elsewhere survive as the sender wrote
 * them. Null where the text has no top-level "id".
 */
export function spliceId(text, newId) {
  const at = topLevelId(text);
  if (!at) return null;
  return `${text.slice(0, at.start)}${JSON.stringify(newId)}${text.slice(at.end)}`;
}

/**
 * The text of a JSON message, made one line for a reader that takes the
 * bytes as UTF-8, and still the same JSON. (A reader that takes them as
 * another encoding may still cut a line inside a character beyond ASCII:
 * inside a text, so it can spoil a message and cannot hide a call.) A line feed or a carriage return between
 * its values (in JSON they can stand nowhere else) becomes a space; U+0085,
 * U+2028 and U+2029 (in JSON they can stand only inside a text) are
 * written as the escapes \u0085, \u2028 and \u2029. The text must already
 * be known to be JSON. Why: a tool server that ends a line at more than
 * the line feed (node:readline ends one at a bare carriage return, U+2028
 * and U+2029) would cut one message into several, and read a piece of it
 * as a message of its own.
 */
export function oneLine(text) {
  if (!/[\n\r\u0085\u2028\u2029]/.test(text)) return text;
  return text.replace(/[\n\r]/g, ' ').replace(/[\u0085\u2028\u2029]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

/** A response, as the text of one message (no line feed). */
export function responseText(id, body) {
  return JSON.stringify({ jsonrpc: '2.0', id, ...body });
}

/** A response, as one line with its line feed, as a Buffer. */
export function responseLine(id, body) {
  return Buffer.from(`${responseText(id, body)}\n`);
}

/** A notification, as one line with its line feed, as a Buffer. */
export function notificationLine(method, params) {
  return Buffer.from(`${JSON.stringify({ jsonrpc: '2.0', method, ...(params === undefined ? {} : { params }) })}\n`);
}
