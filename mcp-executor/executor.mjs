// provared-mcp-executor: an executor, in the sense of the Internet-Draft
// draft-izmaylov-agent-permission-receipts, for tool servers that speak the
// Model Context Protocol (MCP) over the stdio transport.
//
// The agent's MCP client starts this program as if it were the tool
// server. The executor starts the real server, holds its credentials, and
// passes every message through except these:
//
//   tools/call   is checked against the person's signed permission (the
//                slip) by the check before acting of the Provared library,
//                through the agent's stub writer, which the executor holds.
//                A call the slip allows is sent on and gets a signed receipt
//                (a stub) that names the executor in "with"; the executor
//                countersigns it with keys of its own. A call the slip does
//                not allow is not sent, and a denial is written.
//   tools/list   is passed through, with the tools that have no rule taken
//                out, unless the settings say to show them; and, with
//                "pins", the ruled tools whose definition is not the
//                approved one (pins.mjs).
//
// Beside the book it keeps its own copy (copy.mjs): one tagged line before
// each call is sent and one when its receipt is in the book, in a file
// apart from the book. The copy is what shows a receipt that was never
// written, held against the book (compare.mjs).
//
// Evidence, not a verdict: the record shows what went through the
// executor. A tool the agent can reach without it leaves no trace here.

import { spawn } from 'node:child_process';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { basename, delimiter, dirname, isAbsolute, resolve } from 'node:path';
import { argumentsFingerprint, checkBook, countersign, denialCodes, entryLine, fingerprint, fromBase64url, identifierFingerprint, openRecorder, randomId, thumbprint } from 'provared';
import { countersignatureFingerprint, loadCopyKey, openCopy, readCopy, stubIsSending, unfinished } from './copy.mjs';
import { aboutSlip, bookFile, loadKeyFile, readIfThere, slipFrom, untilFree } from './files.mjs';
import { CODES, MAX_LINE_BYTES, agentText, exactValue, foldName, idKey, isId, misspelt, notificationLine, oneLine, readLines, readMessage, readServerMessage, repeatedName, responseLine, responseText, sameJson, spliceId, testReader, topLevelId, unsafeInteger, writtenChecked } from './jsonrpc.mjs';
import { LOCK_WAIT_MS, lockFiles } from './lock.mjs';
import { INSTRUCTION_ANSWERS, KIND_OF_LIST, MAX_LIST_PAGES, MAX_LOGGED_KEY, PINNED_KINDS, loggedName, PINNED_REQUESTS, TOOL_CHANGED_ACTION, TOOL_PIN_DOCUMENT, describePins, listedNow, loadPins, pinWarnings, pinnedEntries, pinnedInstructions, pinnedServerInfo, pinnedTools, refusedAsChanged, refusedAsUnapproved, refusedBeforeSending, unlistedAfterFetch } from './pins.mjs';
import { RULES_DOCUMENT, RULE_DOCUMENT, RULES_ENTRY_PREFIX, TOOL_NAME, lookUp, placeholderRuleFor, placeholdersOn, readPointer, readRules, restoreCall, rulesFingerprint, statesContentRules, testCall, unreadParams } from './rules.mjs';
import { forgetAgent, sessionOf, swapKnownText, swapResult } from './placeholders.mjs';
import { RECORDER_NAME } from './sealer-client.mjs';
import { HTTP_STAMP_WARNING, STAMP_LONG, SEALER_BEHIND, SEALER_MAX_UNSENT, SEALER_MAX_UNSENT_MAX, SEALER_TIMEOUT, SEALER_TIMEOUT_MAX, SEALER_TIMEOUT_MIN, centralSealer, loadRecorder, localSealer, readRecorderKeyFile, readStampSettings, stampContext, stampFor, stampHook, stampWithoutAuthority } from './sealing.mjs';

/** The document, in each stub and denial, whose fingerprint is that of the executor's own identifier for the call (a label, not a reserved name). */
export const CALL_DOCUMENT = 'executor.call';
/** The document whose fingerprint is that of the tool's name, as the client called it (reserved; format description, section 27). */
export const TOOL_DOCUMENT = 'provared.tool-name';
/** The document whose fingerprint is that of the server's result, written in the one form of RFC 8785 (reserved; section 27). */
export const RESULT_DOCUMENT = 'provared.tool-result';
/** The member of a call's params._meta in which the executor sends its identifier for the call to the server. */
export const CALL_META = 'red.prova/call-id';
/** The action name a denial carries for a call to a tool that no rule names. */
export const UNLISTED_ACTION = 'executor.unlisted';

/** The error text a receipt names where the executor stopped on request (a signal, close()) with the call with the server: the receipt is written then, before the stop completes. */
export const EXECUTOR_STOPPED = 'The executor stopped while this call was with the tool server, so its outcome is not known.';
/** The error text a receipt names where the tool server's program ended with the call still with it: the same over stdio and, for a local program, over HTTP. */
export const SERVER_ENDED = 'The tool server ended before it answered this call, so its outcome is not known.';
/** The same, where the executor stopped without warning and the receipt was written at the next start, from the copy. */
export const OUTCOME_UNKNOWN = `${EXECUTOR_STOPPED} The receipt was written when the executor next started, from its own copy of what it had sent.`;
export const RESULT_NOT_FINGERPRINTED = 'The tool server answered, and its result could not be written in the one form of RFC 8785 (text that is not well-formed Unicode, a number JSON cannot write, or a whole number beyond 9,007,199,254,740,991), so the receipt names no result.';
/** The error text receipts named up to version 0.6.0 where the server's answer could not be read as a message, and the answer went to the client as it was. No receipt names it now (X566): such an answer is no longer handed on. Kept so that those receipts can be read. */
export const UNREADABLE_ANSWER = 'The tool server answered with a line the executor could not read as a message (not JSON, a member name given twice, or not a response), so the receipt names no result. The line was handed to the agent as it was.';
/** What the agent is told where a result's personal data could not be swapped for placeholders (X644). */
export const RESULT_WITHHELD = 'The tool ran, and its result held personal data that the executor could not swap for placeholders (the executor\'s log names the reason), so nothing of the result was handed to the agent. The receipt names the result the server gave.';
/** What the agent is told, in place of a response, where a value already swapped for a placeholder stands in it where it cannot be swapped (X650). */
export const MESSAGE_WITHHELD = 'The answer held a value that the executor has swapped for a placeholder, standing where it could not be swapped (in a number, or across the message\'s structure), so nothing of the answer was handed to the agent.';
/** The error text a receipt names where the server's answer could not be read as a message; the agent is given the executor's own error with this text, and nothing of the answer (X566). */
export const UNREADABLE_NOT_HANDED ='The tool server answered with a message the executor could not read strictly (among the reasons: not JSON, a member name given twice, a member it does not know, not a response, read in two ways by this Node.js, or, on a Node.js whose JSON reader fails the executor\'s test, a member name written with an escape; the executor\'s log names the reason), so the receipt names no result, and nothing of the answer was handed to the agent. Its outcome is not known.';
/** What the agent is told where the server answered a request (not a tool call) with a message that is not its response read strictly: another id, or a message that could not be read (X561, X566). */
export const NOT_ITS_ANSWER = 'The tool server answered this request with a message that is not its response (another id, or a message that could not be read), so it was not handed on.';
/** What the agent is told where the server's answer to tools/list is to be filtered and could not be read. */
export const LIST_NOT_READ = 'The tool server\'s list of tools could not be read by the executor, which is to leave out of it the tools that have no rule, or (with pinned tools) whose definition was not approved. So the list was not handed on.';
/** What the agent is told where, with "pins", the server's answer to initialize, server/discover, prompts/list, resources/list or resources/templates/list could not be read, so that what was not approved could not be taken out of it (X592). */
export const PINNED_NOT_READ = 'The tool server\'s answer could not be read by the executor, which is to take out of it what the administrator has not approved (pins: the server\'s instructions, prompts, resources and resource templates). So it was not handed on.';
/** The document a receipt written at a restart names, and the text its fingerprint is of. */
export const WRITTEN_LATE_DOCUMENT = 'executor.written-late';
export const WRITTEN_LATE = 'This receipt was written when the executor next started, from its own copy of what it had sent: the executor stopped before the receipt could be written. Its date is the time the call was sent; the countersignature is dated at the restart.';
// A receipt written when the administrator acknowledged a call names three
// fixed texts by their fingerprints. Each says only what the executor
// knows: its copy's line for a call is written before the call goes to the
// server, so the executor knows it was sending the call, not that the
// server received it; and it cannot tell a stop from any other reason for
// the receipt not being in the book. A text is never changed once a
// version that writes it is published: receipts carry its fingerprint.
/** The document only an acknowledged receipt names (a label), and the text its fingerprint is of. */
export const ACKNOWLEDGED_DOCUMENT = 'executor.acknowledged';
export const ACKNOWLEDGED = 'The administrator acknowledged this call. The permission it was made under was not the one in force when this receipt was written.';
/** The text whose fingerprint an acknowledged receipt names under "executor.written-late" (WRITTEN_LATE_DOCUMENT), where a receipt written at a restart names WRITTEN_LATE. */
export const WRITTEN_LATER = "This receipt was written later than its call, from the executor's own copy. Its date is the time the copy gives for the call.";
/** The error text an acknowledged receipt names where the copy does not hold the call's outcome. */
export const NO_RECORD_OF_OUTCOME = 'The executor recorded that it was sending this call, and has no record of its outcome.';

/** The least and the most "recorder.sealEvery" may be, in milliseconds: a second, and seven days. Below SEAL_EVERY_SHORT (a minute) the settings are warned about. */
export const SEAL_EVERY_MIN = 1000;
export const SEAL_EVERY_MAX = 7 * 86400000;
export const SEAL_EVERY_SHORT = 60000;

/** The most requests other than tool calls kept waiting for the server's answer; past it the oldest is forgotten. */
export const MAX_MAPPED = 1000;

/** The most tools/list requests whose answers wait to be filtered. */
export const MAX_LISTS = 256;

const DEFAULT_PASS_ENV = ['PATH', 'PATHEXT', 'SYSTEMROOT', 'SystemRoot', 'COMSPEC', 'ComSpec', 'WINDIR', 'TEMP', 'TMP', 'HOME', 'USERPROFILE', 'LANG', 'LC_ALL', 'TZ'];
const SHORT_NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const UNIT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,15}$/;
const TRACEPARENT = /^[0-9a-f]{2}-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$/;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,255}$/;
const MAX_SAFE = Number.MAX_SAFE_INTEGER;
/** The settings "keys" does not need: the passkeys' thumbprints and, over HTTP, the agents' secret hashes. */
const NOT_FOR_KEYS = /(^|\.)(issuerKeys|secretHash)$|^recorder\.sealer(\.|$)/;

/** The error thrown where a call was never made, so that the stub writer writes nothing. */
class NotSent extends Error {
  constructor(message, code, refusal = null) {
    super(message);
    this.code = code;
    // A call refused as a rule refuses one, with a denial in the book: {code, message} (X674).
    this.refusal = refusal;
  }
}

function pathFrom(root, p) {
  return isAbsolute(p) ? p : resolve(root, p);
}

function isObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/**
 * What goes to the agent in place of a message in which a value swapped for
 * a placeholder stands where it cannot be swapped (X650): for a response, an
 * error for its id; for anything else, nothing (null).
 */
export function withheldText(raw) {
  try {
    const m = JSON.parse(raw);
    if (isObject(m) && Object.hasOwn(m, 'id') && !Object.hasOwn(m, 'method') && isId(m.id)) return responseText(m.id, { error: { code: CODES.noAnswer, message: MESSAGE_WITHHELD } });
  } catch {
    // Not JSON: nothing is handed on.
  }
  return null;
}

// --- the settings ---

/**
 * Read the settings and say what is wrong with them, without opening any
 * key, slip or credential. Gives {settings, problems, warnings, partial}.
 * "settings" is complete only where there are no problems; "partial" is what
 * could be read, problems or not (checkConfig looks at its files). With
 * "keysOnly", the settings are read as the "keys" command needs them: the
 * passkeys' thumbprints (issuerKeys) are not needed yet, since they are known
 * only once the permission is signed.
 */
export function readSettings(config, root, { keysOnly = false } = {}) {
  const problems = [];
  const warnings = [];
  const s = {};
  const at = (what, text) => {
    if (!(keysOnly && NOT_FOR_KEYS.test(what))) problems.push(`${what}: ${text}`);
  };
  if (!isObject(config)) return { settings: null, problems: ['The settings must be a JSON object.'], warnings };
  readIdentity(config, s, at);
  readServerSettings(config, s, at, warnings, root);

  const agent = config.agent;
  if (!isObject(agent)) at('agent', 'must be an object: slip, book, keys, issuerKeys.');
  else s.agent = readAgentPaths(agent, root, at, 'agent');

  const ex = config.executor;
  if (!isObject(ex)) at('executor', 'must be an object: keys, copy, copyKey.');
  else {
    s.executor = {};
    if (typeof ex.keys !== 'string' || ex.keys === '') at('executor.keys', 'must be a path.');
    else s.executor.keys = pathFrom(root, ex.keys);
    const copy = ex.copy ?? 'copy.jsonl';
    if (typeof copy !== 'string' || copy === '') at('executor.copy', 'must be a path.');
    else s.executor.copy = pathFrom(root, copy);
    const copyKey = ex.copyKey ?? `${copy}.key`;
    if (typeof copyKey !== 'string' || copyKey === '') at('executor.copyKey', 'must be a path.');
    else s.executor.copyKey = pathFrom(root, copyKey);
    readFormerKeys(ex, s, at, root);
  }

  readToolRules(config, s, at);
  readKnobs(config, s, at, root);
  readRecorderSettings(config, s, at, root, warnings);
  readShutdownWait(config, s, at);
  for (const k of Object.keys(config)) {
    if (![...SHARED_KEYS, 'server', 'agent', 'executor', 'shutdownWait'].includes(k)) warnings.push(`${k}: not a setting; set aside.`);
  }
  if (s.unlisted === 'forward') warnings.push(UNLISTED_FORWARD_WARNING);
  return { settings: problems.length ? null : s, problems, warnings, partial: s };
}

/** Who sets the executor's own environment: over stdio, the agent's client, which starts it; over HTTP, whoever starts it. */
const ENVIRONMENT_SET_BY = { stdio: "the agent's client sets when it starts the executor", http: 'whoever starts the executor sets' };

/** The longest second wait: a program still running "shutdownWait" after its input was closed is sent SIGTERM, and one still running after a second wait, of "shutdownWait" again and at most this long, is sent SIGKILL, which no program can ignore (X242). */
export const KILL_WAIT = 5000;

/** How long, at most, after a program has gone, the executor goes on reading what the program wrote before it settles the calls that were with it (X251). */
export const OUTPUT_WAIT = 1000;

/** Whether a program is started as the leader of a process group of its own: on Linux and macOS, so that a signal reaches whatever the program starts. Not on Windows, which has no such groups (X252). */
export const OWN_GROUP = process.platform !== 'win32';

/**
 * Send a signal to a program the executor started. On Linux and macOS it
 * goes to the program's whole process group: the program, and whatever it
 * started that has not left the group. On Windows it ends the one process
 * the executor started, and what that process started is ended only where
 * the system ties it to its parent (X252).
 */
export function signalProgram(child, signal) {
  try {
    if (OWN_GROUP && Number.isInteger(child.pid)) process.kill(-child.pid, signal);
    else child.kill(signal);
  } catch {
    // No such group: the program and all it started have gone.
  }
}

/** Whether anything is left in the process group of a program the executor started (Linux and macOS; never on Windows). */
export function groupLeft(child) {
  if (!OWN_GROUP || !Number.isInteger(child.pid)) return false;
  try {
    process.kill(-child.pid, 0);
    return true;
  } catch {
    return false;
  }
}

/** How long the tool server is given to end once its input is closed, before it is ended by force: "shutdownWait". */
export function readShutdownWait(config, s, at) {
  s.shutdownWait = config.shutdownWait ?? 5000;
  if (!Number.isInteger(s.shutdownWait) || s.shutdownWait < 100 || s.shutdownWait > 600000) at('shutdownWait', 'must be a whole number of milliseconds from 100 to 600,000.');
}

/**
 * The tool server the executor starts, "server": its program, arguments,
 * folder, the folders a bare name is looked for in, and its environment,
 * each variable read from a file, from the executor's own environment or
 * from the settings. The same for both ways of running; "transport" ("stdio"
 * or "http") only says, in a warning, who sets the executor's environment.
 */
export function readServerSettings(config, s, at, warnings, root, transport = 'stdio') {
  const setBy = ENVIRONMENT_SET_BY[transport];
  const server = config.server;
  if (!isObject(server)) at('server', 'must be an object naming the tool server: command, args, cwd, env.');
  else {
    s.server = {};
    if (typeof server.command !== 'string' || server.command === '') at('server.command', 'must be the program to start.');
    else s.server.command = server.command;
    s.server.args = server.args ?? [];
    if (!Array.isArray(s.server.args) || !s.server.args.every((a) => typeof a === 'string')) at('server.args', 'must be a list of texts.');
    if (server.cwd !== undefined && typeof server.cwd !== 'string') at('server.cwd', 'must be a folder.');
    s.server.cwd = server.cwd === undefined ? root : pathFrom(root, server.cwd);
    if (server.path !== undefined && (!Array.isArray(server.path) || !server.path.every((d) => typeof d === 'string' && d !== ''))) at('server.path', 'must be a list of folders in which a bare command name is looked for.');
    else s.server.path = server.path === undefined ? null : server.path.map((d) => pathFrom(root, d));
    s.server.env = {};
    if (server.env !== undefined) {
      if (!isObject(server.env)) at('server.env', 'must be an object: each member a variable name, with where its value is read from ({"file": …}, {"env": …} or {"value": …}).');
      else {
        for (const [name, from] of Object.entries(server.env)) {
          if (!ENV_NAME.test(name)) at(`server.env.${name}`, 'is not a variable name.');
          if (!isObject(from) || ['file', 'env', 'value'].filter((k) => Object.hasOwn(from, k)).length !== 1) {
            at(`server.env.${name}`, 'must say where its value is read from: exactly one of "file", "env" or "value".');
            continue;
          }
          if (Object.hasOwn(from, 'file')) {
            if (typeof from.file !== 'string') at(`server.env.${name}.file`, 'must be a path.');
            else s.server.env[name] = { file: pathFrom(root, from.file) };
          } else if (Object.hasOwn(from, 'env')) {
            if (typeof from.env !== 'string' || !ENV_NAME.test(from.env)) at(`server.env.${name}.env`, "must be a variable name in the executor's own environment.");
            else {
              s.server.env[name] = { env: from.env };
              warnings.push(`server.env.${name}: its value comes from the executor's own environment, which ${setBy}. A credential is better kept in a file of its own ("file"), readable by the executor alone.`);
            }
          } else {
            if (typeof from.value !== 'string') at(`server.env.${name}.value`, 'must be text.');
            else {
              s.server.env[name] = { value: from.value };
              warnings.push(`server.env.${name}: its value is written in the settings file. A credential is better kept in a file of its own ("file"), readable by the executor alone.`);
            }
          }
        }
      }
    }
    s.server.passEnv = server.passEnv ?? DEFAULT_PASS_ENV;
    if (!Array.isArray(s.server.passEnv) || !s.server.passEnv.every((n) => typeof n === 'string' && ENV_NAME.test(n))) at('server.passEnv', "must be a list of variable names to pass from the executor's environment to the server.");
  }
}

/** The settings both ways of running share: the name, the service id, the tool rules and the knobs of readKnobs. */
export const SHARED_KEYS = ['name', 'service', 'tools', 'unlisted', 'hideUnlisted', 'timeout', 'denialsPerHour', 'callIdInMeta', 'maxWaiting', 'contentRules', 'pins', 'recorder'];
export const UNLISTED_FORWARD_WARNING = 'unlisted is "forward": a call to a tool that no rule names is sent on with no receipt and no denial. The record then leaves those calls out.';

/**
 * The recorder that seals the books, as "recorder" names it: its key file
 * ("keys"), its name (a label on each seal; the executor's name unless
 * given) and, where the books are to be sealed on a timer, "sealEvery" in
 * milliseconds. Into s.recorder; null where the settings name none, and
 * the executor then cannot seal.
 *
 * Or, in place of the key file, a central sealer that holds the recorder's
 * keys ("sealer"): its address, the name it knows this recorder by, where
 * the recorder's token is read from (a file, or a variable of the
 * environment; never the settings), the fingerprint of the key set it
 * signs with and, where wanted, how long a question to it may take and
 * how many lines may be unsent before calls are refused. The two are not
 * named together, and a central sealer's seals give its own name.
 */
export function readRecorderSettings(config, s, at, root, warnings) {
  s.recorder = null;
  const r = config.recorder;
  if (r === undefined) return;
  if (!isObject(r)) return at('recorder', 'must be an object: keys and, where wanted, name and sealEvery.');
  const out = { keys: null, sealer: null, name: r.name ?? s.name, sealEvery: r.sealEvery ?? null, stamp: null };
  if (r.stamp !== undefined) {
    // With a central sealer, the sealer asks for the time-stamps, under its own settings: the seal comes to the book whole.
    if (r.sealer !== undefined) at('recorder.stamp', 'must not be named together with recorder.sealer: a central sealer asks for its seals\' time-stamps itself (the "stamp" of its own settings).');
    else out.stamp = readStampSettings(r.stamp, 'recorder.stamp', at);
    if (stampWithoutAuthority(out.stamp)) warnings.push(HTTP_STAMP_WARNING);
    if (out.stamp && out.stamp.timeout > STAMP_LONG) warnings.push(`recorder.stamp.timeout: ${out.stamp.timeout} ms. A seal holds the agent's calls and the book's files for its signing and up to this time; an executor started on the same files meanwhile waits 10 seconds for them (or shutdownWait and 5 seconds more) and is then refused. ${STAMP_LONG} ms or less keeps the two below that.`);
  }
  if (r.sealer !== undefined) {
    // The recorder's keys are in one place: with a central sealer, or in a key file here, never both (X147).
    if (r.keys !== undefined) at('recorder.keys', 'must not be named together with recorder.sealer: the recorder\'s keys are held by the central sealer, or in a key file here, not both.');
    if (r.name !== undefined) at('recorder.name', 'must not be named together with recorder.sealer: a central sealer\'s seals give its own name.');
    out.name = null;
    out.sealer = readSealerSettings(r.sealer, at, root, warnings);
  } else if (typeof r.keys !== 'string' || r.keys === '') at('recorder.keys', 'must be the path of the recorder\'s key file (provared-mcp-executor keys makes it).');
  else out.keys = pathFrom(root, r.keys);
  if (r.sealer === undefined && (typeof out.name !== 'string' || out.name.length < 1 || out.name.length > 200)) at('recorder.name', 'must be text of 1 to 200 characters.');
  if (out.sealEvery !== null && (!Number.isInteger(out.sealEvery) || out.sealEvery < SEAL_EVERY_MIN || out.sealEvery > SEAL_EVERY_MAX)) at('recorder.sealEvery', 'must be a whole number of milliseconds from 1,000 to 604,800,000 (seven days): how often each book is sealed while the executor runs. Leave it out for no timer.');
  else if (out.sealEvery !== null && out.sealEvery < SEAL_EVERY_SHORT) warnings.push(`recorder.sealEvery: ${out.sealEvery} ms is less than a minute. Each seal adds about 52 KB to a book and takes a second or two to sign.`);
  for (const k of Object.keys(r)) if (!['keys', 'name', 'sealEvery', 'sealer', 'stamp'].includes(k)) warnings.push(`recorder.${k}: not a setting; set aside.`);
  s.recorder = out;
}

/** "recorder.sealer", read: {address, name, token: {file} or {env}, keySet, timeout, maxUnsent}; null where it has a problem. */
function readSealerSettings(c, at, root, warnings) {
  if (!isObject(c)) {
    at('recorder.sealer', 'must be an object: address, name, token and keySet.');
    return null;
  }
  let sound = true;
  const no = (what, text) => {
    sound = false;
    at(`recorder.sealer.${what}`, text);
  };
  const out = { address: c.address, name: c.name, token: null, keySet: c.keySet, timeout: c.timeout ?? SEALER_TIMEOUT, maxUnsent: c.maxUnsent ?? SEALER_MAX_UNSENT };
  if (typeof c.address !== 'string' || !/^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(c.address)) no('address', 'must be http://127.0.0.1:<port>: the central sealer listens on this computer only.');
  if (typeof c.name !== 'string' || !RECORDER_NAME.test(c.name)) no('name', 'must be the name the sealer knows this recorder by ("provared-sealer add-recorder"): 1 to 63 small letters, digits and hyphens.');
  if (typeof c.keySet !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(c.keySet)) no('keySet', 'must be the fingerprint of the key set the sealer signs with, as "provared-sealer init" prints it (43 characters).');
  // The token is read from a file or from the environment, and is never written in the settings.
  const from = c.token;
  if (!isObject(from) || Object.keys(from).length !== 1 || !['file', 'env'].some((k) => typeof from[k] === 'string' && from[k] !== '')) no('token', 'must say where the recorder\'s token is read from: {"file": <path>} or {"env": <the name of a variable>}. The token itself is never written in the settings.');
  else out.token = from.file !== undefined ? { file: pathFrom(root, from.file) } : { env: from.env };
  if (!Number.isInteger(out.timeout) || out.timeout < SEALER_TIMEOUT_MIN || out.timeout > SEALER_TIMEOUT_MAX) no('timeout', `must be a whole number of milliseconds from ${SEALER_TIMEOUT_MIN} to ${SEALER_TIMEOUT_MAX}: how long one question to the sealer may take.`);
  if (!Number.isInteger(out.maxUnsent) || out.maxUnsent < 0 || out.maxUnsent > SEALER_MAX_UNSENT_MAX) no('maxUnsent', `must be a whole number from 0 to ${SEALER_MAX_UNSENT_MAX}: how many lines of a book may be unsent before calls are refused.`);
  for (const k of Object.keys(c)) if (!['address', 'name', 'token', 'keySet', 'timeout', 'maxUnsent'].includes(k)) warnings.push(`recorder.sealer.${k}: not a setting; set aside.`);
  return sound ? out : null;
}

/**
 * Key files the executor held before its present one ("executor.formerKeys",
 * a list of paths; none unless given). They are used for one thing: to
 * countersign the receipt of a call that the administrator acknowledges,
 * where the permission the call was made under names those keys for the
 * executor. Into s.executor.formerKeys.
 */
export function readFormerKeys(ex, s, at, root) {
  s.executor.formerKeys = [];
  if (ex.formerKeys === undefined) return;
  if (!Array.isArray(ex.formerKeys) || ex.formerKeys.length > 16 || !ex.formerKeys.every((p) => typeof p === 'string' && p !== '')) return at('executor.formerKeys', 'must be a list of up to 16 paths: the key files the executor held before its present one.');
  s.executor.formerKeys = ex.formerKeys.map((p) => pathFrom(root, p));
}

/** The executor's name and its service id (the id the slip gives it in "with"). Into s. */
export function readIdentity(config, s, at) {
  s.name = config.name ?? 'Provared MCP executor';
  if (typeof s.name !== 'string' || s.name.length < 1 || s.name.length > 200) at('name', 'must be text of 1 to 200 characters.');
  s.service = config.service ?? 'executor';
  if (typeof s.service !== 'string' || !SHORT_NAME.test(s.service)) at('service', 'must be 1 to 64 lower-case letters, digits, full stops, hyphens or underscores: the id the slip gives the executor in "with".');
}

/** Whether a value is a JSON object (not null, not a list). */
export { isObject, pathFrom, SHORT_NAME, NOT_FOR_KEYS };

/** An agent's paths and issuer keys, as the settings give them under "prefix" (agent, or agents.<name>). */
export function readAgentPaths(agent, root, at, prefix) {
  const a = {};
  for (const k of ['slip', 'book', 'keys']) {
    if (typeof agent[k] !== 'string' || agent[k] === '') at(`${prefix}.${k}`, 'must be a path.');
    else a[k] = pathFrom(root, agent[k]);
  }
  a.issuerKeys = agent.issuerKeys;
  if (!Array.isArray(agent.issuerKeys) || agent.issuerKeys.length === 0 || !agent.issuerKeys.every((t) => typeof t === 'string' && /^[A-Za-z0-9_-]{43}$/.test(t))) {
    at(`${prefix}.issuerKeys`, 'must list the thumbprint of each passkey the executor trusts (43 characters of base64url each); with none, nothing is allowed.');
  }
  return a;
}

/** The rules in "tools": each tool's action and, where it applies, its amount. Into s.tools. */
export function readToolRules(config, s, at) {
  s.tools = new Map();
  if (!isObject(config.tools)) at('tools', 'must be an object: each member a tool name, with the action name the slip uses for it and, where it applies, its amount.');
  else {
    for (const [tool, rule] of Object.entries(config.tools)) {
      if (!TOOL_NAME.test(tool)) {
        at(`tools.${tool}`, 'is not a tool name (1 to 128 letters, digits, underscores, hyphens or full stops).');
        continue;
      }
      if (!isObject(rule) || typeof rule.action !== 'string' || !SHORT_NAME.test(rule.action)) {
        at(`tools.${tool}.action`, 'must be an action name of the slip: 1 to 64 lower-case letters, digits, full stops, hyphens or underscores.');
        continue;
      }
      const entry = { tool, action: rule.action };
      if (rule.amount !== undefined) {
        const a = rule.amount;
        const kinds = isObject(a) ? ['value', 'pointer', 'count'].filter((k) => Object.hasOwn(a, k)) : [];
        if (!isObject(a) || typeof a.unit !== 'string' || !UNIT.test(a.unit) || kinds.length !== 1) {
          at(`tools.${tool}.amount`, 'must be {"unit", "value"}, {"unit", "pointer"} or {"unit", "count"}.');
          continue;
        }
        if (kinds[0] === 'value') {
          if (!Number.isInteger(a.value) || a.value < 0 || a.value > MAX_SAFE) {
            at(`tools.${tool}.amount.value`, 'must be a whole number from 0 up.');
            continue;
          }
          entry.amount = { unit: a.unit, value: a.value };
        } else {
          const pointer = a[kinds[0]];
          const tokens = readPointer(pointer);
          if (!tokens) {
            at(`tools.${tool}.amount.${kinds[0]}`, "must be a JSON Pointer (RFC 6901) into the call's arguments, such as \"/total\".");
            continue;
          }
          entry.amount = { unit: a.unit, [kinds[0]]: pointer, tokens };
        }
      }
      s.tools.set(tool, entry);
    }
  }
}

/** The knobs both ways of running share: unlisted, hideUnlisted, timeout, denialsPerHour, callIdInMeta, contentRules, pins, maxWaiting. Into s. */
export function readKnobs(config, s, at, root) {
  s.unlisted = config.unlisted ?? 'refuse';
  if (!['refuse', 'forward'].includes(s.unlisted)) at('unlisted', 'must be "refuse" or "forward".');
  s.hideUnlisted = config.hideUnlisted ?? true;
  if (typeof s.hideUnlisted !== 'boolean') at('hideUnlisted', 'must be true or false.');
  s.timeout = config.timeout ?? 300000;
  if (!Number.isInteger(s.timeout) || s.timeout < 1000 || s.timeout > 86400000) at('timeout', 'must be a whole number of milliseconds from 1,000 to 86,400,000.');
  s.denialsPerHour = config.denialsPerHour ?? 600;
  if (!Number.isInteger(s.denialsPerHour) || s.denialsPerHour < 1 || s.denialsPerHour > 100000) at('denialsPerHour', 'must be a whole number from 1 to 100,000.');
  s.callIdInMeta = config.callIdInMeta ?? true;
  if (typeof s.callIdInMeta !== 'boolean') at('callIdInMeta', 'must be true or false.');
  s.contentRules = null;
  if (config.contentRules !== undefined) {
    if (typeof config.contentRules !== 'string' || config.contentRules === '') at('contentRules', 'must be the path of the rules file (rules on the content of a change).');
    else s.contentRules = pathFrom(root, config.contentRules);
  }
  // Pinned tools (pins.mjs): off unless the settings name the pins file (X540).
  s.pins = null;
  if (config.pins !== undefined) {
    if (typeof config.pins !== 'string' || config.pins === '') at('pins', 'must be the path of the pins file (the approved definitions of the ruled tools).');
    else s.pins = pathFrom(root, config.pins);
  }
  s.maxWaiting = config.maxWaiting ?? 16;
  if (!Number.isInteger(s.maxWaiting) || s.maxWaiting < 1 || s.maxWaiting > 1000) at('maxWaiting', 'must be a whole number from 1 to 1,000: the most tool calls in progress or waiting their turn at once.');
}

/**
 * The amount of a call, as its rule says: a fixed value, the whole number at
 * a pointer in the arguments, or the length of the list there. Gives
 * {amount} or {problem}. Where the amount is read from the arguments, an
 * argument object that names one member twice once folded (foldName) gives
 * no amount: a server may read the other one. (With a fixed value, or no
 * amount, the arguments are not read, and such names pass.)
 */
export function amountOf(rule, args, argsText) {
  if (!rule.amount) return {};
  if (Object.hasOwn(rule.amount, 'value')) return { amount: { unit: rule.amount.unit, value: rule.amount.value } };
  const no = (message) => ({ problem: { code: 'amount-not-found', message: `${message} The rule takes the amount from the arguments, so the call was not taken.` } });
  if (args === undefined) return no('The call has no arguments.');
  if (repeatedName(argsText, true) !== null) return no('The arguments name one member twice in one object, or two that differ only in capitals, which two readers may read differently.');
  const where = rule.amount.pointer ?? rule.amount.count;
  const found = lookUp(args, rule.amount.tokens);
  if (!found.found) return no(`Nothing is found in the arguments at ${JSON.stringify(where)}.`);
  if (Object.hasOwn(rule.amount, 'count')) {
    if (!Array.isArray(found.value)) return no(`What is found at ${JSON.stringify(where)} is not a list.`);
    return { amount: { unit: rule.amount.unit, value: found.value.length } };
  }
  if (!Number.isInteger(found.value) || found.value < 0 || found.value > MAX_SAFE) return no(`What is found at ${JSON.stringify(where)} is not a whole number from 0 up to 9,007,199,254,740,991.`);
  return { amount: { unit: rule.amount.unit, value: found.value } };
}

// --- the program, the keys, the slip and the credentials ---

function isFile(path) {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

/**
 * The program to start, as an absolute path. A name with a folder in it is
 * read from the settings file's folder; a bare name is looked for in the
 * folders of "server.path" or, failing that, of the executor's own PATH,
 * which the agent's client set. Gives {path, warning}; throws where the
 * program is not found. On Windows a bare name is tried with .exe and .com,
 * which a program started without a shell can run (not .cmd or .bat).
 */
export function resolveCommand(command, { root, path, env = process.env, platform = process.platform, transport = 'stdio' }) {
  const named = /[\\/]/.test(command);
  if (named) {
    const full = pathFrom(root, command);
    if (!isFile(full)) throw new Error(`server.command: ${full} was not found.`);
    return { path: full, warning: null };
  }
  const windows = platform === 'win32';
  const dirs = path ?? (env.PATH ?? env.Path ?? '').split(delimiter).filter(Boolean);
  const exts = windows ? ['', '.exe', '.com'] : [''];
  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = resolve(dir, command + ext);
      if (isFile(candidate)) {
        if (path) return { path: candidate, warning: null };
        if (transport === 'http') return { path: candidate, warning: `server.command: the bare name "${command}" was found through the executor's own PATH, which whoever starts the executor sets, as ${candidate}. Name the program by its path, or give "server.path", so that the PATH does not choose which program is given the credential.` };
        return { path: candidate, warning: `server.command: the bare name "${command}" was found through the executor's own PATH, which the agent's client sets, as ${candidate}. Name the program by its path, or give "server.path", so that the client cannot choose which program is given the credential.` };
      }
    }
  }
  throw new Error(`server.command: no program named "${command}" was found in ${path ? '"server.path"' : "the executor's PATH"}. Name it by its path.`);
}

function sameKeys(a, b) {
  return JSON.stringify(a) === JSON.stringify(b);
}

/** Read a credential's value from where the settings say. Its value is returned, never logged. */
function credentialValue(name, from) {
  if (from.value !== undefined) return from.value;
  if (from.env !== undefined) {
    const v = process.env[from.env];
    if (v === undefined) throw new Error(`server.env.${name}: the variable ${from.env} is not set in the executor's environment.`);
    return v;
  }
  return readCredentialFile(from.file, `server.env.${name}`);
}

/** Find the tool server's program, as a start does: "settings.server.resolved" is its path. Throws where it is not found. */
export function resolveProgram(settings, root, warnings, transport = 'stdio') {
  const program = resolveCommand(settings.server.command, { root, path: settings.server.path, transport });
  if (program.warning) warnings.push(program.warning);
  settings.server.resolved = program.path;
}

/**
 * The tool server's environment: the few variables passed on from the
 * executor's own, and the credentials, read now, so that a missing one stops
 * the start, and kept in memory for the server's environment alone. Gives
 * {env, credentialNames}; the values are never logged.
 */
export function readProgramEnvironment(settings) {
  const env = {};
  const credentialNames = [];
  for (const name of settings.server.passEnv) {
    const v = process.env[name];
    if (v !== undefined) env[name] = v;
  }
  for (const [name, from] of Object.entries(settings.server.env)) {
    env[name] = credentialValue(name, from);
    credentialNames.push(name);
  }
  return { env, credentialNames };
}

/** What "check" finds wrong with the tool server's program, its folder and its credentials, each on its own: a list of problems. A placeholder of the example still in place is not looked at here (placeholderProblems names it). */
export function programProblems(config, s, root) {
  const problems = [];
  if (s.server?.command && s.server.path !== undefined && !isPlaceholder(s.server.command)) {
    try {
      resolveCommand(s.server.command, { root, path: s.server.path });
    } catch (e) {
      problems.push(e.message);
    }
  }
  if (typeof config.server?.cwd === 'string' && !isPlaceholder(config.server.cwd) && !isFolder(s.server.cwd)) problems.push(`server.cwd: the folder ${s.server.cwd} does not exist.`);
  for (const [name, from] of Object.entries(s.server?.env ?? {})) {
    if (from.file !== undefined && isPlaceholder(config.server.env[name].file)) continue;
    try {
      credentialValue(name, from);
    } catch (e) {
      problems.push(e.message);
    }
  }
  return problems;
}

/** Read a credential from a file, as the gateway does: one line ending at the end is dropped. Its value is returned, never logged. */
export function readCredentialFile(path, what) {
  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch (e) {
    throw new Error(`${what}: the file could not be read (${e.code ?? e.message}).`);
  }
  return text.replace(/\r?\n$/, '');
}

/** The entry for the permission's agent.software that states a rules file. */
export function softwareEntry(name, sha256) {
  return { name: `${RULES_ENTRY_PREFIX}${name}`, sha256 };
}

/** Read the rules file strictly and fingerprint it: {rules, fingerprint, names}. Throws where it is missing or has problems. */
export async function loadRules(path) {
  let bytes;
  try {
    bytes = untilFree(() => readFileSync(path));
  } catch (e) {
    if (e.code !== 'ENOENT') throw e;
    bytes = Buffer.alloc(0);
  }
  if (bytes.length === 0) throw new Error(`The rules file ${path} (contentRules) is missing or empty.`);
  // The bytes, not text: readRules decodes them as strict UTF-8.
  const { rules, parsed, problems } = readRules(bytes);
  if (problems.length) throw new Error(`The rules file ${path} has problems:\n- ${problems.join('\n- ')}`);
  return { rules, fingerprint: await rulesFingerprint(parsed), names: rules.map((r) => r.name) };
}

/** Whether a file reads as a key file with no private part in any of its keys ("d" for Ed25519, "priv" for the two others): a file of public keys. */
function holdsPublicKeysOnly(path) {
  try {
    const keys = JSON.parse(readFileSync(path, 'utf8')).keys;
    return Array.isArray(keys) && keys.length > 0 && keys.every((k) => k !== null && typeof k === 'object' && k.d === undefined && k.priv === undefined);
  } catch {
    return false;
  }
}

/**
 * Read a key file the executor signs with: its own, or an agent's. A file
 * of public keys alone, such as "keys --public-keys" writes for the
 * commands that ask a running executor, cannot be signed with; it is
 * refused in plain words, where the reader (files.mjs, the gateway's) says
 * "Unsupported key usage".
 */
export async function loadSigningKeys(path) {
  try {
    return await loadKeyFile(path, 'agent');
  } catch (e) {
    if (holdsPublicKeysOnly(path)) throw new Error(`The key file ${path} holds public keys only. The executor signs with private keys: name the key file that "provared-mcp-executor keys" made. A file of public keys is for the commands that ask a running executor (--public-keys).`);
    throw e;
  }
}

/**
 * Open what every agent shares: the executor's own keys, and the rules on
 * content where the settings name a rules file. Gives
 * {executorKeys, content, warnings}; throws where a rule names a tool that
 * "forward" would send on untested.
 */
export async function prepareShared(settings) {
  const warnings = [];
  const executorKeys = await loadSigningKeys(settings.executor.keys);
  let content = null;
  if (settings.contentRules) {
    content = await loadRules(settings.contentRules);
    for (const rule of content.rules) {
      for (const tool of rule.tools) {
        if (settings.tools.has(tool)) continue;
        // With "forward", a call to a tool that no rule in "tools" names is sent on before any content rule is reached, so the content rule would never be tested.
        if (settings.unlisted === 'forward') throw new Error(`contentRules: the rule ${JSON.stringify(rule.name)} names the tool "${tool}", which no rule in "tools" names, and "unlisted" is "forward": a call to that tool would be sent on with no content rule tested. Add "${tool}" to "tools", or set "unlisted" to "refuse".`);
        warnings.push(`contentRules: the rule ${JSON.stringify(rule.name)} names the tool "${tool}", which no rule in "tools" names, so the executor never sends a call to it and the content rule is never tested.`);
      }
    }
  }
  // The approved definitions of the ruled tools, where the settings name a pins file: read at start, and again where the file changed on disk (X669); one that is missing or has problems stops the start (X539, X540), and while running approves nothing (X671).
  let pins = null;
  if (settings.pins) {
    pins = await loadPins(settings.pins);
    warnings.push(...pinWarnings(settings, pins));
  }
  // The recorder that seals, where the settings name one: its key file is read through sealing.mjs.
  // Or a central sealer that holds the keys elsewhere: the executor then holds the recorder's token, and no key of the recorder's.
  // Where the settings give a time-stamp service, each seal signed here is sent to it (sealing.mjs, "recorder.stamp").
  const sealer = !settings.recorder ? null : settings.recorder.sealer ? centralSealer(settings.recorder.sealer) : localSealer(await loadRecorder(settings.recorder), { stamp: settings.recorder.stamp ? await stampHook(settings.recorder.stamp) : null });
  // The key files the executor held before: used only to countersign a receipt the administrator acknowledges.
  const formerKeys = [];
  for (const path of settings.executor.formerKeys ?? []) formerKeys.push(await loadKeyFile(path, 'agent'));
  return { executorKeys, content, pins, warnings, sealer, formerKeys };
}

/**
 * Open one agent: its keys, its slip (held against the executor's keys, the
 * tool rules and the rules on content), its book, its copy and its stub
 * writer. "paths": slip, book, keys, issuerKeys, copy, copyKey. Says what
 * is wrong in one error. With "readOnly" nothing is written: no slip line to
 * the book file, no copy key made (checkConfig). "lockWait": how long to ask
 * again for the lock while another program holds it (0: once).
 */
export async function prepareAgent(paths, settings, shared, { now = Date.now, readOnly = false, lockWait = 0 } = {}) {
  // One program writes a book and its copy at a time: the lock is taken before anything is read (lock.mjs).
  const lock = readOnly ? null : await lockFiles(paths.book, { wait: lockWait });
  try {
    return { ...(await readAgentFiles(paths, settings, shared, { now, readOnly })), release: () => (lock ? lock.release() : Promise.resolve()) };
  } catch (e) {
    if (lock) await lock.release();
    throw e;
  }
}

async function readAgentFiles(paths, settings, shared, { now, readOnly }) {
  const warnings = [];
  const { executorKeys, content } = shared;
  const agentKeys = await loadKeyFile(paths.keys, 'agent');
  const slipText = readIfThere(paths.slip);
  if (slipText === '') throw new Error(`The slip ${paths.slip} is missing. Sign the permission (at https://sign.prova.red) and save it there.`);
  const about = await aboutSlip(slipFrom(slipText, paths.slip));
  const c = about.content;
  if (!sameKeys(c.agent?.keys, agentKeys.keys)) throw new Error(`The slip ${paths.slip} names other agent keys than ${paths.keys} holds. The executor writes receipts only under a permission for the keys it holds.`);
  const named = Array.isArray(c.with) ? c.with.find((w) => w?.id === settings.service) : undefined;
  if (!named) throw new Error(`The slip does not name the executor in "with" as "${settings.service}". Add {"id": "${settings.service}", "name": …, "keys": <the executor's keys>} to the permission's "with" (provared-mcp-executor keys prints the entry).`);
  if (!sameKeys(named.keys, executorKeys.keys)) throw new Error(`The slip names "${settings.service}" in "with" with other keys than ${settings.executor.keys} holds, so the executor's countersignatures would not check.`);
  if (!paths.issuerKeys.includes(about.issuerKey)) {
    throw new Error(`The slip was signed by a passkey (thumbprint ${about.issuerKey}) that agent.issuerKeys does not list, so nothing would be allowed.`);
  }
  const requires = Array.isArray(c.requires) ? c.requires : [];
  const all = requires.some((r) => r?.need === 'countersignature' && r.action === undefined && r.above === undefined);
  if (!all) warnings.push('The slip does not require a countersignature for every action ("requires": [{"need": "countersignature"}]). The executor countersigns anyway, but a receipt without its countersignature is then not a finding, so the record cannot show by itself that a call went round the executor.');
  const others = (Array.isArray(c.with) ? c.with : []).filter((w) => w?.id !== settings.service).map((w) => w?.id);
  if (others.length) warnings.push(`The slip names other services beside the executor in "with" (${others.join(', ')}). A receipt that names one of them, written by whoever holds the agent's keys, would not be a finding; name only the executor, so that every receipt must carry its countersignature.`);
  const actions = new Set(Array.isArray(c.actions) ? c.actions : []);
  for (const rule of settings.tools.values()) {
    if (!actions.has(rule.action)) warnings.push(`tools.${rule.tool}: its action "${rule.action}" is not among the slip's actions, so every call to it will be refused (action-not-allowed).`);
  }
  // The rules on content, held against what the slip states of the agent's
  // software: nothing where it states nothing (a warning says how to add
  // it); a stop where it states software and not these rules, since the
  // person approved other rules; and a stop where the slip states rules on
  // content and the settings name no rules file, since the person approved
  // rules and none would run.
  if (!settings.contentRules && statesContentRules(c.agent?.software)) {
    throw new Error(`The slip ${paths.slip} states rules on content in the agent's software (agent.software holds an entry whose name begins "${RULES_ENTRY_PREFIX}"), and the settings name no rules file (contentRules): the executor would run without the rules the person approved. Set "contentRules" to the approved rules file, or sign a permission that states no rules on content.`);
  }
  if (content) {
    const software = Array.isArray(c.agent?.software) ? c.agent.software : null;
    const entry = JSON.stringify(softwareEntry(settings.name, content.fingerprint));
    if (software && !software.some((x) => x?.sha256 === content.fingerprint)) {
      throw new Error(`The slip ${paths.slip} states the agent's software (agent.software), and the rules on content in force (${settings.contentRules}, fingerprint ${content.fingerprint}) are not among what it states: the person approved other rules than these. Put the approved rules file back, or sign a permission whose agent.software holds ${entry}.`);
    }
    if (!software) warnings.push(`The slip states nothing of the agent's software (agent.software), so a reader cannot see that the rules on content in force are the ones the person approved. Add ${entry} to the permission's agent.software and sign it again (provared-mcp-executor keys prints the entry).`);
  }

  // The book and the stub writer. The slip goes into the book first,
  // where the book does not hold it yet: a new book, or a new slip.
  const onDisk = readIfThere(paths.book);
  let text = onDisk;
  // Where the settings name a recorder, a seal in the book must be that recorder's: one signed with other keys is a problem (sealer-not-expected).
  const options = shared.sealer ? { sealKeys: [shared.sealer.fingerprint] } : {};
  const checkOptions = { ...options, issuerKeys: paths.issuerKeys };
  let result = text ? await checkBook(text, checkOptions) : null;
  if (result && result.summary.problemFound) throw new Error(`The book file ${paths.book} does not pass its check, so the executor does not write to it.`);
  if (!result || !result.entries.some((e) => e.kind === 'slip' && e.fingerprint === about.fingerprint)) {
    text += `${entryLine({ slip: about.slip })}\n`;
    result = await checkBook(text, checkOptions);
    if (result.summary.problemFound) throw new Error(`The slip does not pass its check: ${result.entries.at(-1).problems.map((q) => q.message).join(' ')}`);
  }
  const file = bookFile(paths.book, onDisk);
  const writer = await openRecorder({
    book: text,
    slip: about.fingerprint,
    privateKeys: agentKeys.privateKeys,
    issuerKeys: paths.issuerKeys,
    options,
    now,
    denials: true,
    denialsPerHour: settings.denialsPerHour,
  });
  // The slip's line, where it is new, is in the writer's book and not yet in the file: openAgent's save() writes it, as it writes every line.
  const copyKey = loadCopyKey(paths.copyKey, { create: !readOnly });
  const read = copyKey ? readCopy(paths.copy, copyKey, settings.name) : { lines: [], checked: 0, refused: 0, cut: null, next: 0, sequence: { ok: true, problem: null } };
  if (!copyKey && existsSync(paths.copy)) throw new Error(`The copy ${paths.copy} holds lines, and its key ${paths.copyKey} is missing, so no line could be checked. Put the key back.`);
  if (read.cut !== null) throw new Error(`The copy ${paths.copy} ends part-way through a line (a stop while it was written). Look at it, and take off the part line by hand before the executor starts.`);
  if (read.lines.length > 0 && read.checked === 0) throw new Error(`No line of the copy ${paths.copy} checks under the copy key ${paths.copyKey}: the key is not the one the copy was written with. Put back the key the copy was written with.`);
  if (!read.sequence.ok) throw new Error(`The copy ${paths.copy} is not whole: ${read.sequence.problem} The executor does not start on a copy with a line missing, moved or put twice; look at it, and keep what it shows.`);
  const copy = copyKey ? openCopy(paths.copy, copyKey, settings.name, read.next) : null;
  // For a central sealer: the book file's text as it was found, and the seals the book holds, each at its entry.
  const seals = result.entries.filter((e) => e.kind === 'seal' && e.problems.length === 0).map((e) => ({ index: e.index, fingerprint: e.fingerprint }));
  return { paths, warnings, agentKeys, about, file, writer, copy, read, options, checkOptions, onDisk, seals };
}

/**
 * Open everything the stdio executor needs but the server: the keys, the
 * slip, the book, the copy, the stub writer and the credentials. Says what
 * is wrong in one error. With "readOnly" nothing is written (checkConfig).
 * With "offline" (the commands that work on the files of an executor that
 * is not running) the server's program and its credentials are not read:
 * no server is started.
 */
async function prepare(config, root, { now = Date.now, readOnly = false, offline = false, lockWait } = {}) {
  const { settings, problems, warnings } = readSettings(config, root);
  if (problems.length) throw new Error(`The settings have problems:\n- ${problems.join('\n- ')}`);
  if (!offline) resolveProgram(settings, root, warnings);
  const shared = await prepareShared(settings);
  warnings.push(...shared.warnings);
  const { env, credentialNames } = offline ? { env: {}, credentialNames: [] } : readProgramEnvironment(settings);
  // A start asks again for the lock while the executor before it may still be ending: for as long as its server is given to end, and 5 seconds more (10 seconds at least). A command asks once.
  const wait = offline || readOnly ? 0 : (lockWait ?? Math.max(LOCK_WAIT_MS, settings.shutdownWait + 5000));
  const agent = await prepareAgent({ ...settings.agent, copy: settings.executor.copy, copyKey: settings.executor.copyKey }, settings, shared, { now, readOnly, lockWait: wait });
  warnings.push(...agent.warnings);
  return { settings, warnings, agent, agentKeys: agent.agentKeys, executorKeys: shared.executorKeys, about: agent.about, env, credentialNames, read: agent.read, content: shared.content, pins: shared.pins, sealer: shared.sealer, formerKeys: shared.formerKeys };
}

/** What "check" says where the settings name no recorder. */
export const NO_RECORDER_WARNING = 'recorder: none is named, so the executor cannot seal its books. To seal, name its key file ("recorder": {"keys": "keys/recorder.jwk"}) and run "provared-mcp-executor keys".';

/** The recorder, as "check" and "status" show it: its name, the fingerprint of its key set (what a person checking names as the recorder they expect) and the timer. Null where the settings name none. */
export function describeRecorder(settings, sealer) {
  if (!sealer) return null;
  // A central sealer: the key set it signs with as the settings name it, its address, and the name it knows this recorder by. Its seals give its own name.
  if (sealer.central) return { fingerprint: sealer.fingerprint, sealEvery: settings.recorder.sealEvery, sealer: { address: sealer.address, recorder: sealer.name, maxUnsent: settings.recorder.sealer.maxUnsent } };
  // The time-stamp service each seal is sent to, where the settings give one.
  const s = settings.recorder.stamp;
  const stamp = s ? { stamp: { address: s.address, timeout: s.timeout, ...(s.authority ? { authority: s.authority } : {}) } } : {};
  return { name: sealer.name, fingerprint: sealer.fingerprint, sealEvery: settings.recorder.sealEvery, ...stamp };
}

/**
 * Check the settings, the keys, the slip and the credentials, as a start
 * would, without starting the server and without writing anything. Gives
 * {problems, warnings, tools, slip}. Every problem that can be found on its
 * own is listed in one run: the settings, a placeholder of the example
 * still in place, the server's program and folder, each credential, the
 * rules file, each key file and the slip (missingFiles). Only where none is
 * found are the slip, the keys and the rules held against each other, as a
 * start does; that part stops at the first difference, since a start stops
 * there too.
 */
export async function checkConfig(config, root) {
  const { settings, problems: found, warnings, partial } = readSettings(config, root);
  const tools = settings ? describeTools(settings) : [];
  const problems = placeholderProblems(config, found);
  if (partial) {
    const s = partial;
    problems.push(...programProblems(config, s, root));
    problems.push(...(await missingFiles(s, s.agent ? [['agent', s.agent]] : [])));
  }
  if (problems.length) return { problems, warnings, tools };
  try {
    const p = await prepare(config, root, { readOnly: true });
    if (!p.sealer) p.warnings.push(NO_RECORDER_WARNING);
    return { problems: [], warnings: p.warnings, tools, program: p.settings.server.resolved, slip: describeSlip(p.about, p.content), credentials: p.credentialNames, contentRules: describeContentRules(p.settings, p.content, p.about), pins: describePins(p.settings, p.pins), unfinished: unfinished(p.read).length, recorder: describeRecorder(p.settings, p.sealer) };
  } catch (e) {
    return { problems: [e.message], warnings, tools };
  }
}

/**
 * The placeholders of the two example settings files, word for word: what
 * a person must put in before the settings can pass. Only these texts are
 * taken for placeholders, so that no value of a person's own is.
 */
export const PLACEHOLDERS = Object.freeze([
  "<path of your MCP tool server's program>",
  '<folder your tool server runs in>',
  "<file that holds your tool server's credential>",
  "<thumbprint of the person's passkey>",
  "<file that holds the upstream's bearer token>",
  '<hash that provared-mcp-executor secret prints>',
]);

/** A text that is still one of the example's placeholders (PLACEHOLDERS). */
export function isPlaceholder(text) {
  return PLACEHOLDERS.includes(text);
}

function isFolder(path) {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Each placeholder of the example still in the settings, as a problem of
 * its own, and the problems the settings gave, less those about a setting
 * that holds a placeholder (the placeholder says it better).
 */
export function placeholderProblems(config, problems) {
  const out = [];
  const fields = new Set();
  const walk = (v, path) => {
    if (isPlaceholder(v)) {
      out.push(`${path}: still holds the example's placeholder ${JSON.stringify(v)}. Put in the ${v.slice(1, -1)}.`);
      fields.add(path.replace(/\[\d+\]$/, ''));
    } else if (Array.isArray(v)) v.forEach((x, i) => walk(x, `${path}[${i}]`));
    else if (isObject(v)) for (const [k, x] of Object.entries(v)) walk(x, path ? `${path}.${k}` : k);
  };
  walk(config, '');
  return [...out, ...problems.filter((p) => ![...fields].some((f) => p.startsWith(`${f}: `)))];
}

/**
 * The problems with the files the settings name that can be found each on
 * its own: the rules file, the executor's key file and, for each agent
 * ([prefix of its settings, paths]), its key file and its slip. A missing key file is named
 * with the command that makes it. Paths that hold a placeholder are left to
 * placeholderProblems.
 */
export async function missingFiles(s, agents) {
  const problems = [];
  const keyFile = async (path, what, kind = 'agent') => {
    if (!path || isPlaceholder(basename(path))) return;
    if (!existsSync(path)) problems.push(`${what}: the key file ${path} does not exist yet. Make it with "provared-mcp-executor keys --config <this settings file>".`);
    else {
      try {
        if (kind === 'recorder') await readRecorderKeyFile(path);
        else await loadSigningKeys(path);
      } catch (e) {
        problems.push(`${what}: ${e.message}`);
      }
    }
  };
  if (s.contentRules && !isPlaceholder(basename(s.contentRules))) {
    try {
      await loadRules(s.contentRules);
    } catch (e) {
      problems.push(e.message);
    }
  }
  if (s.pins && !isPlaceholder(basename(s.pins))) {
    try {
      await loadPins(s.pins);
    } catch (e) {
      problems.push(e.message);
    }
  }
  await keyFile(s.executor?.keys, 'executor.keys');
  await keyFile(s.recorder?.keys, 'recorder.keys', 'recorder');
  for (const [i, path] of (s.executor?.formerKeys ?? []).entries()) {
    if (!existsSync(path)) problems.push(`executor.formerKeys[${i}]: the key file ${path} does not exist. Name only key files the executor held before, or take it out.`);
    else await keyFile(path, `executor.formerKeys[${i}]`);
  }
  for (const [prefix, paths] of agents) {
    await keyFile(paths.keys, `${prefix}.keys`);
    if (paths.slip && !isPlaceholder(basename(paths.slip)) && readIfThere(paths.slip) === '') problems.push(`${prefix}.slip: the slip ${paths.slip} is missing. Sign the permission (at https://sign.prova.red) and save it there${isFolder(dirname(paths.slip)) ? '' : `, in the folder ${dirname(paths.slip)}, which does not exist yet: make it first`}.`);
  }
  return problems;
}

/** The tool rules, as "check" shows them. */
export function describeTools(settings) {
  return [...settings.tools.values()].map((t) => {
    const shown = { tool: t.tool, action: t.action };
    if (t.amount) {
      shown.amount = { unit: t.amount.unit };
      if (t.amount.value !== undefined) shown.amount.value = t.amount.value;
      else if (t.amount.pointer !== undefined) shown.amount.pointer = t.amount.pointer;
      else shown.amount.count = t.amount.count;
    }
    return shown;
  });
}

/** A slip, as "check" shows it. */
export function describeSlip(about) {
  return { fingerprint: about.fingerprint, issuerKey: about.issuerKey, agent: about.content.agent?.name, validUntil: about.content.validUntil };
}

/** The rules on content in force, as "check" shows them, with whether this slip states them. */
export function describeContentRules(settings, content, about) {
  if (!content) return null;
  const software = Array.isArray(about.content.agent?.software) ? about.content.agent.software : null;
  return { path: settings.contentRules, fingerprint: content.fingerprint, rules: content.names, statedInSlip: software ? software.some((x) => x?.sha256 === content.fingerprint) : null };
}

/**
 * The entry of a seal the book holds already, of the book's check
 * ("entries"), or null: the line at its place in "book" is "line" byte for
 * byte, the check finds nothing wrong with it, and its fingerprint is
 * "named". Wherever it stands in the book: a seal that came two ways, with a
 * line written between the two, is found as well as one at the end (X167,
 * review 3.2 re-check). Used where the central sealer hands back a seal.
 * @param {string} book
 * @param {Array<{index: number, kind: string, problems: unknown[], fingerprint?: string}>} entries
 * @param {string} line
 * @param {string} named
 */
export function heldSeal(book, entries, line, named) {
  const lines = book.split('\n');
  return entries.find((e) => e.kind === 'seal' && e.problems.length === 0 && e.fingerprint === named && lines[e.index] === line) ?? null;
}

// --- one agent, running ---

/**
 * One agent as the executor runs it: its writer, book file and copy; one
 * call at a time through its writer; whether it has stopped; and the calls
 * it has in progress. A call its copy shows as sent and never given its
 * receipt (the executor stopped meanwhile) is given one now, under the slip
 * it was sent under: with what the executor knew of the outcome where the
 * copy holds that, or naming "provared.error" with OUTCOME_UNKNOWN. Where
 * that slip is not the one in force, the call waits for the administrator
 * ("pending"): the agent takes no call until each such call has been
 * acknowledged or set aside ("acknowledge"). With "name" (several agents)
 * every log event names the agent. With "sealer" (sealing.mjs) the agent's
 * book can be sealed ("seal"). With "late" false (a command at work on the
 * files of an executor that is not running) no receipt is written by
 * itself: the calls that a start would give a late receipt are left for
 * the start, and the book is not sealed while there are any. "formerKeys"
 * are the key files the executor held before (prepareShared).
 */
export async function openAgent(prepared, { settings, executorKeys, now, log, name = null, sealer = null, late = true, formerKeys = [] }) {
  const { about, file, writer, copy, paths, options } = prepared;
  const agentLog = name === null ? log : (event) => log({ agent: name, ...event });
  for (const l of prepared.read.lines) if (!l.valid) agentLog({ event: 'copy-line-refused', line: l.raw.slice(0, 80) });

  let stopped = null;
  const stop = (why, event) => {
    stopped ??= why;
    agentLog({ event, reason: why });
  };
  /** The calls sent under a permission no longer in force that have no receipt: while there are any, the agent takes no call. */
  let pending = [];
  /** The book's link to a central sealer, where the settings name one (sealing.mjs): every line the file gains is sent to it. */
  let link = null;
  /** Why the agent takes no call: something it could not write, a seal of the central sealer's that must be added first, or calls that wait for the administrator. Null where it takes calls. */
  const stoppedNow = () => stopped ?? link?.doubt() ?? (pending.length ? waitingWords(pending) : null);

  /** Append what the book gained to its file, and send the new lines' leaf fingerprints to the central sealer, where there is one. False, and the agent stopped, where the file could not be written. */
  function save() {
    try {
      file.save(writer.book());
    } catch (e) {
      stop(`the book could not be written (${e.message}).`, 'book-not-written');
      return false;
    }
    // Only what is in the file is sent.
    link?.wrote(writer.book());
    return true;
  }

  /**
   * Add a seal the central sealer signed, through the stub writer's "add",
   * which takes it only if the whole book still passes its check with it.
   * A seal the book refuses was signed over other lines than the book
   * holds: the two do not agree, and the agent is stopped. Gives {entry,
   * fingerprint} as the book's own check has them.
   *
   * "named" is the fingerprint the sealer gave for a seal it had signed
   * before (its "latest"), where that is how the seal came. After an
   * answer that was lost, the same seal can come two ways, one after the
   * other, and a line (a denial) can be written between the two. The
   * second finds it in the book: nothing is added then, and the two do not
   * disagree. That holds only where one of the book's lines, wherever it
   * stands, is this entry byte for byte, the book's own check takes that
   * line as a sound seal, and its fingerprint by that check is the one the
   * sealer named (heldSeal). A seal that differs in anything goes to "add"
   * as before.
   */
  async function addCentralSeal(entry, named, stampProblem = null) {
    // At a start, a permission new to the book is in the writer and not yet in the file: the seal covers the file, and would come after it.
    if (!started && !file.holds(writer.book())) throw Object.assign(new Error('The central sealer signed a seal over the book as its file stands, which the book never took, and the permission in force is new to the book: its line would come before the seal. Start the executor once with the permission the book last held, so that the seal is added; then with the new one.'), { notTaken: true });
    if (typeof named === 'string') {
      const book = writer.book();
      let line = null;
      try {
        line = entryLine(entry);
      } catch {
        line = null; // not a line of a book: "add" refuses it below
      }
      if (line !== null && book.includes(`\n${line}\n`)) {
        const checkedEntries = (await writer.check()).entries;
        const held = heldSeal(book, checkedEntries, line, named);
        if (held) return { entry: held.index, fingerprint: held.fingerprint, ...stampedOf(checkedEntries[held.index]), ...(stampProblem ? { stampProblem } : {}) };
      }
    }
    try {
      await writer.add(entry);
    } catch (e) {
      link.fail(`the central sealer signed a seal that the book does not take (${e.message}), so the book and what the sealer holds of it do not agree.`);
      throw new Error(`The agent is stopped: ${stopped}`);
    }
    if (!save()) throw new Error(`The seal is in the executor's memory, and the book file could not be written: ${stopped}`);
    const added = (await writer.check()).entries.at(-1);
    link.sealed(added.index, added.fingerprint);
    // Whether the sealer's seal carries a time-stamp, and whose, read from the entry as the book's check reads it (X348).
    const stampedFields = stampedOf(added);
    agentLog({ event: 'sealed', entry: added.index, seal: added.fingerprint, by: 'central-sealer', ...stampedFields });
    // Why the sealer gave it out without a time-stamp, whether it came as the answer to the question for a seal or was
    // taken back later (the sealer's "latest").
    if (stampProblem) agentLog({ event: 'stamp-not-given', entry: added.index, seal: added.fingerprint, code: stampProblem.code, reason: stampProblem.message });
    return { entry: added.index, fingerprint: added.fingerprint, ...stampedFields, ...(stampProblem ? { stampProblem } : {}) };
  }

  let started = false;
  if (sealer?.central) {
    const book = writer.book();
    link = sealer.open({
      first: book.slice(0, book.indexOf('\n')),
      seals: prepared.seals,
      now,
      log: agentLog,
      disagree: (why) => stop(why, 'sealer-disagrees'),
      // A seal the sealer signed and the book never took: at a start it is added at once; later, in the agent's turn.
      takeBack: (entry, named, stampProblem) => (started ? inTurn(() => addCentralSeal(entry, named, stampProblem)) : addCentralSeal(entry, named, stampProblem)),
    });
    // Before anything is written: the sealer must answer, and what it holds must agree with the book file.
    await link.start(prepared.onDisk);
  }
  // The slip's line, where the book did not hold it yet, reaches the file here, as every line does.
  if (!save()) throw new Error(`The book file ${paths.book} could not be written: ${stopped}`);
  // And the sealer must take it, with every line before it, before the agent takes a call.
  if (link) await link.level();

  /** How many calls a start will give a late receipt, left alone because this is not a start. */
  let lateWaiting = 0;
  // Calls the copy shows as sent and not finished.
  const open = unfinished(prepared.read);
  if (open.length) {
    const sorted = await sortUnfinished(open, await writer.check(), { settings, about, agentKeys: prepared.agentKeys.keys, executorKeys: executorKeys.keys, formerKeys: formerKeys.map((k) => k.keys), startedAt: now() });
    for (const f of sorted.found) {
      // With its countersignature's fingerprint, as a "done" line of the executor's own holds it, for "compare".
      const cs = f.countersigned ? await countersignatureFingerprint(writer.book().split('\n')[f.entry] ?? '') : null;
      copy.note({ kind: 'done', call: f.call, when: new Date(now()).toISOString(), outcome: 'found-in-book', stub: f.stub, countersigned: cs !== null, ...(cs ? { countersignature: cs } : {}) });
    }
    for (const p of sorted.pending) if (p.inBook) agentLog({ event: 'receipt-not-matching', call: p.call, stubs: p.inBook, problem: p.problem });
    // Sent under a permission that is no longer the one in force: these wait for the administrator.
    pending = sorted.pending;
    if (pending.length) agentLog({ event: 'receipt-missing', calls: pending.map(shownCall) });
    if (!late) lateWaiting = sorted.late.length;
    for (const { sending: s, done: d } of late ? sorted.late : []) {
      // What the copy knows of the outcome, where the receipt was made and could not be written; else the fixed text.
      const known = Array.isArray(d?.documents) && d.documents.length ? d.documents : null;
      const details = [...(Array.isArray(s.details) ? s.details : []), ...(known ?? [{ name: 'provared.error', sha256: await identifierFingerprint(OUTCOME_UNKNOWN) }]), { name: WRITTEN_LATE_DOCUMENT, sha256: await identifierFingerprint(WRITTEN_LATE) }];
      let made;
      try {
        made = await writer.record({ action: s.action, ...(s.amount ? { amount: s.amount } : {}), with: settings.service, details }, { when: Date.parse(s.when), countersign: (stub) => countersign(stub, executorKeys.privateKeys, now()) });
      } catch (e) {
        throw new Error(`The copy shows call ${s.call} sent and never given its receipt, and the receipt could not be written now (${e.message}). The executor does not start until it is.`);
      }
      if (!save()) throw new Error(`The receipt of call ${s.call} could not be written to the book file: ${stopped}`);
      copy.note({ kind: 'done', call: s.call, when: new Date(now()).toISOString(), outcome: known ? 'written-late' : 'outcome-unknown', stub: made.fingerprint, countersigned: made.countersignature.accepted });
      agentLog({ event: 'receipt-written-late', call: s.call, stub: made.fingerprint, outcome: known ? 'as the copy knew it' : 'not known' });
    }
  }

  // One tool call at a time goes through the writer; this is its queue. A
  // seal and an acknowledgement take their turn in it too: a seal must
  // cover the book as it is.
  let turn = Promise.resolve();
  let busy = 0;
  const inTurn = (work) => {
    const counted = async () => {
      busy += 1;
      try {
        return await work();
      } finally {
        busy -= 1;
      }
    };
    const mine = turn.then(counted, counted);
    turn = mine.then(
      () => {},
      () => {},
    );
    return mine;
  };

  /** Before a seal or an acknowledged receipt is written: the book file must hold the book, as the executor left it. Throws, and stops the agent, where it does not. */
  const fileAsLeft = () => {
    if (!file.holds(writer.book()) && !save()) throw new Error(`The book file could not be written: ${stopped}`);
    let intact;
    try {
      intact = file.intact();
    } catch {
      intact = false;
    }
    if (!intact) {
      stop('the book file is not as the executor left it: something else changed it.', 'book-changed');
      throw new Error(`The agent is stopped: ${stopped}`);
    }
  };

  /**
   * Seal the book now, with the recorder's keys. The seal goes into the
   * book only if the whole book still passes its check with it (the stub
   * writer's "add"). With "onlyIfNew", nothing is sealed where the book's
   * last entry is its last seal; with "olderThan" (milliseconds), nothing
   * where its last seal is younger than that. Gives {sealed: true, entry,
   * fingerprint}, or {sealed: false, reason}.
   */
  function seal({ onlyIfNew = false, olderThan = null } = {}) {
    if (!sealer) throw new Error('The settings name no recorder ("recorder"), so the executor cannot seal.');
    return inTurn(async () => {
      // A seal of the central sealer's that waits to be added does not hold up a seal: asking for one is how it is added.
      const why = stopped ?? (pending.length ? waitingWords(pending) : null);
      if (why) throw new Error(`The agent is stopped: ${why}`);
      if (lateWaiting) throw new Error(`The copy shows ${lateWaiting} call(s) with no receipt in the book, which the executor's next start will give one. The book is not sealed before that: start the executor, and seal then.`);
      fileAsLeft();
      const result = await writer.check();
      const last = result.entries.filter((e) => e.kind === 'seal' && e.problems.length === 0).at(-1);
      if (onlyIfNew && last && last.index === result.size - 1) return { sealed: false, reason: 'nothing-new' };
      if (olderThan !== null && last && now() - Date.parse(last.content.when) < olderThan) return { sealed: false, reason: 'not-due' };
      if (link) {
        // The central sealer signs over the lines it was sent, and only once it holds every one; its seal's entry is added as it is.
        const { entry, named, stampProblem } = await link.seal(last?.fingerprint, now());
        return { sealed: true, ...(await addCentralSeal(entry, named, stampProblem)) };
      }
      const when = now();
      const sealed = await sealer.seal(writer.book(), { previous: last?.fingerprint, when });
      // An outside time-stamp, where the settings give a service. A seal is never lost for want of one: where the service
      // gives none, or the book does not take the seal with it, the seal goes in without it and the reason is said.
      // The time-stamp is held against the seal's own time and the latest one a seal before it holds (stampContext).
      let { stamps, stampProblem, stampedBy } = sealer.stamp ? await stampFor(sealer.stamp, sealed.fingerprintBytes, stampContext(result.entries, when)) : {};
      if (stamps) {
        try {
          await writer.add({ seal: sealed.record, stamps });
        } catch (e) {
          stamps = undefined;
          stampProblem = { code: 'stamp-not-given', message: `The book did not take the seal with its time-stamp (${e.message}), so the seal went in without it.` };
        }
      }
      if (!stamps) await writer.add({ seal: sealed.record });
      if (!save()) throw new Error(`The seal is in the executor's memory, and the book file could not be written: ${stopped}`);
      // The certificate that signed the time-stamp, so that the operator can tell readers which service to trust (X344).
      const stampedFields = stamps ? { stamped: true, ...(stampedBy ? { stampedBy } : {}) } : {};
      agentLog({ event: 'sealed', entry: result.size, seal: sealed.fingerprint, ...stampedFields });
      if (stampProblem) agentLog({ event: 'stamp-not-given', entry: result.size, seal: sealed.fingerprint, code: stampProblem.code, reason: stampProblem.message });
      return { sealed: true, entry: result.size, fingerprint: sealed.fingerprint, ...stampedFields, ...(stampProblem ? { stampProblem } : {}) };
    });
  }

  /**
   * The administrator acknowledges the calls sent under a permission no
   * longer in force that have no receipt, and may set aside calls (by the
   * "call" the status gives them). A call set aside is noted in the copy
   * and in the log, and gets no receipt. Each call acknowledged gets a
   * receipt, written from its line in the copy by a stub writer opened for
   * the permission it was sent under, on the book as it stands, dated
   * when it was sent, countersigned now; the agent's own writer takes the
   * line into the book only if the book still passes its check with it. It
   * names what the copy holds of the outcome, or "provared.error" with
   * NO_RECORD_OF_OUTCOME; "executor.written-late" with WRITTEN_LATER; and
   * "executor.acknowledged" with ACKNOWLEDGED. Where the permission names
   * for the executor the keys of a key file it held before, that file's
   * keys countersign. A call leaves the list once the line saying so is in
   * the copy; a call whose receipt the book already holds gets no second
   * one. The agent takes calls again once none is waiting. Gives {written,
   * setAside, failed, remaining}: "failed" names each call that was to get
   * a receipt or be set aside and did not, with why; the others are tried
   * all the same, unless the book file or the copy can no longer be
   * written.
   * @param {{setAside?: string[]}} [o]
   */
  function acknowledge(o = {}) {
    const setAside = o.setAside ?? [];
    if (!Array.isArray(setAside) || !setAside.every((c) => typeof c === 'string')) throw new Error('setAside: must be a list of the calls to set aside, as the status names them.');
    return inTurn(async () => {
      if (pending.length === 0) throw new Error('This agent has no call without a receipt to acknowledge.');
      for (const c of setAside) if (!pending.some((p) => p.call === c)) throw new Error(`No call "${c}" is waiting to be acknowledged.`);
      fileAsLeft();
      const at = () => new Date(now()).toISOString();
      // What was done is always given back, with what was not and why: a call set aside cannot be taken back.
      const asideNow = [];
      const written = [];
      const failed = [];
      const result = () => ({ written, setAside: asideNow, failed, remaining: pending.map(shownCall) });
      const notDone = (p, e) => {
        failed.push({ call: p.call, when: p.sending.when, tool: p.sending.tool, problem: e.message });
        agentLog({ event: 'not-acknowledged', call: p.call, reason: e.message });
      };
      // Once the copy cannot be written, nothing more is tried: a receipt would reach the book with no line to say so.
      let copyFailed = false;
      const note = (line) => {
        try {
          copy.note(line);
        } catch (e) {
          copyFailed = true;
          throw e;
        }
      };
      for (const c of new Set(setAside)) {
        const p = pending.find((x) => x.call === c);
        try {
          note({ kind: 'set-aside', call: c, when: at() });
        } catch (e) {
          notDone(p, e);
          return result();
        }
        pending = pending.filter((x) => x !== p);
        asideNow.push(shownCall(p));
        agentLog({ event: 'call-set-aside', call: shownCall(p) });
      }
      const usable = pending.filter((p) => p.problem === null).sort((x, y) => Date.parse(x.sending.when) - Date.parse(y.sending.when));
      if (usable.length === 0 && asideNow.length === 0) throw new Error('No call waiting can have a receipt written from its line; set aside those you have looked at (setAside).');
      for (const p of usable) {
        const s = p.sending;
        try {
          // Never two receipts for one call: the book is looked at again before each is written.
          const checkedNow = await writer.check();
          const found = stubEntriesByCall(checkedNow).get(await identifierFingerprint(p.call)) ?? [];
          if (found.length) {
            // Only a receipt that is the call the copy shows, countersigned where the permission names the executor's keys, settles it.
            const slipNow = checkedNow.entries.find((e) => e.kind === 'slip' && e.fingerprint === s.slip)?.content;
            const problem = foundProblem(found, s, slipNow, settings.service);
            if (problem !== null) {
              p.problem = `${problem} It is never given a receipt of the executor's: set it aside.`;
              p.inBook = found.map((e) => e.fingerprint);
              agentLog({ event: 'receipt-not-matching', call: p.call, stubs: p.inBook, problem });
              throw new Error(p.problem);
            }
            const inBook = found[0].fingerprint;
            const cs = found[0].countersignature?.state === 'valid' ? await countersignatureFingerprint(writer.book().split('\n')[found[0].index] ?? '') : null;
            note({ kind: 'done', call: p.call, when: at(), outcome: 'found-in-book', stub: inBook, countersigned: cs !== null, ...(cs ? { countersignature: cs } : {}) });
            pending = pending.filter((x) => x !== p);
            written.push({ call: p.call, when: s.when, tool: s.tool, action: s.action, slip: s.slip, stub: inBook, found: true });
            continue;
          }
          const details = [...s.details, ...(p.known ?? [{ name: 'provared.error', sha256: await identifierFingerprint(NO_RECORD_OF_OUTCOME) }]), { name: WRITTEN_LATE_DOCUMENT, sha256: await identifierFingerprint(WRITTEN_LATER) }, { name: ACKNOWLEDGED_DOCUMENT, sha256: await identifierFingerprint(ACKNOWLEDGED) }];
          // The keys the permission names for the executor: its present ones, or those of a key file it held before.
          const countersignWith = p.former === null ? executorKeys.privateKeys : formerKeys[p.former].privateKeys;
          const other = await openRecorder({ book: writer.book(), slip: s.slip, privateKeys: prepared.agentKeys.privateKeys, issuerKeys: paths.issuerKeys, options, now });
          const made = await other.record({ action: s.action, ...(s.amount ? { amount: s.amount } : {}), with: settings.service, details }, { when: Date.parse(s.when), countersign: (stub) => countersign(stub, countersignWith, now()) });
          await writer.add(JSON.parse(made.line));
          if (!save()) throw new Error(`The receipt is in the executor's memory, and the book file could not be written: ${stopped}`);
          const former = p.former === null ? {} : { formerKeys: true };
          note({ kind: 'done', call: p.call, when: at(), outcome: p.known ? 'acknowledged' : 'acknowledged-outcome-unknown', stub: made.fingerprint, countersigned: made.countersignature.accepted, ...former });
          pending = pending.filter((x) => x !== p);
          written.push({ call: p.call, when: s.when, tool: s.tool, action: s.action, slip: s.slip, stub: made.fingerprint, ...former });
          agentLog({ event: 'acknowledged', call: p.call, stub: made.fingerprint, outcome: p.known ? 'as the copy knew it' : 'not known', ...former });
        } catch (e) {
          notDone(p, e);
          if (stopped || copyFailed) break;
        }
      }
      return result();
    });
  }

  let lastCheck = null;
  /**
   * What the agent's record shows now: the slip in force, the entries and
   * bytes of the book, its last seal, whether the book as it stands passes
   * its check, why the agent takes no call (or null), and the calls
   * waiting to be acknowledged. The stub writer answers a check only
   * between calls: while a call is with the server, the check shown is the
   * last one, with "checkedNow" false and its time in "checkedAt".
   */
  async function report() {
    let checked = null;
    if (busy === 0) {
      let timer;
      const late = new Promise((done) => (timer = setTimeout(() => done(null), 2000)));
      const result = await Promise.race([writer.check(), late]);
      clearTimeout(timer);
      if (result) {
        checked = { ...bookSummary(result), at: new Date(now()).toISOString() };
        lastCheck = checked;
      }
    }
    const shown = checked ?? lastCheck;
    return {
      slip: about.fingerprint,
      entries: shown?.entries ?? null,
      bytes: Buffer.byteLength(writer.book()),
      lastSeal: shown?.lastSeal ?? null,
      sound: shown?.sound ?? null,
      withinSlips: shown?.withinSlips ?? null,
      checkedAt: shown?.at ?? null,
      checkedNow: checked !== null,
      stopped: stoppedNow(),
      receiptsMissing: pending.map(shownCall),
      waiting: calls.size,
      fileHoldsBook: file.holds(writer.book()),
      receiptsAtNextStart: lateWaiting,
      // With a central sealer: how many lines it has not answered for and since when, when it last answered, and what is wrong.
      ...(link ? { sealer: link.status() } : {}),
    };
  }

  /** The tool calls in progress or waiting their turn, by the client's id. @type {Map<string, object>} */
  const calls = new Map();
  started = true;
  return {
    name,
    paths,
    about,
    file,
    writer,
    copy,
    agentKeys: prepared.agentKeys,
    log: agentLog,
    stop,
    stopped: stoppedNow,
    save,
    inTurn,
    /** With a central sealer, for a call about to be sent: null, or {unsent, since, problem} where more lines are unsent than the settings allow (sealing.mjs). */
    sealerBehind: async () => (link ? link.behind() : null),
    /** With a central sealer: why no line may be written to the book now, or null. */
    sealInDoubt: () => link?.doubt() ?? null,
    seal,
    acknowledge,
    report,
    /** The calls that wait for the administrator, as the status shows them. */
    pending: () => pending.map(shownCall),
    /** With "pins": for each ruled tool listed to this agent since the start, whether it was last listed with its approved definition (X544); held in memory only. */
    listed: new Map(),
    /** With "pins": for each ruled tool last seen changed, the fingerprint last logged ("tool-changed" once for each, X543). */
    changeSeen: new Map(),
    /** With "pins": the lists of tools the executor is asking for itself, for a call to a ruled tool not listed to this agent since the start, by the tool server they are asked of (X582); calls that come while one is under way wait for it. */
    fetching: new Map(),
    /** With "pins": for each prompt, resource and resource template the pins file approves that was listed to this agent since the start (by its kind and name, URI or URI template), whether it was last listed with its approved definition (X594, X609); held in memory only. */
    pinned: new Map(),
    /** With "pins": for the instructions, the server's title and description, and each approved prompt, resource and resource template last seen changed, the fingerprint last logged (once for each, X593, X610). */
    pinnedSeen: new Map(),
    /** With "pins": the names the pins file does not approve that were last logged for this agent (by kind and the name cut to MAX_LOGGED_KEY characters), at most MAX_UNAPPROVED_REMEMBERED, the first logged going first (X609). */
    pinnedUnapproved: new Set(),
    /** When the log last said that the hourly limit on denials kept one from being written for this agent, or null (X613). */
    denialsOverLimitLogged: null,
    /** Give up the lock on the book and its copy, once nothing more is to be written (lock.mjs). With a central sealer, first one last try to send it what it lacks; nothing more is sent after. */
    release: async () => {
      if (link) await link.end();
      await prepared.release();
    },
    calls,
  };
}

// --- calls that wait for the administrator ---

const FINGERPRINT = /^[A-Za-z0-9_-]{43}$/;
const CALL_ID = /^[A-Za-z0-9_-]{1,64}$/;
/** The members of a "sending" line of the copy, and the documents it may name: what the executor writes before a call is sent. */
const SENDING_MEMBERS = ['seq', 'kind', 'call', 'when', 'slip', 'tool', 'action', 'amount', 'with', 'details'];
const SENT_DOCUMENTS = ['provared.arguments', TOOL_DOCUMENT, CALL_DOCUMENT, RULES_DOCUMENT, 'provared.trace-id', 'provared.request-id'];
const OUTCOME_DOCUMENTS = [RESULT_DOCUMENT, 'provared.error'];
const isDocument = (d, names) => isObject(d) && Object.keys(d).length === 2 && names.includes(d.name) && typeof d.sha256 === 'string' && FINGERPRINT.test(d.sha256);

/** The documents an executor's receipt names after those of its "sending" line: what came back or the error, and the fixed texts of a receipt written later. */
export const AFTER_DOCUMENTS = [...OUTCOME_DOCUMENTS, WRITTEN_LATE_DOCUMENT, ACKNOWLEDGED_DOCUMENT];

/**
 * The book's stubs that name a call of the executor's, every one: the
 * fingerprint of each "executor.call" document, with the entries of its
 * stubs.
 */
function stubEntriesByCall(checked) {
  const held = new Map();
  for (const e of checked.entries) {
    if (e.kind !== 'stub' || !Array.isArray(e.content?.details)) continue;
    for (const d of e.content.details) if (d.name === CALL_DOCUMENT) held.set(d.sha256, [...(held.get(d.sha256) ?? []), e]);
  }
  return held;
}

/**
 * Why receipts the book holds for a call the copy shows as sent and not
 * finished do not settle it, or null where they do: one receipt only; the
 * call the "sending" line shows, followed only by documents of an outcome
 * or of a receipt written later; and, where the permission the call was
 * sent under names the executor with keys, a valid countersignature.
 */
function foundProblem(found, sending, slip, service) {
  if (found.length > 1) return `The book holds ${found.length} receipts for this call, where the executor writes one.`;
  const e = found[0];
  if (!stubIsSending(e.content, sending, { outcomes: AFTER_DOCUMENTS })) return "The book holds a receipt for this call that is not the call the executor's copy shows as sent: its permission, action, amount, service or documents differ.";
  const named = Array.isArray(slip?.with) ? slip.with.find((w) => w?.id === service) : undefined;
  if (named?.keys !== undefined && e.countersignature?.state !== 'valid') return "The book holds a receipt for this call without a valid countersignature of the executor, which the permission names.";
  return null;
}

/**
 * Whether a central sealer's seal, as the book's check reads it, carries a
 * time-stamp from a service, and the fingerprints of the certificates that
 * signed it: {stamped: true, stampedBy} or {stamped: false}. A seal made
 * here or by the sealer carries one time-stamp at most; where it carries
 * more, the first is named.
 */
function stampedOf(entry) {
  const by = stampSigners(entry);
  return by.length ? { stamped: true, stampedBy: by[0] } : { stamped: false };
}

/** The fingerprints of the certificates that signed a seal's sound time-stamps from a service, as the book's check reads them. */
const stampSigners = (entry) => [...new Set((entry?.stamps ?? []).filter((s) => s.kind === 'service' && typeof s.authority === 'string' && (s.state === 'valid' || s.state === 'untrusted')).map((s) => s.authority))];

/** What a whole check of a book shows of it, for the status: its entries, its last seal (and who signed its time-stamp, where it has one), and whether it passes. */
function bookSummary(result) {
  const last = result.entries.filter((e) => e.kind === 'seal' && e.problems.length === 0).at(-1);
  const by = last ? stampSigners(last) : [];
  const lastSeal = last ? { entry: last.index, fingerprint: last.fingerprint, when: last.content.when, ...(by.length ? { stampedBy: by[0] } : {}) } : null;
  return { entries: result.size, lastSeal, sound: !result.summary.problemFound, withinSlips: result.summary.withinSlips };
}

/**
 * The calls a copy shows as sent and not finished (unfinished), held
 * against a check of the book: "found", those whose receipt the book
 * already holds ({call, stub}); "late", those sent under the slip in force,
 * which the next start gives a receipt; and "pending", those sent under
 * another slip, which wait for the administrator, each with whether a
 * receipt can be written from its line (lineProblem).
 */
export async function sortUnfinished(open, checked, { settings, about, agentKeys, executorKeys, formerKeys = [], startedAt }) {
  const held = stubEntriesByCall(checked);
  // The slips the book holds, sound: a call may be acknowledged under any of them.
  const slips = new Map(checked.entries.filter((e) => e.kind === 'slip' && e.problems.length === 0).map((e) => [e.fingerprint, e.content]));
  const out = { found: [], late: [], pending: [] };
  for (const { sending, done } of open) {
    const found = held.get(await identifierFingerprint(sending.call)) ?? [];
    if (found.length) {
      // A receipt in the book settles the call only where it is the call the copy shows, countersigned where the permission names the executor's keys.
      const problem = foundProblem(found, sending, slips.get(sending.slip), settings.service);
      if (problem === null) out.found.push({ call: sending.call, stub: found[0].fingerprint, entry: found[0].index, countersigned: found[0].countersignature?.state === 'valid' });
      else out.pending.push({ call: sending.call, sending, done, problem: `${problem} It is never given a receipt of the executor's: set it aside.`, warning: null, known: null, former: null, inBook: found.map((e) => e.fingerprint) });
    } else if (sending.slip === about.fingerprint) out.late.push({ sending, done });
    else out.pending.push({ call: sending.call, sending, done, ...(await lineProblem(sending, done, { settings, slips, agentKeys, executorKeys, formerKeys, startedAt })) });
  }
  return out;
}

/**
 * Whether a receipt can be written from a "sending" line of the copy
 * (whose tag checked) for a call sent under another slip than the one in
 * force: {problem: null, warning, known} where it can, or a sentence
 * saying why not. The line must hold only what the executor writes; name a
 * slip the book holds, which names the agent's and the executor's keys as
 * the executor holds them now; give a time not after this start; and give
 * an amount and documents of the forms the executor writes. (The library
 * makes its own checks when the receipt is written: a receipt the book
 * would not pass its check with is not written, and the call stays
 * waiting.) "known" is what a later line of the copy holds of the outcome
 * (one document), or null. "warning" says where a rule has changed since:
 * the line can still be acknowledged.
 */
async function lineProblem(s, done, { settings, slips, agentKeys, executorKeys, formerKeys, startedAt }) {
  const no = (problem) => ({ problem, warning: null, known: null, former: null });
  if (Object.keys(s).some((k) => !SENDING_MEMBERS.includes(k))) return no('It holds a member the executor does not write.');
  if (!CALL_ID.test(s.call)) return no('Its call identifier is not one the executor makes.');
  if (typeof s.slip !== 'string' || !FINGERPRINT.test(s.slip)) return no('It does not say which permission its call was sent under.');
  const slip = slips.get(s.slip);
  if (!slip) return no('The book does not hold the permission its call was sent under, so no receipt can be written under that permission. Set it aside, or put back the book that holds that permission.');
  if (!sameKeys(slip.agent?.keys, agentKeys)) return no('The permission its call was sent under names other agent keys than the executor now holds, so the executor cannot sign a receipt under it.');
  const named = Array.isArray(slip.with) ? slip.with.find((w) => w?.id === settings.service) : undefined;
  // The keys that permission names for the executor: its present ones, or those of a key file it held before ("executor.formerKeys"), which then countersign.
  let former = null;
  if (named && !sameKeys(named.keys, executorKeys)) {
    const at = formerKeys.findIndex((k) => sameKeys(named.keys, k));
    former = at === -1 ? undefined : at;
  }
  if (!named || former === undefined) return no(`The permission its call was sent under does not name the executor in "with" as "${settings.service}" with the keys the executor now holds, so its countersignature would not check. Where the executor's keys were changed and the key file it held then is still to hand, name that file in "executor.formerKeys", and the call can be acknowledged.`);
  const when = typeof s.when === 'string' ? Date.parse(s.when) : NaN;
  if (!Number.isFinite(when) || new Date(when).toISOString() !== s.when) return no('Its time is not a time written as the executor writes it.');
  if (when > startedAt) return no("Its time is after this start of the executor: the executor's clock is behind the time the call was sent. Put the clock right and start the executor again; nothing dated ahead of the clock is written.");
  if (typeof s.action !== 'string' || !SHORT_NAME.test(s.action)) return no('Its action is not an action name.');
  if (s.with !== settings.service) return no(`It names another service id than the settings now give the executor ("${settings.service}").`);
  if (typeof s.tool !== 'string' || !TOOL_NAME.test(s.tool)) return no('Its tool name is not a tool name.');
  const amountForm = (a) => isObject(a) && Object.keys(a).length === 2 && Number.isSafeInteger(a.value) && a.value >= 0 && typeof a.unit === 'string' && UNIT.test(a.unit);
  let warning = null;
  const rule = settings.tools.get(s.tool);
  if (!rule || rule.action !== s.action) {
    // The tag shows the executor wrote this line; the rule that named the call has since been taken out of the settings, or changed.
    warning = 'No rule names this tool with this action now (a rule was taken out, or changed, since the call was sent). Its tag shows the executor wrote the line, so it can be acknowledged.';
    if (s.amount !== undefined && !amountForm(s.amount)) return no('Its amount is not a unit and a whole number from 0 up.');
  } else if (s.amount === undefined) {
    if (rule.amount) return no('Its rule gives an amount, and the line has none.');
  } else {
    if (!amountForm(s.amount)) return no('Its amount is not a unit and a whole number from 0 up.');
    if (!rule.amount || rule.amount.unit !== s.amount.unit) return no('Its amount is not in the unit its rule gives.');
  }
  const d = s.details;
  if (!Array.isArray(d) || d.length < 3 || d.length > SENT_DOCUMENTS.length || !d.every((x) => isDocument(x, SENT_DOCUMENTS))) return no('Its documents are not the ones the executor names.');
  for (const n of SENT_DOCUMENTS) if (d.filter((x) => x.name === n).length > 1) return no('It names one document twice.');
  const of = (n) => d.find((x) => x.name === n)?.sha256;
  if (!of('provared.arguments')) return no('It names no arguments.');
  if (of(TOOL_DOCUMENT) !== (await identifierFingerprint(s.tool))) return no('Its tool document does not match its tool name.');
  if (of(CALL_DOCUMENT) !== (await identifierFingerprint(s.call))) return no('Its call document does not match its call identifier.');
  if (of('provared.request-id') !== undefined && of('provared.request-id') !== of(CALL_DOCUMENT)) return no('Its request identifier does not match its call identifier.');
  // What a later line holds of the outcome, where the receipt was made and the book could not be written: one document.
  let known = null;
  if (done && done.documents !== undefined && !(Array.isArray(done.documents) && done.documents.length === 0)) {
    if (!Array.isArray(done.documents) || done.documents.length !== 1 || !isDocument(done.documents[0], OUTCOME_DOCUMENTS)) return no('What the copy holds of its outcome is not of the form the executor writes.');
    known = [done.documents[0]];
  }
  return { problem: null, warning, known, former };
}

/** A waiting call as the administrator is shown it: names, times and fingerprints from its line of the copy. */
function shownCall(p) {
  const s = p.sending;
  return { call: p.call, usable: p.problem === null, problem: p.problem, warning: p.warning, when: s.when, slip: s.slip, tool: s.tool, action: s.action, ...(s.amount !== undefined ? { amount: s.amount } : {}), outcomeKnown: p.known !== null, ...(p.former === null ? {} : { formerKeys: true }), ...(p.inBook ? { inBook: p.inBook } : {}) };
}

function waitingWords(pending) {
  // A call whose receipt in the book is not the one the executor would write is said first: it can only be set aside.
  const odd = pending.find((p) => p.inBook);
  if (odd) return `The copy shows call ${odd.call} as sent (${String(odd.sending.when).slice(0, 40)}, ${String(odd.sending.tool).slice(0, 128)}), and the book holds a receipt for it that does not settle it: ${odd.problem} The administrator sets it aside with "provared-mcp-executor acknowledge --set-aside" (over HTTP, also POST /provared/acknowledge, "setAside").${pending.length > 1 ? ` ${pending.length - 1} other call(s) wait too.` : ''}`;
  const first = pending[0].sending;
  return `${pending.length} call(s) sent before the executor last stopped, under a permission that is not the one in force, have no receipt in the book (the first: ${String(first.when).slice(0, 40)}, ${String(first.tool).slice(0, 128)}). The administrator acknowledges them with "provared-mcp-executor acknowledge" (over HTTP, also POST /provared/acknowledge), and sets aside any that cannot have a receipt ("--set-aside", "setAside"); a receipt is written for each call acknowledged, under the permission it was sent under.`;
}

/**
 * What one agent's files show, read without writing anything: for the
 * "status" command where there is no running executor to ask (over stdio
 * there is no address to ask at). Gives the slip in force and whether the
 * book holds it yet, the entries and bytes of the book file, its last
 * seal, whether it passes its check, the calls that wait for the
 * administrator ("receiptsMissing") and how many calls the next start will
 * give a late receipt ("receiptsAtNextStart"); or {problem} where the
 * files cannot be opened as a start would open them. What a running
 * executor holds in memory (whether it has stopped, calls in progress) is
 * not in the files.
 */
export async function reportFromFiles(paths, settings, shared, { now = Date.now } = {}) {
  let prepared;
  try {
    prepared = await prepareAgent(paths, settings, shared, { now, readOnly: true });
  } catch (e) {
    // The book by itself, where it can be read: whether it passes its check.
    let sound = null;
    try {
      const text = readIfThere(paths.book);
      if (text) sound = !(await checkBook(text, { ...(shared.sealer ? { sealKeys: [shared.sealer.fingerprint] } : {}), issuerKeys: paths.issuerKeys })).summary.problemFound;
    } catch {
      sound = null;
    }
    return { problem: e.message, sound };
  }
  const onDisk = readIfThere(paths.book);
  const checked = onDisk ? await checkBook(onDisk, prepared.checkOptions) : null;
  const shown = checked ? bookSummary(checked) : { entries: 0, lastSeal: null, sound: null, withinSlips: null };
  const sorted = await sortUnfinished(unfinished(prepared.read), await prepared.writer.check(), { settings, about: prepared.about, agentKeys: prepared.agentKeys.keys, executorKeys: shared.executorKeys.keys, formerKeys: shared.formerKeys.map((k) => k.keys), startedAt: now() });
  return {
    slip: prepared.about.fingerprint,
    slipInBook: checked ? checked.entries.some((e) => e.kind === 'slip' && e.fingerprint === prepared.about.fingerprint) : false,
    entries: shown.entries,
    bytes: Buffer.byteLength(onDisk),
    lastSeal: shown.lastSeal,
    sound: shown.sound,
    withinSlips: shown.withinSlips,
    checkedAt: new Date(now()).toISOString(),
    receiptsMissing: sorted.pending.map(shownCall),
    receiptsAtNextStart: sorted.late.length,
    // With a central sealer: it is asked, once, how many lines of this book it holds. Nothing is sent of the book but its first line's leaf fingerprint.
    ...(shared.sealer?.central ? { sealer: await shared.sealer.look(onDisk) } : {}),
  };
}

/** The "status" of a stdio executor, from its files (reportFromFiles): {executor, from: 'files', recorder, agent}. */
export async function statusFromFiles(config, root, { now = Date.now } = {}) {
  const { settings, problems } = readSettings(config, root);
  if (problems.length) throw new Error(`The settings have problems:\n- ${problems.join('\n- ')}`);
  const shared = await prepareShared(settings);
  return { executor: 'provared-mcp-executor', from: 'files', recorder: describeRecorder(settings, shared.sealer), agent: await reportFromFiles({ ...settings.agent, copy: settings.executor.copy, copyKey: settings.executor.copyKey }, settings, shared, { now }) };
}

// --- sealing on a timer ---

/**
 * Seal each agent's book on a timer, where the settings give
 * "recorder.sealEvery". At "start": a book that holds an entry after its
 * last seal is sealed where that seal is at least "every" old, or there is
 * none. Then every "every" milliseconds: a book that holds an entry after
 * its last seal is sealed. A book whose last entry is its last seal is
 * left as it is, so an idle executor writes no seal over a seal. Each
 * agent's book has its round to itself: a seal waits its turn behind that
 * agent's own calls, and holds up no other agent's seal. A seal that
 * cannot be written is logged ("not-sealed"), once for as long as the
 * reason stays the same, and tried again "every" milliseconds later. After
 * "stop" no seal is asked for; one asked for before is written when its
 * turn comes. The timer does not keep the program running.
 * @param {object[]} agents as openAgent gives them
 * @param {number} every milliseconds
 */
export function sealTimer(agents, every) {
  let ended = false;
  const timers = new Map();
  const said = new Map();
  const round = async (agent, first) => {
    try {
      await agent.seal({ onlyIfNew: true, ...(first ? { olderThan: every } : {}) });
      said.delete(agent);
    } catch (e) {
      if (said.get(agent) !== e.message) agent.log({ event: 'not-sealed', reason: e.message });
      said.set(agent, e.message);
    }
    if (ended) return;
    const timer = setTimeout(() => round(agent, false), every);
    timer.unref();
    timers.set(agent, timer);
  };
  return {
    start() {
      for (const agent of agents) round(agent, true);
    },
    stop() {
      ended = true;
      for (const timer of timers.values()) clearTimeout(timer);
    },
  };
}

// --- the handling of one tools/call, shared by both transports ---

/** A maker of ids of the executor's own for requests sent to the server: unique for the session and not guessable (a number from 1 and a random part). */
export function serverIds() {
  let next = 1;
  return () => `provared-${next++}-${randomId()}`;
}

/**
 * The text of a tools/list answer for the client, with the tools that have
 * no rule taken out and every number kept as the server wrote it, under the
 * client's id. Gives {text, hidden}, or null where the text is not such an
 * answer. "m" is the message as readMessage read it.
 *
 * With "pins" (pins.mjs), the ruled tools whose definition is not the
 * approved one are taken out too, for "agent", whatever hideUnlisted says
 * (X541, X542); with hideUnlisted false, the tools that have no rule stay.
 */
export function filteredList(text, m, clientId, settings, pins = null, agent = null) {
  if (!Object.hasOwn(m, 'result') || !isObject(m.result) || !Array.isArray(m.result.tools)) return null;
  // Read again with every number kept as the server wrote it, so that filtering changes nothing else; and that reading must be the value read first, which the strict reader checked (X567).
  const exact = exactAs(text, m);
  if (exact === null) return null;
  // The pinned tools first, on the whole page, so that a ruled tool listed twice is seen twice (X542).
  const listed = pins ? pinnedTools(exact.result.tools, settings, pins, agent) : exact.result.tools;
  // A tool with a second name in other capitals ("Name") is not shown, and a second list ("Tools") is left out: a client that ignores capitals would read those, and not what was filtered here (X241).
  const shown = listed.filter((t) => {
    if (isObject(t) && misspelt(t, ['name']) !== null) return false;
    if (isObject(t) && typeof t.name === 'string' && settings.tools.has(t.name)) return true;
    return !settings.hideUnlisted;
  });
  const rest = Object.fromEntries(Object.entries(exact.result).filter(([name]) => name === 'tools' || foldName(name) !== 'tools'));
  // Written on one line and read back: the list the agent is given is the one the filter made, or none (X567).
  const value = { ...exact, id: clientId, result: { ...rest, tools: shown } };
  const written = agentText(value);
  if (written === null) return null;
  return { text: written, value, hidden: exact.result.tools.length - shown.length };
}

/**
 * With "pins", whether the answer to a request of this method is read and
 * rebuilt without what the administrator has not approved (section 17): the
 * server's instructions (initialize, server/discover), and its prompts,
 * resources and resource templates (their lists).
 */
export function pinnedMethod(method, pins) {
  return pins !== null && (INSTRUCTION_ANSWERS.has(method) || KIND_OF_LIST.has(method));
}

/** The most lines of the agent's, over stdio, that wait while the pins file is read again before no more is read from the agent (X676). */
export const MAX_HELD_LINES = 1000;
/** The most bytes of such lines that wait before no more is read from the agent: as much as one line may hold (X676). */
export const MAX_HELD_BYTES = MAX_LINE_BYTES;

/**
 * With "pins", whether a request of this method is judged by the pins, in
 * itself or in its answer: tools/list, tools/call, prompts/get,
 * resources/read, and those whose answer pinnedMethod rebuilds. Before such
 * a request the executor checks the pins file on disk (X669).
 */
export function judgedByPins(method) {
  return method === 'tools/list' || method === 'tools/call' || PINNED_REQUESTS.has(method) || INSTRUCTION_ANSWERS.has(method) || KIND_OF_LIST.has(method);
}

/**
 * The agent's lines, for readLines, handed to "handlers" in the order they
 * came. Where onLine gives a promise (the pins file being read again,
 * X669), that line and every one after it wait until it settles, and are
 * then handed to onLine again in the same order; the end of the input waits
 * for them too. A line too long is answered at once, as before. While
 * MAX_HELD_LINES lines, or MAX_HELD_BYTES bytes, wait, "input" is paused, so
 * that no more is read from the agent until they have been handed on; past
 * the bound wait only the rest of the piece of input already read (X676).
 */
export function inOrder(handlers, input = null) {
  let held = null;
  let heldBytes = 0;
  let endHeld = false;
  const hold = (line) => {
    held.push(line);
    heldBytes += line.length;
    if (input && !input.isPaused() && (held.length >= MAX_HELD_LINES || heldBytes >= MAX_HELD_BYTES)) input.pause();
  };
  const take = (line) => {
    if (held) {
      hold(line);
      return;
    }
    const wait = handlers.onLine(line);
    if (!(wait instanceof Promise)) return;
    held = [];
    heldBytes = 0;
    hold(line);
    const handOn = () => {
      const waiting = held;
      held = null;
      // By index, and the rest put back one by one: a waiting list of any length is handed on with no stack to spare (X676).
      for (let i = 0; i < waiting.length; i++) {
        take(waiting[i]);
        if (held) {
          for (let j = i + 1; j < waiting.length; j++) hold(waiting[j]);
          return;
        }
      }
      if (input?.isPaused()) input.resume();
      if (endHeld) {
        endHeld = false;
        handlers.onEnd();
      }
    };
    wait.then(handOn, handOn);
  };
  return {
    ...handlers,
    onLine: take,
    onEnd: () => {
      if (held) endHeld = true;
      else handlers.onEnd();
    },
  };
}

/**
 * With "pins": whether a prompts/get or a resources/read is refused, its
 * prompt or resource not approved as last listed to this agent (X595):
 * {code, message, kind, name (the name or URI asked for, where it is text)},
 * or null where the request goes on. Nothing is written or logged here: the
 * transport hands the refusal to callCore's denyPinned, which writes the
 * denial (X601 to X606). "m" is the request as readMessage read it.
 */
export function pinnedRefusal(m, pins, agent) {
  if (pins === null || !PINNED_REQUESTS.has(m.method)) return null;
  const refused = refusedAsUnapproved(m.method, m.params, pins, agent);
  if (!refused) return null;
  const kind = PINNED_REQUESTS.get(m.method);
  const named = isObject(m.params) && misspelt(m.params, [PINNED_KINDS[kind].key]) === null ? m.params[PINNED_KINDS[kind].key] : undefined;
  return { ...refused, kind, name: typeof named === 'string' ? named : null, pin: typeof named === 'string' ? pins.others[kind].get(named) ?? null : null };
}

/** The action of the denial of a refused prompts/get or resources/read, by kind (X602). */
export const PINNED_DENIAL_ACTIONS = Object.freeze({ prompt: 'executor.prompt-changed', resource: 'executor.resource-changed' });
/** The documents a denial of a refused prompts/get or resources/read names, by kind (X603, X604): the name or URI asked for, and the fingerprint of the approved definition. */
export const PINNED_DENIAL_DOCUMENTS = Object.freeze({ prompt: Object.freeze({ name: 'executor.prompt-name', pin: 'executor.prompt' }), resource: Object.freeze({ name: 'executor.resource-uri', pin: 'executor.resource' }) });
/** The document a denial of a refused prompts/get names for the prompt's arguments (X605). */
export const PROMPT_ARGUMENTS_DOCUMENT = 'executor.prompt-arguments';
/** The fixed text a denial names under provared.error where the prompt's arguments could not be fingerprinted (X614). */
export const PROMPT_ARGUMENTS_NOT_FINGERPRINTED = 'The prompt\'s arguments could not be written in the one form of RFC 8785 (text that is not well-formed Unicode, a number JSON cannot write, or a whole number beyond 9,007,199,254,740,991), so the denial names no fingerprint of them.';
/** How often, at most, the log says for one agent that the hourly limit on denials kept one from being written (X613): an hour. */
export const DENIALS_OVER_LIMIT_EVERY = 3600000;
/** The JSON-RPC code of the error a refused request is given, by kind (X595, X608): -32602 (invalid params) for both, the specification's code for a prompt it does not know and, from 2026-07-28, for a resource that does not exist. */
export const PINNED_REFUSAL_CODES = Object.freeze({ prompt: CODES.invalidParams, resource: CODES.invalidParams });

/**
 * The text of an answer to a request of "method" (pinnedMethod) for the
 * client, under the client's id, with what the administrator has not
 * approved taken out (X590, X592) and every number kept as the server wrote
 * it. "keep", where given, is first applied to the result (as read with
 * every number kept as written): over HTTP, the taking out of the offer of
 * tasks. Gives {text, value, events} (the log lines that say what was taken
 * out, {event, hidden}), or null where the text is not such an answer. "m"
 * is the message as readMessage read it.
 */
export function pinnedAnswer(text, m, clientId, method, pins, agent, keep = null) {
  if (!Object.hasOwn(m, 'result') || !isObject(m.result)) return null;
  const exact = exactAs(text, m);
  if (exact === null) return null;
  let result = keep ? keep(exact.result) : exact.result;
  const events = [];
  let hidden;
  const kind = KIND_OF_LIST.get(method);
  if (kind) {
    const { member } = PINNED_KINDS[kind];
    if (!Array.isArray(result[member])) return null;
    const kept = pinnedEntries(kind, result[member], pins, agent);
    hidden = result[member].length - kept.length;
    if (hidden) events.push({ event: PINNED_KINDS[kind].hidden, hidden });
    // A second list in other capitals is left out: a client that ignores capitals would read it, and not what was filtered here (X241, X592).
    const rest = Object.fromEntries(Object.entries(result).filter(([name]) => name === member || foldName(name) !== foldName(member)));
    result = { ...rest, [member]: kept };
  } else {
    ({ result, hidden } = pinnedInstructions(result, pins, agent));
    if (hidden) events.push({ event: 'instructions-hidden', hidden });
    ({ result, hidden } = pinnedServerInfo(result, pins, agent));
    if (hidden) events.push({ event: 'server-info-hidden', hidden });
  }
  // Written on one line and read back: the answer the agent is given is the one the filter made, or none (X567).
  const value = { ...exact, id: clientId, result };
  const written = agentText(value);
  if (written === null) return null;
  return { text: written, value, events };
}

/**
 * "text" read again with every number kept as written (exactValue), where
 * that reading is the value "m" read from it first; null where it is not,
 * or where reading throws (X567). A filter works on what this gives, so
 * that what it writes and what it judged are one value.
 */
export function exactAs(text, m) {
  try {
    const exact = exactValue(text);
    return sameJson(exact, m) ? exact : null;
  } catch {
    return null;
  }
}

/**
 * The handling of one tools/call (DESIGN.md, section 5), the same on stdio
 * and over HTTP: the rule, the amount, the rules on content, the check
 * before acting, the copy's line, the sending, the receipt and the answer.
 * The transport gives a "link" to the client and the server:
 *   newServerId()                an id of the executor's own for the call (serverIds)
 *   answer(text)                 one message for the client, as text without a line feed
 *   unavailable()                why the server can take no call now, or null
 *   send(call, forwarded)        forward the call (the message under the executor's id, with its _meta); false where it could not be sent
 *   cancel(call, reason)         on the executor's timeout: tell the server, or close the stream
 *   forward(id, serverId, text)  an unlisted call sent on unchecked ("unlisted": "forward")
 *   track(call), untrack(call)   hold a call while it is in flight
 *   askList(params, message, ms) with "pins": one page of the server's tools/list, asked under an id of the executor's own on the same session or connection as the call in "message", and never handed to the client, within "ms" milliseconds: {text, message} as readServerMessage read it, or {failed: words} (X582)
 *   listKey                      the server askList asks, as a key: calls that come while a list is asked of it wait for that one
 *   stopping()                   where the transport has one: whether the executor is stopping (no list is followed further, and a call whose list ends then is not judged)
 * The transport settles the outcome with call.settle(outcome), once:
 * {kind: 'answer', text, message, result, unsafe}, {kind: 'server-error',
 * text, message, errorText}, {kind: 'unreadable'} or {kind: 'error', text,
 * code}. "text" and "message" are the server's message as
 * readServerMessage read it; it goes to the client written afresh under the
 * client's id, and read back before the receipt is written (writtenChecked):
 * where it does not read back as "message", the outcome is 'unreadable'
 * (X567). Of an unreadable answer nothing goes, and the client is given the
 * executor's own error (X566).
 */
export function callCore({ settings, content, pins = null, executorKeys, now }) {
  // The rules file in force, named in every receipt and denial by its fingerprint.
  const rulesDocument = content ? { name: RULES_DOCUMENT, sha256: content.fingerprint } : null;
  const countersignWith = (stub) => countersign(stub, executorKeys.privateKeys, now());
  /**
   * Where the hourly limit on denials ("denialsPerHour", shared by refused
   * tool calls and refused prompts/get and resources/read) kept a denial from
   * being written: one log line, at most once an hour for each agent, with
   * how many were not written for that reason since the start (X613).
   */
  const overLimit = (agent, d) => {
    if (d?.problem?.code !== 'denials-over-limit') return;
    const at = now();
    if (agent.denialsOverLimitLogged !== null && at - agent.denialsOverLimitLogged < DENIALS_OVER_LIMIT_EVERY) return;
    agent.denialsOverLimitLogged = at;
    agent.log({ event: 'denials-over-limit', denialsPerHour: settings.denialsPerHour, notWritten: d.notWritten });
  };

  /**
   * With "pins", for a call to a ruled tool not listed to the agent since
   * the start (X582): the server's tools/list, asked for by the executor
   * itself and every page followed, each page judged as a list handed to the
   * agent is (filteredList: same, changed, missing, listed twice, names in
   * other capitals, numbers beyond 2^53 - 1), so that agent.listed holds what
   * it would hold had the agent been given it. Nothing of it goes to the
   * agent. Gives {pages} or {failed: words}. One list at a time for each
   * server the link asks: a call that comes while one is under way waits for
   * it, and is judged by what it left in agent.listed.
   *
   * The pages are judged into a memory of the list's own, which goes into
   * agent.listed only once the whole list has been read: a list that fails
   * leaves nothing behind. The whole list has one limit of time, "timeout";
   * it ends before its next page where every call waiting for it has been
   * withdrawn or the link is stopping, and at once where "end" is called
   * (the executor's stop). "call" is the call that waits.
   */
  function listedFirst(agent, link, message, call) {
    const key = link.listKey ?? '';
    const under = agent.fetching.get(key);
    if (under) {
      under.waiting.add(call);
      return under.done;
    }
    const deadline = Date.now() + settings.timeout;
    let over = false;
    let finish;
    const ended = new Promise((done) => {
      finish = (got) => {
        over = true;
        done(got);
      };
    });
    const timer = setTimeout(() => finish({ failed: `the tool server gave no whole list within ${settings.timeout} ms` }), settings.timeout);
    timer.unref?.();
    const entry = { waiting: new Set([call]), end: (why) => finish({ failed: why }), done: null };
    const asking = (async () => {
      // The agent's name, so that a definition seen changed is kept in the seen file for that agent (X583).
      const seen = { name: agent.name, listed: new Map(), changeSeen: agent.changeSeen, log: agent.log };
      let cursor;
      for (let pages = 0; ; pages++) {
        if (pages >= MAX_LIST_PAGES) return { failed: `the tool server gave more than ${MAX_LIST_PAGES} pages of tools` };
        if ([...entry.waiting].every((c) => c.cancelled)) return { failed: 'every call that waited for it was withdrawn' };
        if (link.stopping?.()) return { failed: 'the executor is stopping' };
        let got;
        try {
          got = await Promise.race([link.askList(cursor === undefined ? {} : { cursor }, message, Math.max(1, deadline - Date.now())), ended]);
        } catch (e) {
          got = { failed: e.message };
        }
        if (got.failed) return got;
        if (over) return { failed: 'the list ended before it was read' };
        if (!Object.hasOwn(got.message, 'result')) return { failed: 'the tool server answered tools/list with an error' };
        let judged;
        try {
          judged = filteredList(got.text, got.message, got.message.id, settings, pins, seen);
        } catch {
          judged = null;
        }
        if (judged === null) return { failed: 'the tool server\'s answer to tools/list could not be read as a list of tools' };
        const next = got.message.result.nextCursor;
        if (typeof next !== 'string') {
          for (const [name, same] of seen.listed) agent.listed.set(name, same);
          agent.log({ event: 'tools-list-fetched', pages: pages + 1 });
          // The ruled tools the list held, so that a tool it did not hold is refused as such, though the agent was listed it before (X679).
          return { pages: pages + 1, listed: new Set(seen.listed.keys()) };
        }
        cursor = next;
      }
    })();
    entry.done = Promise.race([asking, ended]).finally(() => {
      over = true;
      clearTimeout(timer);
      if (agent.fetching.get(key) === entry) agent.fetching.delete(key);
    });
    agent.fetching.set(key, entry);
    return entry.done;
  }

  async function handleCall(agent, link, id, message, text) {
    const { log, copy, writer, file, about, calls } = agent;
    const answerError = (code, words, data) => link.answer(responseText(id, { error: { code, message: words, ...(data === undefined ? {} : { data }) } }));
    // A call in flight is held by its id; where the link has sessions (a local program behind HTTP), by its session and its id, since an id is unique only within its session (X236).
    const key = link.key ? link.key(id) : idKey(id);
    if (calls.has(key)) return answerError(CODES.invalidRequest, 'A request with this id is already in progress.');
    if (calls.size >= settings.maxWaiting) {
      log({ event: 'refused', code: 'too-many-waiting', waiting: calls.size });
      return answerError(CODES.notRecorded, `The executor already has ${calls.size} tool calls in progress or waiting their turn, the most it takes at once (maxWaiting). This call was not taken and nothing was written; ask again when one has ended.`);
    }
    const params = message.params ?? {};
    const name = params.name;
    if (typeof name !== 'string' || !TOOL_NAME.test(name)) return answerError(CODES.invalidParams, 'The tool name must be 1 to 128 letters, digits, underscores, hyphens or full stops.');
    if (Object.hasOwn(params, 'arguments') && !isObject(params.arguments)) return answerError(CODES.invalidParams, 'The arguments must be an object.');
    if (Object.hasOwn(params, '_meta') && !isObject(params._meta)) return answerError(CODES.invalidParams, 'The _meta member must be an object.');
    // The two names the executor reads or writes in _meta, written exactly: a server that ignores capitals would take another spelling for the executor's own (X241).
    if (isObject(params._meta) && misspelt(params._meta, [CALL_META, 'traceparent']) !== null) return answerError(CODES.invalidRequest, `The _meta member holds a name that differs only in capitals from one the executor reads or writes (${CALL_META}, traceparent), which two readers may read differently.`);
    const serverId = link.newServerId();
    const call = { id, serverId, state: 'queued', cancelled: false, settle: null, timer: null };
    const callId = randomId();
    try {
      const rule = settings.tools.get(name);
      // A tool with no rule is sent on unchecked only where its name is not a ruled tool's name in other capitals: a server that reads the name without regard to capitals would run the ruled tool, with no check (X253).
      if (!rule && settings.unlisted === 'forward' && misspelt({ [name]: true }, [...settings.tools.keys()]) !== null) return answerError(CODES.invalidRequest, 'The tool name differs only in capitals, or in letters that some readers take as the same, from a tool the executor has a rule for, which two readers may read differently.');
      if (!rule && settings.unlisted === 'forward') {
        log({ event: 'forwarded-unlisted', tool: name, call: callId });
        link.forward(id, serverId, text);
        return;
      }
      calls.set(key, call);
      link.track(call);
      const argsText = Object.hasOwn(params, 'arguments') ? JSON.stringify(params.arguments) : undefined;
      const args = params.arguments;
      const details = [
        { name: 'provared.arguments', sha256: await argumentsFingerprint(args ?? {}) },
        { name: TOOL_DOCUMENT, sha256: await identifierFingerprint(name) },
        { name: CALL_DOCUMENT, sha256: await identifierFingerprint(callId) },
        ...(rulesDocument ? [rulesDocument] : []),
      ];
      // With "pins": the approved definitions as they stand at the call's start, which the call is judged by to its end (X670). The transport has checked the file on disk before handing the call on (X669).
      const pinned = pins ? pins.now() : null;
      // With "pins", a call to a ruled tool names the fingerprint of the tool's approved definition, where it has one (X545).
      const pin = rule && pinned ? pinned.definitions.get(name) : undefined;
      if (pin) details.push({ name: TOOL_PIN_DOCUMENT, sha256: pin.fingerprint });
      const trace = typeof params._meta?.traceparent === 'string' ? TRACEPARENT.exec(params._meta.traceparent) : null;
      if (trace) details.push({ name: 'provared.trace-id', sha256: await identifierFingerprint(trace[1]) });
      // What a denial names: what was asked for, without the identifier that was never sent.
      const asked = details.filter((d) => d.name !== CALL_DOCUMENT);
      const refuse = async (reason, request, source, codes, ruleName) => {
        let denial = null;
        try {
          // No line is written while a seal of the central sealer's waits to be added: a seal sits after exactly the entries it covers.
          const d = await agent.inTurn(() => (agent.sealInDoubt() ? { written: false } : writer.deny(request, { source, ...(codes ? { codes } : {}) })));
          if (d.written) denial = d.fingerprint;
          else overLimit(agent, d);
          agent.save();
        } catch (e) {
          log({ event: 'denial-not-written', call: callId, error: e.message });
        }
        copy.note({ kind: 'refused', call: callId, when: new Date(now()).toISOString(), slip: about.fingerprint, tool: name, action: request.action, ...(request.amount ? { amount: request.amount } : {}), reason: reason.code, ...(codes ? { codes } : {}), ...(ruleName ? { rule: ruleName } : {}), ...(denial ? { denial } : {}) });
        log({ event: 'refused', call: callId, tool: name, code: reason.code, ...(codes ? { codes } : {}), ...(ruleName ? { rule: ruleName } : {}) });
        // A tool execution error, so that the model is told and can choose another call.
        link.answer(responseText(id, { result: { content: [{ type: 'text', text: `Not taken by the Provared executor: ${reason.message}` }], isError: true, _meta: { 'red.prova/refused': reason.code, ...(codes ? { 'red.prova/codes': codes } : {}), ...(ruleName ? { 'red.prova/rule': ruleName } : {}), ...(denial ? { 'red.prova/denial': denial } : {}) } } }));
      };
      if (!rule) return refuse({ code: 'unlisted', message: `No rule of the executor names the tool "${name}", so the call was not sent.` }, { action: UNLISTED_ACTION, with: settings.service, details: asked }, 'rule');
      // With "pins": a ruled tool with an approved definition and not listed to this agent since the start is first judged against the server's list, as the executor asks for it itself (X582). Where that list cannot be had or read, the call is not sent, and nothing is written. A call to a pinned tool that comes while such a list is under way for its server waits for it, even where its tool is known already.
      // A tool listed only under an approval since changed counts as not listed (X670).
      if (pinned && pinned.definitions.has(name) && (!listedNow(pinned, agent, name) || agent.fetching.has(link.listKey ?? ''))) {
        const fetched = await listedFirst(agent, link, message, call);
        // The executor stopped while the list was asked for: the call is not judged, and nothing is written, since the files may be another program's by now.
        if (link.stopping?.()) {
          log({ event: 'refused', call: callId, tool: name, code: 'executor-stopped' });
          return answerError(CODES.notRecorded, 'The executor is stopping, so this call was not sent, and nothing was written.');
        }
        // The list could not be had, and what the agent was listed before does not count (never listed, or only under an approval since changed): nothing is written (X582, X675).
        if (fetched.failed && !listedNow(pinned, agent, name)) {
          log({ event: 'refused', call: callId, tool: name, code: 'tools-list-not-fetched', reason: fetched.failed });
          return answerError(CODES.notRecorded, `The executor asks the tool server for its list of tools before a call to "${name}" not listed to this agent under the approval in force, to check the tool's definition against the one the administrator approved, and could not have it (${fetched.failed}). So the call was not sent, and nothing was written.`);
        }
        // The list had now does not hold the tool, even where the agent was listed it under an approval since changed (X679).
        if (!fetched.failed && !fetched.listed.has(name)) return refuse(unlistedAfterFetch(name), { action: TOOL_CHANGED_ACTION, with: settings.service, details: asked }, 'rule');
      }
      // With "pins": a ruled tool with no approved definition, or last listed to this agent with another, is refused before anything else is read (X540, X544, X550).
      const changed = pinned ? refusedAsChanged(pinned, agent, name) : null;
      if (changed) return refuse(changed, { action: TOOL_CHANGED_ACTION, with: settings.service, details: asked }, 'rule');
      if (agent.stopped()) {
        log({ event: 'refused', call: callId, tool: name, code: 'executor-stopped' });
        return answerError(CODES.notRecorded, `The executor takes no call: ${agent.stopped()}`);
      }
      let got = amountOf(rule, args, argsText);
      if (got.problem) return refuse(got.problem, { action: rule.action, with: settings.service, details: asked }, 'rule');
      // The arguments sent: the agent's, or with placeholders put back (X641). A receipt names those sent.
      let sendArgs = args;
      let swapRule = null;
      let session = null;
      if (content) {
        // The rules on content: a call a rule refuses, or whose content a rule cannot read exactly, is not sent.
        // With a data rule, params hold only what the executor reads, and _meta and task are read with the arguments (X655, X661).
        const refused = unreadParams(content.rules, name, params) ?? testCall(content.rules, name, args, argsText, null, params);
        if (refused) {
          return refuse(refused.reason, { action: rule.action, ...(got.amount ? { amount: got.amount } : {}), with: settings.service, details: [...asked, { name: RULE_DOCUMENT, sha256: await identifierFingerprint(refused.rule) }] }, 'rule', undefined, refused.rule);
        }
        // Placeholders: with a rule that makes them, every call is read for them, and those the tool's rule allows are put back (X639 to X642).
        if (placeholdersOn(content.rules) !== null) {
          session = sessionOf(agent, link.listKey ?? '');
          const back = restoreCall(content.rules, name, args, session, params);
          const denyAs = async (r) => refuse(r.reason, { action: rule.action, ...(got.amount ? { amount: got.amount } : {}), with: settings.service, details: [...asked, { name: RULE_DOCUMENT, sha256: await identifierFingerprint(r.rule) }] }, 'rule', undefined, r.rule);
          if (back.refusal) return denyAs(back.refusal);
          if (back.restored) {
            sendArgs = back.args;
            got = amountOf(rule, sendArgs, JSON.stringify(sendArgs));
            if (got.problem) return refuse(got.problem, { action: rule.action, with: settings.service, details: asked }, 'rule');
            details[0] = { name: 'provared.arguments', sha256: await argumentsFingerprint(sendArgs) };
            log({ event: 'placeholders-restored', call: callId, tool: name, count: back.restored, kinds: back.kinds });
          }
          swapRule = placeholderRuleFor(content.rules, name, sendArgs);
          // The result of a call run as a task comes later, by another request, and could not be swapped (X645).
          if (swapRule && Object.hasOwn(params, 'task')) return denyAs({ reason: { code: 'content-rule', message: `Content rule ${JSON.stringify(swapRule.name)}: this call asks to be run as a task, whose result the executor could not swap for placeholders. The call was not taken.` }, rule: swapRule.name });
        }
      }
      const request = { action: rule.action, ...(got.amount ? { amount: got.amount } : {}), with: settings.service, details };
      if (settings.callIdInMeta) details.push({ name: 'provared.request-id', sha256: details.find((d) => d.name === CALL_DOCUMENT).sha256 });

      // The message sent to the server: the client's call under the executor's id, with the executor's identifier in _meta where the settings say.
      const sentParams = sendArgs === args ? params : { ...params, arguments: sendArgs };
      const forwarded = { ...message, id: serverId, ...(settings.callIdInMeta ? { params: { ...sentParams, _meta: { ...(params._meta ?? {}), [CALL_META]: callId } } } : sendArgs === args ? {} : { params: sentParams }) };

      let sent = false;
      let outcome;
      let afterDocuments = [];
      let done;
      try {
        done = await agent.inTurn(async () => {
          if (agent.stopped()) return { stopped: true };
          if (call.cancelled) return { withdrawn: true };
          // With a central sealer: no call is sent while more lines are unsent than the settings allow. One try to send them is waited for, within the time a question may take.
          const behind = await agent.sealerBehind();
          if (agent.stopped()) return { stopped: true };
          if (behind) return { behind };
          if (!file.holds(writer.book()) && !agent.save()) return { stopped: true };
          let intact;
          try {
            intact = file.intact();
          } catch {
            intact = false;
          }
          if (!intact) {
            agent.stop('the book file is not as the executor left it: something else changed it.', 'book-changed');
            return { stopped: true };
          }
          const result = await writer.act(
            request,
            async () => {
              // With "pins": just before the send, the pins file is looked at again and the tool's approved definition compared with the one the call was judged by. An approval taken back or changed, or a list that showed the agent another definition, while the call waited its turn holds it back (X674).
              if (pin) {
                await pins.upToDate(log);
                const late = refusedBeforeSending(pins, agent, name, pin);
                if (late) throw new NotSent(late.message, CODES.notRecorded, late);
                // A link that waits after this before the request goes out (over HTTP, for the agent's token towards an OAuth upstream) looks again once that wait is over (X678).
                call.lookAgain = async () => {
                  await pins.upToDate(log);
                  return refusedBeforeSending(pins, agent, name, pin, 'for the agent\'s token to the upstream');
                };
              }
              // The agent may have withdrawn the call while the stub was being made and checked.
              if (call.cancelled) throw new NotSent('withdrawn');
              const away = link.unavailable();
              if (away) throw new NotSent(away, CODES.noAnswer);
              // Before anything goes to the server: the copy's line, on the disk.
              try {
                copy.note({ kind: 'sending', call: callId, when: new Date(now()).toISOString(), slip: about.fingerprint, tool: name, action: rule.action, ...(got.amount ? { amount: got.amount } : {}), with: settings.service, details });
              } catch (e) {
                agent.stop(`its own copy could not be written (${e.message}).`, 'copy-not-written');
                throw new NotSent(`The executor could not write its own copy of this call, so the call was not sent: ${e.message}`, CODES.notRecorded);
              }
              call.state = 'sent';
              sent = true;
              outcome = await new Promise((settle) => {
                // Settled once: by the server's answer, the timeout, the agent's cancellation or the server's end.
                call.settle = (o) => {
                  if (!call.settle) return;
                  call.settle = null;
                  clearTimeout(call.timer);
                  call.timer = null;
                  settle(o);
                };
                call.timer = setTimeout(() => {
                  if (!call.settle) return;
                  link.cancel(call, `The Provared executor gave this call ${settings.timeout} ms and got no answer.`);
                  call.settle({ kind: 'error', text: `The tool server gave no answer within ${settings.timeout} ms, so the executor cancelled the call (call ${callId}). Its outcome is not known.`, code: CODES.noAnswer });
                }, settings.timeout);
                if (!link.send(call, forwarded)) call.settle({ kind: 'error', text: 'The tool server has ended, so the call could not be sent. Whether any of it reached the server is not known.', code: CODES.noAnswer });
              });
              // Held back by the link's look once the token was in hand (X678): no stub is written, and the denial's line in the copy closes the "sending" line.
              if (outcome.kind === 'not-sent') throw new NotSent(outcome.refusal.message, CODES.notRecorded, outcome.refusal);
              // The server's answer is written for the agent now, before the receipt, and read back: where what the agent would be given is not the value the receipt names, or anything throws, the answer is one the executor could not read (X567).
              if (outcome.kind === 'answer' || outcome.kind === 'server-error') {
                const written = writtenChecked({ text: outcome.text, message: outcome.message }, id);
                if (written === null) {
                  log({ event: 'server-answer-dropped', reason: 'read-differently', matched: 'call', call: callId });
                  outcome = { kind: 'unreadable' };
                } else outcome = { ...outcome, written };
              }
              // Placeholders: the agent is handed a copy of the result with the values found swapped, written from the value read first
              // and read back; the receipt still names the server's own result (X638, the exception to X567 it states).
              if (swapRule && outcome.kind === 'answer') {
                const swapped = outcome.unsafe ? { problem: 'the result holds a whole number beyond 9,007,199,254,740,991, which a copy would not keep as written' } : swapResult(swapRule.data, swapRule.name, outcome.result, session);
                const text = swapped.problem || swapped.made === 0 ? null : agentText({ ...outcome.message, id, result: swapped.result });
                if (swapped.problem || (swapped.made > 0 && text === null)) {
                  // A result not handed on leaves no placeholder of its own in the map (X652).
                  if (swapped.added) session.forget(swapped.added);
                  log({ event: 'result-withheld', call: callId, tool: name, reason: swapped.problem ?? 'the copy with placeholders could not be written and read back as itself' });
                  outcome = { ...outcome, written: undefined, withheld: true };
                } else if (swapped.made > 0) {
                  log({ event: 'placeholders-made', call: callId, tool: name, count: swapped.made, kinds: swapped.kinds });
                  outcome = { ...outcome, written: text };
                }
              }
              return outcome;
            },
            {
              denial: false,
              countersign: countersignWith,
              detailsAfter: async (o) => {
                if (o.kind === 'error') afterDocuments = [{ name: 'provared.error', sha256: await identifierFingerprint(o.text) }];
                else if (o.kind === 'server-error') afterDocuments = [{ name: 'provared.error', sha256: await identifierFingerprint(o.errorText) }];
                else if (o.kind === 'unreadable') afterDocuments = [{ name: 'provared.error', sha256: await identifierFingerprint(UNREADABLE_NOT_HANDED) }];
                else if (o.unsafe) {
                  log({ event: 'result-not-fingerprinted', call: callId, error: 'The result holds a whole number beyond 9,007,199,254,740,991.' });
                  afterDocuments = [{ name: 'provared.error', sha256: await identifierFingerprint(RESULT_NOT_FINGERPRINTED) }];
                } else {
                  try {
                    afterDocuments = [{ name: RESULT_DOCUMENT, sha256: await argumentsFingerprint(o.result) }];
                  } catch (e) {
                    log({ event: 'result-not-fingerprinted', call: callId, error: e.message });
                    afterDocuments = [{ name: 'provared.error', sha256: await identifierFingerprint(RESULT_NOT_FINGERPRINTED) }];
                  }
                }
                return afterDocuments;
              },
            },
          );
          if (!result.done) result.denial = await writer.deny({ ...request, details: asked }, { source: 'check', codes: denialCodes(result.answer) });
          const saved = agent.save();
          if (result.done) {
            const cs = result.stub.countersignature;
            let csFingerprint = null;
            if (cs.accepted) {
              try {
                const entry = JSON.parse(result.stub.line);
                csFingerprint = await fingerprint(fromBase64url(entry.countersignature.payload));
              } catch {
                csFingerprint = null;
              }
            }
            // The "done" line names the stub only once it is on the disk. Where the
            // book could not be written, the line holds what the executor knew of the
            // outcome and no stub, and the call stays unfinished: the next start
            // writes the receipt from the "sending" line and these documents.
            // The kind of outcome is named only beside its documents: a line with
            // none holds no record of the outcome, as a receipt from it then says
            // (NO_RECORD_OF_OUTCOME), and names no kind of one either.
            const added = result.detailsAfter?.added ? afterDocuments : [];
            try {
              copy.note({ kind: 'done', call: callId, when: new Date(now()).toISOString(), ...(added.length ? { outcome: outcome.kind } : {}), ...(saved ? { stub: result.stub.fingerprint } : {}), countersigned: cs.accepted, ...(csFingerprint ? { countersignature: csFingerprint } : {}), documents: added });
            } catch (e) {
              agent.stop(`its own copy could not be written (${e.message}).`, 'copy-not-written');
            }
          }
          return result;
        });
      } catch (e) {
        if (e instanceof NotSent) {
          if (e.refusal) return refuse(e.refusal, { action: TOOL_CHANGED_ACTION, with: settings.service, details: asked }, 'rule');
          if (e.message === 'withdrawn') {
            copy.note({ kind: 'withdrawn', call: callId, when: new Date(now()).toISOString(), tool: name, action: rule.action });
            log({ event: 'withdrawn', call: callId, tool: name });
            return;
          }
          return answerError(e.code ?? CODES.notRecorded, e.message);
        }
        if (sent) {
          agent.stop(`a call was sent and its receipt could not be written (${e.message}).`, 'receipt-not-written');
          if (outcome && (outcome.kind === 'answer' || outcome.kind === 'server-error') && typeof outcome.written === 'string') link.answer(outcome.written);
          // The call was sent, so it is not answered as one not taken (1001): its outcome is not known to the agent (X572).
          else answerError(CODES.noAnswer, 'This call was sent, and the executor could not write its receipt, so its outcome is not known.');
          return;
        }
        log({ event: 'call-failed', call: callId, error: e.message });
        return answerError(CODES.notRecorded, `The executor could not handle this call: ${e.message}`);
      }
      if (done.withdrawn) {
        copy.note({ kind: 'withdrawn', call: callId, when: new Date(now()).toISOString(), tool: name, action: rule.action });
        log({ event: 'withdrawn', call: callId, tool: name });
        return;
      }
      if (done.stopped) {
        log({ event: 'refused', call: callId, tool: name, code: 'executor-stopped' });
        return answerError(CODES.notRecorded, `The executor takes no call: ${agent.stopped()}`);
      }
      if (done.behind) {
        // Refused as a rule of the executor's refuses: a denial in the book, a line in the copy, and a tool error for the model.
        const b = done.behind;
        return refuse({ code: SEALER_BEHIND, message: `The central sealer has not taken ${b.unsent} line(s) of the book${b.since ? `, the oldest written at ${b.since}` : ''}, more than the settings allow to be unsent (recorder.sealer.maxUnsent), so the call was not sent. It can be made again once the sealer has caught up.` }, { action: rule.action, ...(got.amount ? { amount: got.amount } : {}), with: settings.service, details: asked }, 'rule');
      }
      if (!done.done) {
        const codes = denialCodes(done.answer);
        const words = [...done.answer.problems, ...done.answer.breaches].map((f) => f.message).join(' ');
        const denial = done.denial?.written ? done.denial.fingerprint : null;
        copy.note({ kind: 'refused', call: callId, when: new Date(now()).toISOString(), slip: about.fingerprint, tool: name, action: rule.action, ...(got.amount ? { amount: got.amount } : {}), reason: 'not-allowed', codes, ...(denial ? { denial } : {}) });
        log({ event: 'refused', call: callId, tool: name, code: 'not-allowed', codes });
        return link.answer(responseText(id, { result: { content: [{ type: 'text', text: `Not taken by the Provared executor: the permission does not allow this call. ${words}` }], isError: true, _meta: { 'red.prova/refused': 'not-allowed', 'red.prova/codes': codes, ...(denial ? { 'red.prova/denial': denial } : {}) } } }));
      }
      if (done.stub.countersignature.problem) log({ event: 'countersignature-not-taken', call: callId, problem: done.stub.countersignature.problem.code });
      if (done.detailsAfter?.problem) log({ event: 'details-not-added', call: callId, problem: done.detailsAfter.problem.code });
      log({ event: 'taken', call: callId, tool: name, action: rule.action, outcome: outcome.kind, stub: done.stub.fingerprint, countersigned: done.stub.countersignature.accepted, saved: !agent.stopped() });
      if (outcome.kind === 'error') answerError(outcome.code ?? CODES.noAnswer, outcome.text, { 'red.prova/stub': done.stub.fingerprint });
      // An answer that could not be read strictly is not handed on: the agent is told so, under its id (X566).
      else if (outcome.kind === 'unreadable') answerError(CODES.noAnswer, UNREADABLE_NOT_HANDED, { 'red.prova/stub': done.stub.fingerprint });
      // A result whose personal data could not be swapped for placeholders is not handed on (X644).
      else if (outcome.withheld) answerError(CODES.noAnswer, RESULT_WITHHELD, { 'red.prova/stub': done.stub.fingerprint });
      // The server's answer, written afresh by the executor from what it read, under the agent's id, and read back before the receipt (X566, X567).
      else link.answer(outcome.written);
    } catch (e) {
      // What throws after the call was sent reaches the caller's last catch marked so, and that catch answers 1002, not 1001 (X572, X578).
      if (call.state !== 'sent') throw e;
      if (e !== null && typeof e === 'object') {
        e.sent = true;
        throw e;
      }
      throw Object.assign(new Error(String(e)), { sent: true });
    } finally {
      if (call.timer) clearTimeout(call.timer);
      calls.delete(key);
      link.untrack(call);
    }
  }

  /**
   * With "pins": a refused prompts/get or resources/read ("refused", as
   * pinnedRefusal gave it, for the request "m"), written to the book as a
   * denial in the same way as a call refused with executor.tool-changed
   * (X601 to X606): the action executor.prompt-changed or
   * executor.resource-changed, source "rule", the service; and the
   * documents of what was asked for: the name or URI, the prompt's
   * arguments, the rules file in force, and the fingerprint of the approved
   * definition where there is one. Then the copy's "refused" line and the
   * log's "refused" line, as for a call. Gives the text of the error the
   * agent is given under its id; never throws.
   */
  async function denyPinned(agent, m, refused) {
    const { log, copy, writer, about } = agent;
    const { pin: pinLabel, name: nameLabel } = PINNED_DENIAL_DOCUMENTS[refused.kind];
    const action = PINNED_DENIAL_ACTIONS[refused.kind];
    const callId = randomId();
    let denial = null;
    try {
      const details = [];
      // The name or URI, where it is text the library can fingerprint as an identifier (one character or more, well-formed Unicode).
      if (refused.name !== null) {
        try {
          details.push({ name: nameLabel, sha256: await identifierFingerprint(refused.name) });
        } catch {
          // Not an identifier: the denial names no name.
        }
      }
      if (refused.kind === 'prompt' && isObject(m.params) && isObject(m.params.arguments)) {
        try {
          details.push({ name: PROMPT_ARGUMENTS_DOCUMENT, sha256: await argumentsFingerprint(m.params.arguments) });
        } catch {
          // Arguments the library cannot fingerprint: the denial is written all the same, naming the fixed text that says so (X614).
          details.push({ name: 'provared.error', sha256: await identifierFingerprint(PROMPT_ARGUMENTS_NOT_FINGERPRINTED) });
        }
      }
      if (rulesDocument) details.push(rulesDocument);
      // The approved definition the refusal was judged by, not one read since (X670).
      const pin = Object.hasOwn(refused, 'pin') ? (refused.pin ?? undefined) : refused.name === null ? undefined : pins.others[refused.kind].get(refused.name);
      if (pin) details.push({ name: pinLabel, sha256: pin.fingerprint });
      const request = { action, with: settings.service, ...(details.length ? { details } : {}) };
      // No line is written while a seal of the central sealer's waits to be added, as for a call.
      const d = await agent.inTurn(() => (agent.sealInDoubt() ? { written: false } : writer.deny(request, { source: 'rule' })));
      if (d.written) denial = d.fingerprint;
      else overLimit(agent, d);
      agent.save();
    } catch (e) {
      try {
        log({ event: 'denial-not-written', call: callId, error: e.message });
      } catch {
        // The log could not be written: the agent still gets its answer.
      }
    }
    try {
      // The copy names the method, not the name or URI: a URI may hold anything the server chose (X606).
      copy.note({ kind: 'refused', call: callId, when: new Date(now()).toISOString(), slip: about.fingerprint, method: m.method, action, reason: refused.code, ...(denial ? { denial } : {}) });
      const { field } = PINNED_KINDS[refused.kind];
      log({ event: 'refused', call: callId, code: refused.code, method: m.method, ...(refused.name !== null ? { [field]: loggedName(refused.name, MAX_LOGGED_KEY) } : {}) });
    } catch {
      // The copy or the log could not be written: the agent still gets its answer.
    }
    return responseText(m.id, { error: { code: PINNED_REFUSAL_CODES[refused.kind], message: `Not taken by the Provared executor: ${refused.message}`, data: { 'red.prova/refused': refused.code, ...(denial ? { 'red.prova/denial': denial } : {}) } } });
  }

  return { handleCall, rulesDocument, denyPinned };
}

// --- the executor, over stdio ---

/**
 * Open the executor on its settings: keys, slip, book, copy and stub writer
 * are read now; the tool server is started by "attach". A call the copy
 * shows as sent and never given its receipt (the executor stopped
 * meanwhile) is given one now (openAgent).
 *
 * A call sent under a permission that is no longer the one in force, with
 * no receipt in the book, waits for the administrator: the executor then
 * does not open, and says so, unless it is opened with "offline", as the
 * commands "acknowledge", "seal" and "status" open it to work on the files
 * of an executor that is not running. Opened so, it reads no credential
 * and cannot be attached.
 *
 * @param {object} config the settings, as in executor.example.json
 * @param {{root?: string, now?: () => number, log?: (event: object) => void, serverStderr?: NodeJS.WritableStream|null, offline?: boolean, lockWait?: number}} [more] "lockWait": how long a start asks again for a lock that is held, in place of the rule (for tests)
 */
export async function openExecutor(config, more = {}) {
  const root = more.root ?? process.cwd();
  const now = more.now ?? Date.now;
  const log = more.log ?? ((event) => process.stderr.write(`${JSON.stringify({ provared: 'mcp-executor', ...event })}\n`));
  const offline = more.offline === true;
  const p = await prepare(config, root, { now, offline, lockWait: more.lockWait });
  const { settings, about, content } = p;
  for (const w of p.warnings) log({ event: 'warning', message: w });
  // The JSON reader is tested at each start; a fault is warned of and does not stop the start, and from then on no message with a member name written with an escape is read (X571, X576).
  const readerFault = testReader();
  if (readerFault) log({ event: 'warning', code: 'json-reader-fault', node: process.version, message: readerFault });
  let agent;
  try {
    // A command at work on the files (offline) is not a start: it writes no late receipt by itself.
    agent = await openAgent(p.agent, { settings, executorKeys: p.executorKeys, now, log, sealer: p.sealer, late: !offline, formerKeys: p.formerKeys });
  } catch (e) {
    await p.agent.release();
    throw e;
  }
  if (!offline && agent.pending().length) {
    // Over stdio there is no address at which a running executor could be asked to acknowledge, so it does not start with a call waiting.
    const waiting = agent.pending();
    await agent.release();
    // A call whose receipt in the book is not the one the executor would write can only be set aside.
    const odd = waiting.find((x) => x.inBook);
    if (odd) throw new Error(`The copy ${p.agent.paths.copy} shows call ${odd.call} as sent (at ${odd.when}), and the book holds a receipt for it that does not settle it: ${odd.problem} The executor does not start until it has been set aside: run "provared-mcp-executor acknowledge --config <settings> --offline --set-aside ${odd.call}".`);
    throw new Error(`The copy ${p.agent.paths.copy} shows ${waiting.length} call(s) sent under a permission that is not the one in force (${about.fingerprint}), with no receipt in the book (the first: call ${waiting[0].call}, sent at ${waiting[0].when} under permission ${waiting[0].slip}). The executor does not start until each has been acknowledged or set aside: run "provared-mcp-executor acknowledge --config <settings> --offline", which writes each receipt under the permission its call was sent under (README, "A call sent under a permission no longer in force").`);
  }
  const core = callCore({ settings, content, pins: p.pins, executorKeys: p.executorKeys, now });
  const timer = settings.recorder?.sealEvery ? sealTimer([agent], settings.recorder.sealEvery) : null;

  let attached = null;
  // How many requests the executor holds for the server's answer: tool calls, and all others (for status and for tests).
  const stats = { requests: 0 };

  /**
   * Start the tool server, and carry messages between the agent's client
   * (input, output) and it. Gives a promise of {code}: the server's exit
   * code, once the server has ended and everything in flight is settled.
   */
  function attach(input, output, { serverStderr = more.serverStderr === undefined ? process.stderr : more.serverStderr } = {}) {
    if (attached) throw new Error('The executor is already attached.');
    if (offline) throw new Error('The executor was opened to work on its files (offline), and starts no server.');
    // On Linux and macOS the server leads a process group of its own, so that a signal reaches whatever it starts (X252).
    const child = spawn(settings.server.resolved, settings.server.args, { cwd: settings.server.cwd, env: p.env, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true, shell: false, detached: OWN_GROUP });
    log({ event: 'server-started', command: settings.server.resolved, credentials: p.credentialNames });
    if (serverStderr) child.stderr.pipe(serverStderr, { end: false });
    else child.stderr.resume();

    let serverGone = false;
    let outputOpen = true;
    // Each message goes to the client as one line too (oneLine), whatever made it: every one is the executor's own text, its own messages or the server's written afresh (X566).
    // A value the agent's maps hold is swapped for its placeholder in every message to the agent, whatever its kind (X650).
    const toClient = (buffer) => {
      if (!outputOpen) return;
      try {
        const raw = buffer.toString('utf8');
        let text = swapKnownText(raw.endsWith('\n') ? raw.slice(0, -1) : raw, true, agent);
        if (text === null) {
          log({ event: 'message-withheld', reason: 'a value swapped for a placeholder stands where it cannot be swapped' });
          text = withheldText(raw);
        }
        if (text === null) return;
        output.write(`${oneLine(text)}\n`);
      } catch {
        outputOpen = false;
      }
    };
    // Each message goes to the server as one line, for a reader of UTF-8 that ends a line at a line feed, a carriage return, U+0085, U+2028 or U+2029 (oneLine; X248): "buffer" is the message's text and its line feed.
    const toServer = (buffer) => {
      if (serverGone) return false;
      try {
        child.stdin.write(`${oneLine(buffer.toString('utf8').slice(0, -1))}\n`);
        return true;
      } catch {
        return false;
      }
    };
    child.stdin.on('error', (e) => log({ event: 'server-stdin-error', error: e.message }));

    // Every request from the client goes to the server under an id of the
    // executor's own, unique for the session and not guessable (a number
    // and a random part), and the answer comes back under the client's id,
    // spliced into the server's raw bytes. So nothing the client sends can
    // collide with a call in flight, and an answer that comes late (after
    // a timeout or a cancellation) can never be taken for the answer to a
    // later request. "mapped" holds every request in flight by its server
    // id: tool calls ("call"), tools/list requests to be filtered ("list"),
    // unlisted calls sent on ("forwarded") and all others ("request"). Tool
    // calls are also held by the client's id (agent.calls), for a repeated
    // id and for cancellation.
    /** @type {Map<string, {id: any, kind: string, call?: object}>} */
    const mapped = new Map();
    const calls = agent.calls;
    // Requests that are not tool calls are forgotten after MAX_MAPPED of them wait unanswered, the oldest first (a server that never answers).
    const waitingOrder = [];
    const remember = (serverId, entry) => {
      mapped.set(serverId, entry);
      stats.requests = mapped.size;
      // A call, and a request of the executor's own (X582), is held until it is settled; it has a timeout of its own.
      if (entry.kind === 'call' || entry.kind === 'own') return;
      waitingOrder.push(serverId);
      while (waitingOrder.length > MAX_MAPPED) {
        const old = waitingOrder.shift();
        if (mapped.get(old)?.kind !== 'call') mapped.delete(old);
      }
      stats.requests = mapped.size;
    };
    const forget = (serverId) => {
      mapped.delete(serverId);
      stats.requests = mapped.size;
    };
    // The server ids of calls that were settled before the server answered; a late answer under one is dropped.
    const settled = new Set();
    const MAX_SETTLED = 10000;
    const markSettled = (serverId) => {
      settled.add(serverId);
      if (settled.size > MAX_SETTLED) settled.delete(settled.values().next().value);
    };

    const answerError = (id, code, message, data) => toClient(responseLine(id, { error: { code, message, ...(data === undefined ? {} : { data }) } }));

    /** A message the server sent and the executor read strictly ("read", as readServerMessage gave it), written afresh under "id" where it is given, and read back; null where it did not read back as what was read (X566, X567). */
    const forClient = (read, id) => {
      const text = writtenChecked(read, id);
      return text === null ? null : Buffer.from(`${text}\n`);
    };

    // The link the shared call handling uses: one line per message each way.
    const newServerId = serverIds();
    const link = {
      newServerId,
      answer: (text) => toClient(Buffer.from(`${text}\n`)),
      unavailable: () => (serverGone ? 'The tool server has ended.' : null),
      send: (call, forwarded) => toServer(Buffer.from(`${JSON.stringify(forwarded)}\n`)),
      cancel: (call, reason) => {
        markSettled(call.serverId);
        toServer(notificationLine('notifications/cancelled', { requestId: call.serverId, reason }));
      },
      forward: (id, serverId, text) => {
        remember(serverId, { id, kind: 'forwarded' });
        toServer(Buffer.from(`${spliceId(text, serverId)}\n`));
      },
      track: (call) => remember(call.serverId, { id: call.id, kind: 'call', call }),
      untrack: (call) => {
        if (mapped.get(call.serverId)?.kind === 'call') forget(call.serverId);
      },
      // With "pins": a page of the server's tools/list under an id of the executor's own, held as "own" so that its answer goes to no client (X582).
      listKey: 'stdio',
      askList: (params, message, ms = settings.timeout) => new Promise((done) => {
        const serverId = newServerId();
        let timer = null;
        const entry = {
          id: null,
          kind: 'own',
          done: (got) => {
            if (mapped.get(serverId) !== entry) return;
            clearTimeout(timer);
            forget(serverId);
            done(got);
          },
        };
        remember(serverId, entry);
        timer = setTimeout(() => {
          toServer(notificationLine('notifications/cancelled', { requestId: serverId, reason: `The Provared executor gave this request ${ms} ms and got no answer.` }));
          entry.done({ failed: `the tool server gave no answer within ${ms} ms` });
        }, ms);
        timer.unref?.();
        if (!toServer(Buffer.from(`${JSON.stringify({ jsonrpc: '2.0', id: serverId, method: 'tools/list', params })}\n`))) entry.done({ failed: 'the tool server has ended' });
      }),
    };

    // --- from the client ---
    const clientEnded = new Promise((done) => {
      readLines(input, inOrder({
        onLine: (line) => {
          const read = readMessage(line, { pinned: p.pins !== null });
          if (read.refused) {
            log({ event: 'client-line-refused', code: read.refused.logCode ?? read.refused.code });
            return answerError(read.id, read.refused.code, read.refused.message);
          }
          const m = read.message;
          // With "pins": a request whose handling or answer the pins decide waits, with every line after it, while the pins file, changed on disk, is read again (X669).
          if (read.kind === 'request' && p.pins !== null && judgedByPins(m.method)) {
            const reading = p.pins.refresh(log);
            if (reading) return reading;
          }
          if (read.kind === 'request') {
            if (m.method === 'tools/call') {
              core.handleCall(agent, link, m.id, m, read.text).catch((e) => {
                // A call that was sent is answered 1002, its outcome not known; only one that was not is answered 1001 (X572, X578). The agent is answered first, so that a log that throws cannot keep the answer from it.
                if (e?.sent) answerError(m.id, CODES.noAnswer, `The executor could not finish handling this call after it was sent (${e.message}), so its outcome is not known.`);
                else answerError(m.id, CODES.notRecorded, `The executor could not handle this call: ${e.message}`);
                try {
                  log({ event: 'call-failed', error: e.message, ...(e?.sent ? { sent: true } : {}) });
                } catch {
                  // The log could not be written: the agent has its answer.
                }
              });
              return;
            }
            // Every other request goes under an id of the executor's own too.
            // A tools/list answer is read and rebuilt where tools are to be hidden: those with no rule (hideUnlisted), or, with "pins", the ruled tools that changed (X542).
            const list = m.method === 'tools/list' && (settings.hideUnlisted || p.pins !== null);
            if (list && [...mapped.values()].filter((e) => e.kind === 'list').length >= MAX_LISTS) {
              log({ event: 'refused', code: 'too-many-lists' });
              return answerError(m.id, CODES.notRecorded, `The executor already has ${MAX_LISTS} tools/list requests waiting for the server, the most it keeps; ask again when one has been answered.`);
            }
            // With "pins": a prompts/get or a resources/read for what is not approved as last listed to the agent is not sent (X595).
            const refused = pinnedRefusal(m, p.pins, agent);
            // Written to the book as a denial first, then answered (X601).
            if (refused) return void core.denyPinned(agent, m, refused).then((text) => toClient(Buffer.from(`${text}\n`)));
            // With "pins": the answer to initialize and server/discover is read and rebuilt without instructions that are not the approved ones, and a list of prompts, resources or resource templates without what is not approved (X590, X592).
            const pinned = pinnedMethod(m.method, p.pins);
            if (pinned && [...mapped.values()].filter((e) => e.kind === 'pinned').length >= MAX_LISTS) {
              log({ event: 'refused', code: 'too-many-lists' });
              return answerError(m.id, CODES.notRecorded, `The executor already has ${MAX_LISTS} requests waiting for the server whose answers it is to read for pinned instructions, prompts or resources, the most it keeps; ask again when one has been answered.`);
            }
            const serverId = newServerId();
            remember(serverId, { id: m.id, kind: list ? 'list' : pinned ? 'pinned' : 'request', ...(pinned ? { method: m.method } : {}) });
            return toServer(Buffer.from(`${spliceId(read.text, serverId) ?? JSON.stringify({ ...m, id: serverId })}\n`));
          }
          if (read.kind === 'notification') {
            // A notification is one-way, so a request's method sent without an id
            // ("tools/call" with no id) would reach the server unchecked and give
            // the executor nothing to answer. Only the protocol's own notifications pass.
            if (!m.method.startsWith('notifications/')) {
              log({ event: 'notification-dropped', method: m.method });
              return;
            }
            if (m.method === 'notifications/cancelled' && isId(m.params?.requestId)) {
              const call = calls.get(idKey(m.params.requestId));
              if (call && !call.cancelled) {
                call.cancelled = true;
                // The server knows the call by the executor's id.
                const renamed = Buffer.from(`${JSON.stringify({ ...m, params: { ...m.params, requestId: call.serverId } })}\n`);
                if (call.state === 'sent' && call.settle) {
                  // Forwarded; the server then sends nothing more for it, so the outcome is settled here.
                  toServer(renamed);
                  markSettled(call.serverId);
                  call.settle({ kind: 'error', text: 'The agent cancelled this call while it was with the tool server, so its outcome is not known.', code: CODES.noAnswer });
                  return;
                }
                if (call.state === 'queued') return; // never sent: nothing for the server to cancel
              }
              // Another request in flight under the client's id: renamed for the server.
              const other = [...mapped.entries()].find(([, e]) => e.kind !== 'call' && e.kind !== 'own' && idKey(e.id) === idKey(m.params.requestId));
              if (other) return void toServer(Buffer.from(`${JSON.stringify({ ...m, params: { ...m.params, requestId: other[0] } })}\n`));
            }
          }
          toServer(Buffer.from(`${read.text}\n`));
        },
        onTooLong: (length) => {
          log({ event: 'client-line-refused', code: 'too-long', length });
          answerError(null, CODES.invalidRequest, `A line longer than ${MAX_LINE_BYTES} bytes is not read.`);
        },
        onEnd: () => done(),
      }, typeof input.pause === 'function' ? input : null));
    });

    // --- from the server ---
    /** The entry for a server id, or undefined. */
    const entryFor = (id) => (typeof id === 'string' ? mapped.get(id) : undefined);
    /** The answer to a tools/list that is to be filtered could not be read: the agent is answered with an error under its id, and is not handed the list (X250). */
    const listNotRead = (serverId, entry) => {
      forget(serverId);
      log({ event: 'tools-list-not-read' });
      answerError(entry.id, CODES.internal, LIST_NOT_READ);
    };
    /** With "pins", an answer whose instructions, prompts or resources are to be judged could not be read: the agent is answered with an error under its id, and is not handed it (X592). */
    const pinnedNotRead = (serverId, entry) => {
      forget(serverId);
      log({ event: 'pinned-answer-not-read', method: entry.method });
      answerError(entry.id, CODES.internal, PINNED_NOT_READ);
    };
    // No line of the server's ends the executor: what throws in handling one is logged, and the line goes no further (X567).
    const guarded = (handle) => (line) => {
      try {
        handle(line);
      } catch (e) {
        log({ event: 'server-line-failed', error: String(e?.message ?? e).slice(0, 200) });
      }
    };
    readLines(child.stdout, {
      onLine: guarded((line) => {
        const read = readServerMessage(line);
        if (read.refused) {
          // Not a message the executor can read strictly: nothing of it goes to the
          // client (X566), and this one log line says so ("dropped"). Where its
          // top-level id can still be found and names a request in flight, that
          // request is answered with the executor's own error under the client's
          // id; a tool call gets a receipt that says the answer could not be read.
          let text = null;
          try {
            text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(line);
          } catch {
            text = null;
          }
          const found = text === null ? null : topLevelId(text);
          const entry = found ? entryFor(found.value) : undefined;
          log({ event: 'server-line-not-read', code: read.refused.logCode ?? read.refused.code, ...(entry ? { matched: entry.kind } : {}), dropped: true });
          if (entry?.kind === 'call') {
            if (entry.call.state === 'sent' && entry.call.settle) entry.call.settle({ kind: 'unreadable' });
            return;
          }
          // A list the executor asked for itself (X582): the call that waits for it is not sent.
          if (entry?.kind === 'own') return entry.done({ failed: 'the tool server\'s answer to tools/list could not be read' });
          // A list of tools that is to be filtered and cannot be read is not handed on: it would show the agent the tools the executor is to hide.
          if (entry?.kind === 'list') return listNotRead(found.value, entry);
          if (entry?.kind === 'pinned') return pinnedNotRead(found.value, entry);
          if (entry) {
            forget(found.value);
            return answerError(entry.id, CODES.internal, NOT_ITS_ANSWER);
          }
          return;
        }
        const m = read.message;
        if (read.kind === 'response') {
          const entry = entryFor(m.id);
          // The answer to a list the executor asked for itself (X582): to the call that waits for it, and to no client.
          if (entry?.kind === 'own') return entry.done({ text: read.text, message: m });
          if (entry?.kind === 'call') {
            const call = entry.call;
            if (call.state === 'sent' && call.settle) {
              const unsafe = unsafeInteger(read.text) !== null;
              if (Object.hasOwn(m, 'result')) call.settle({ kind: 'answer', text: read.text, message: m, result: m.result, unsafe });
              else call.settle({ kind: 'server-error', text: read.text, message: m, errorText: `The tool server answered with an error: ${JSON.stringify(m.error)}` });
              return;
            }
            log({ event: 'late-answer-dropped', id: m.id });
            return;
          }
          if (typeof m.id === 'string' && settled.has(m.id)) {
            log({ event: 'late-answer-dropped', id: m.id });
            return;
          }
          if (entry?.kind === 'list') {
            const filtered = filteredList(read.text, m, entry.id, settings, p.pins, agent);
            if (filtered) {
              forget(m.id);
              if (filtered.hidden) log({ event: 'tools-hidden', hidden: filtered.hidden });
              return toClient(Buffer.from(`${oneLine(filtered.text)}\n`));
            }
            // A result that is not a list of tools as the executor reads one (no "tools", or not a list). The server's own error goes on, written afresh.
            if (Object.hasOwn(m, 'result')) return listNotRead(m.id, entry);
          }
          if (entry?.kind === 'pinned') {
            const filtered = pinnedAnswer(read.text, m, entry.id, entry.method, p.pins, agent);
            if (filtered) {
              forget(m.id);
              for (const line of filtered.events) log(line);
              return toClient(Buffer.from(`${oneLine(filtered.text)}\n`));
            }
            // A result the executor cannot read as such an answer is not handed on: it may hold what is to be taken out (X592). The server's own error goes on, written afresh.
            if (Object.hasOwn(m, 'result')) return pinnedNotRead(m.id, entry);
          }
          if (entry) {
            forget(m.id);
            const out = forClient(read, entry.id);
            if (out) return toClient(out);
            // Written again, it did not read back as what was read (X567): the request is answered with the executor's own error.
            log({ event: 'server-line-not-read', code: 'read-differently', matched: entry.kind, dropped: true });
            return answerError(entry.id, CODES.internal, NOT_ITS_ANSWER);
          }
          // A response under an id the executor did not give, or no longer holds, answers nothing the agent asked through the executor: a server could otherwise answer under an id it guesses the agent's client uses, past the filter of the list. An error too: it could stand in for the answer to a call (X561, X566).
          return log({ event: 'server-answer-dropped', reason: 'not-in-flight' });
        }
        // A request or a notification of the server's own, written afresh and read back (X566, X567); dropped where it did not read back as what was read.
        const out = forClient(read);
        if (out) return toClient(out);
        log({ event: 'server-line-not-read', code: 'read-differently', dropped: true });
      }),
      onTooLong: (length) => log({ event: 'server-line-dropped', code: 'too-long', length }),
      onEnd: () => {},
    });

    // --- the end ---
    const serverEnded = new Promise((done) => {
      const over = (code, signal) => {
        if (serverGone) return;
        serverGone = true;
        for (const call of calls.values()) {
          if (call.state === 'sent' && call.settle) call.settle({ kind: 'error', text: SERVER_ENDED, code: CODES.noAnswer });
        }
        for (const entry of [...mapped.values()]) if (entry.kind === 'own') entry.done({ failed: 'the tool server has ended' });
        log({ event: 'server-ended', code, signal });
        // Whatever the server started and left in its process group is ended with it (Linux and macOS; X252).
        if (groupLeft(child)) {
          log({ event: 'server-group-left' });
          signalProgram(child, 'SIGKILL');
        }
        done({ code: code ?? 1, signal });
      };
      child.on('exit', (code, signal) => {
        // The server has gone. What it wrote before it went may still wait to be read: the calls that were with it are settled once its output has ended, so that its last lines are not taken for no answer (X251). At most OUTPUT_WAIT longer, where something it started still holds its output open.
        if (child.stdout.readableEnded || child.stdout.destroyed) return over(code, signal);
        const late = setTimeout(() => over(code, signal), OUTPUT_WAIT);
        child.stdout.once('end', () => {
          clearTimeout(late);
          over(code, signal);
        });
      });
      child.on('error', (e) => {
        serverGone = true;
        log({ event: 'server-failed', error: e.message });
        done({ code: 1, error: e.message });
      });
    });

    let killTimer = null;
    clientEnded.then(() => {
      log({ event: 'client-ended' });
      try {
        child.stdin.end();
      } catch {
        // Already gone.
      }
      killTimer = setTimeout(() => {
        if (serverGone) return;
        log({ event: 'server-killed', signal: 'SIGTERM' });
        signalProgram(child, 'SIGTERM');
        // A program that takes no notice of SIGTERM is sent SIGKILL after a second wait, which no program can ignore (X242).
        killTimer = setTimeout(() => {
          if (serverGone) return;
          log({ event: 'server-killed', signal: 'SIGKILL' });
          signalProgram(child, 'SIGKILL');
        }, Math.min(settings.shutdownWait, KILL_WAIT));
      }, settings.shutdownWait);
    });

    const closed = serverEnded.then(async (ended) => {
      if (killTimer) clearTimeout(killTimer);
      timer?.stop();
      // Every call that was sent has settled; let the writer finish writing their stubs (and a seal that was asked for before the end).
      await agent.inTurn(() => {});
      // With "pins": the seen file's writes for the lists judged so far, its last (X587).
      if (p.pins?.seen) await p.pins.seen.settled();
      // Nothing more is written: another program may now open the files.
      await agent.release();
      outputOpen = false;
      // The maps of placeholders are let go with the executor (X643).
      forgetAgent(agent);
      return ended;
    });
    attached = { child, closed };
    // The book is sealed on a timer while the executor runs, where the settings say so.
    timer?.start();
    return closed;
  }

  return {
    settings,
    slip: { fingerprint: about.fingerprint, issuerKey: about.issuerKey },
    executorKeys: p.executorKeys.keys,
    /** The recorder that seals: its name, the fingerprint of its key set and the timer; null where the settings name none. */
    recorder: describeRecorder(settings, p.sealer),
    attach,
    /** Seal the book now, with the recorder's keys: {entry, fingerprint}, with "stamped" or "stampProblem" where a time-stamp was asked for. */
    async seal() {
      const { entry, fingerprint: seal, stamped, stampedBy, stampProblem } = await agent.seal();
      return { entry, fingerprint: seal, ...(stamped !== undefined ? { stamped } : {}), ...(stampedBy ? { stampedBy } : {}), ...(stampProblem ? { stampProblem } : {}) };
    },
    /** The administrator acknowledges the calls sent under a permission no longer in force, and may set some aside: {written, setAside, remaining}. */
    acknowledge: (o) => agent.acknowledge(o),
    /** What the executor says about itself: the recorder, and the agent's book, last seal and waiting calls (openAgent's "report"). */
    report: async () => ({ executor: 'provared-mcp-executor', recorder: describeRecorder(settings, p.sealer), agent: await agent.report() }),
    /** The stub writer: its "check()" is the book as the executor holds it. */
    writer: agent.writer,
    /** Why the executor takes no more calls, or null. */
    stopped: () => agent.stopped(),
    /** How many tool calls, and how many requests of every kind, wait for the server's answer. */
    status: () => ({ calls: agent.calls.size, requests: stats.requests }),
    /** Thumbprints of the executor's own keys, for the person who writes the permission. */
    async thumbprints() {
      return Promise.all(p.executorKeys.keys.map((k) => thumbprint(k)));
    },
    /** End the server now, if attached, and give up the lock on the files. */
    async close() {
      if (!attached) {
        await agent.inTurn(() => {});
        await agent.release();
        forgetAgent(agent);
        return;
      }
      try {
        attached.child.stdin.end();
      } catch {
        // Already gone.
      }
      const t = setTimeout(() => signalProgram(attached.child, 'SIGTERM'), settings.shutdownWait);
      // SIGKILL after a second wait, for a program that takes no notice of SIGTERM (X242).
      const last = setTimeout(() => signalProgram(attached.child, 'SIGKILL'), settings.shutdownWait + Math.min(settings.shutdownWait, KILL_WAIT));
      await attached.closed;
      clearTimeout(t);
      clearTimeout(last);
    },
  };
}

export { untilFree, RULES_DOCUMENT, RULE_DOCUMENT };
