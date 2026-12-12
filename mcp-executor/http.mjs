// provared-mcp-executor over HTTP: the executor as a Streamable HTTP MCP
// server (specification 2026-07-28: "each message is an HTTP POST to a
// single MCP endpoint; replies arrive as a JSON object or a request-scoped
// SSE stream") in front of one upstream HTTP MCP server, for several
// agents at once.
//
// Each agent signs in with a secret of its own (Authorization: Bearer
// <secret>, as the gateway's agents do) and has its own slip, keys, book
// and copy. The executor accepts only those secrets, removes the agent's
// Authorization header, and sends the upstream its own credential, a bearer
// token read from a file. Nothing the upstream answers reaches an agent
// with that credential in it: every byte to the client is checked for it.
//
// The rules, the check before acting, the documents, the countersignature
// and the copy are the same code as on stdio (executor.mjs, callCore): this
// file only carries messages. A tools/call is checked before anything goes
// to the upstream; every other message passes through, the answer to a
// tools/list filtered as on stdio.
//
// In place of an upstream HTTP MCP server the settings may name a local
// program ("server", as the stdio executor's): the executor then starts one
// for each MCP session an agent begins and speaks to it over its standard
// input and output (local.mjs; DESIGN.md, section 10.1). The check, the
// documents, the countersignature and the copy are the same.
//
// Beside the MCP endpoint the executor has three addresses of its own, as
// the gateway has, for the administrator alone, who signs in with a secret
// no agent holds: GET /provared/status, POST /provared/seal and POST
// /provared/acknowledge. Nothing sent to them reaches the upstream.

import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import { unfinished } from './copy.mjs';
import { EXECUTOR_STOPPED, LIST_NOT_READ, MESSAGE_WITHHELD, NOT_FOR_KEYS, NOT_ITS_ANSWER, NO_RECORDER_WARNING, PINNED_NOT_READ, SHARED_KEYS, SHORT_NAME, UNLISTED_FORWARD_WARNING, callCore, judgedByPins, pinnedAnswer, pinnedMethod, pinnedRefusal,describeContentRules, describeRecorder, describeSlip, describeTools, exactAs, filteredList, isObject, isPlaceholder, missingFiles, openAgent, pathFrom, placeholderProblems, prepareAgent, prepareShared, programProblems, readAgentPaths, readCredentialFile, readIdentity, readFormerKeys, readKnobs, readProgramEnvironment, readRecorderSettings, readServerSettings, readShutdownWait, readToolRules, reportFromFiles, resolveProgram, sealTimer, serverIds } from './executor.mjs';
import { CHALLENGE, identify, plainAddress } from './identity.mjs';
import { forgetAgent, swapKnownEvents, swapKnownText } from './placeholders.mjs';
import { CODES, MAX_LINE_BYTES, agentText, foldName, idKey, isId, misspelt, oneLine, readMessage, readServerMessage, responseText, spliceId, testReader, topLevelId, unsafeInteger, writtenChecked } from './jsonrpc.mjs';
import { openLocalSessions, readSessionSettings } from './local.mjs';
import { PINNED_REQUESTS, describePins } from './pins.mjs';
import { LOCK_WAIT_MS, lockState } from './lock.mjs';
import { CLIENT_LIMIT, OAUTH_PATH, OAUTH_TIMEOUT, WELL_KNOWN, openFrontDoor, readOAuthSettings } from './oauth.mjs';
import { bearerChallenge, breakEnd, dataFrom, dataLines, describeUpstream, isDataLine, isScope, joiner, lineEnd, openUpstreamOAuth, readUpstreamOAuthSettings, scrubbed, scrubbedEvents, unsafeSecret } from './upstream-oauth.mjs';

/** What the administrator's own answers name in place of an agent: they are not read for values (X667). */
const ADMINISTRATOR = Symbol('the administrator');

/** The most a POST body may be, unless the settings say otherwise: 4 MiB, the MCP TypeScript SDK's own limit. */
export const BODY_LIMIT = 4 * 1024 * 1024;
/**
 * The most bytes of bodies one agent's requests may hold at once, unless the
 * settings say otherwise (waitingBytes): 32 MiB, as the gateway's. A body is
 * counted from its first byte (or its declared length) until its request has
 * been answered, so that one agent cannot hold the executor's memory, and
 * with it every other agent's service, with requests each inside bodyLimit.
 */
export const WAITING_BYTES = 32 * 1024 * 1024;
/** The most one answer of the upstream may be (a JSON body, or one event of a stream): 16 MiB, as one line of a stdio server. */
export const ANSWER_LIMIT = MAX_LINE_BYTES;
/** The most the executor holds for an agent that is not reading its stream (res.writableLength): one answer's worth. Past it the exchange is cut. The upstream is paused as soon as the agent's connection takes no more, so this is reached only where one event nearly fills it and more follow in the same read of the upstream (X113). */
export const BACKLOG_LIMIT = ANSWER_LIMIT;
/** The most sessions the executor remembers for one agent; past it that agent's oldest is forgotten, and the agent begins a new one. The total is bounded by this times the number of agents, which the settings fix. */
export const MAX_SESSIONS = 1000;
/** The most requests of one agent in flight at once, of every kind; tool calls are also bounded by maxWaiting. */
export const MAX_OPEN = 256;
/** How long a stop waits for the calls in flight to be receipted and answered before it closes the connections. */
export const STOP_WAIT = 5000;
/** The hash of a secret, as the settings hold it: SHA-256 in base64url. */
export const SECRET_HASH = /^[A-Za-z0-9_-]{43}$/;
/** The JSON-RPC error code of the specification's HeaderMismatch: the executor's own refusal of a header that does not agree with the body, so that a client reading the body does not take the executor for a legacy server. */
export const HEADER_MISMATCH = -32020;
/** The most tools whose x-mcp-header annotations are remembered from the upstream's tools/list; past it the oldest learnt is forgotten. */
export const MAX_ANNOTATED_TOOLS = 1000;
/** What stands in place of the upstream's credential wherever it would have reached an agent. */
export const CREDENTIAL_REMOVED = '[a credential was removed by the Provared executor]';
/** The executor's own error where the scrub could not be done: nothing of the text it was given is handed on (X521). */
export const UNSCRUBBED = 'The executor could not search what the upstream sent for the upstream\'s credential, so none of it is handed on.';
/** Said after UNSCRUBBED, or after any error of the executor's own, once the message has been sent to the upstream. */
const SENT_NOT_KNOWN = 'The message had been sent to the upstream, so its outcome is not known.';
/** The executor's own addresses, for the administrator, are this path and those under it: GET /provared/status, POST /provared/seal and POST /provared/acknowledge (the gateway's). */
export const ADMIN_PATH = '/provared';
/** The most a body sent to one of the executor's own addresses may be: 64 KiB. */
export const ADMIN_BODY_LIMIT = 64 * 1024;
/**
 * POST /provared/hello needs no secret, so anyone may ask: the most its
 * body may be (bytes), how long the body may take (milliseconds), how many
 * such questions are signed for at once, and how many of those for callers
 * at one address. A question takes a place only once its body has arrived
 * whole, so a caller who never ends a body holds none (X168).
 */
export const HELLO_BODY_LIMIT = 256;
export const HELLO_WAIT_MS = 1000;
export const HELLO_AT_ONCE = 8;
export const HELLO_PER_CALLER = 4;

/**
 * The methods of tasks the executor serves in front of an upstream, where
 * the settings allow tasks (allowTasks): those of MCP 2025-11-25, and
 * tasks/update of the 2026-07-28 revision's extension. Each names one task
 * by params.taskId, but tasks/list, whose answer is filtered.
 */
const TASK_METHODS = ['tasks/get', 'tasks/result', 'tasks/cancel', 'tasks/list', 'tasks/update'];
/**
 * Tasks of MCP 2026-07-28 are an extension, which a client declares in the
 * client capabilities of its request's _meta, under "extensions"; the
 * server then decides whether a request becomes a task, and answers with a
 * flat handle ({resultType: "task", taskId}). Their notifications come
 * through subscriptions/listen, which names tasks in
 * params.notifications.taskIds. (As the review of 0.5.2 describes them.)
 */
const TASKS_EXTENSION = 'io.modelcontextprotocol/tasks';
/** The answer, under the agent's id, where the upstream's answer to initialize or server/discover could not be read to take its offer of tasks out. */
export const CAPABILITIES_NOT_READ = 'The tool server\'s answer could not be read by the executor, which is to take out of it the offer of tasks the settings do not allow (allowTasks). So it was not handed on.';
const CLIENT_CAPABILITIES = 'io.modelcontextprotocol/clientCapabilities';
/** The _meta member that ties a message to a task (MCP 2025-11-25). */
const RELATED_TASK = 'io.modelcontextprotocol/related-task';
/** The answer, under the agent's id, where the upstream's list of tasks could not be read. */
export const TASKS_NOT_READ = 'The tool server\'s list of tasks could not be read by the executor, which is to leave out of it the tasks that are not this agent\'s. So the list was not handed on.';
/** Bytes read as strict UTF-8, or null. */
const utf8OrNull = (bytes) => {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
};
/** The answer, under the agent's id, where the upstream answered a request with a body that is not its response (X561, X566); the text is executor.mjs's. */
export { NOT_ITS_ANSWER };
/** The most tasks the executor remembers for one agent; past it that agent's oldest is forgotten, and asking for it is refused. */
export const MAX_TASKS = 1000;
/** The most ids of events (of the upstream's streams) the executor remembers giving one agent, so that a Last-Event-ID it names goes on; past it the oldest is forgotten. */
export const MAX_EVENT_IDS = 1000;
/** The most requests of the upstream's own the executor remembers handing on to one agent, unanswered; past it the oldest is forgotten, and an answer to it is refused. */
export const MAX_ASKS = 1000;

/** What readBody gives where a body would take its agent past waitingBytes. */
const TOO_MUCH_HELD = Symbol('too much held');

/** The agent's headers that go on to the upstream. Every other is dropped: a header is a way to carry a token, and the upstream must get none but the executor's. */
const FORWARDED_HEADERS = ['accept', 'accept-language', 'content-type', 'mcp-session-id', 'last-event-id'];
/** The upstream's headers that come back to the agent. */
const RETURNED_HEADERS = ['content-type', 'mcp-session-id', 'mcp-protocol-version', 'cache-control'];
/** Dropped headers that are not worth a log line. */
const QUIET_HEADERS = ['host', 'connection', 'content-length', 'accept-encoding', 'user-agent', 'authorization', 'transfer-encoding', 'keep-alive', 'origin', 'mcp-protocol-version'];
const SESSION_ID = /^[\x21-\x7e]{1,512}$/;
const PROTOCOL_VERSION_META = 'io.modelcontextprotocol/protocolVersion';
/** The revisions of the specification the executor serves in front of a local program: those with Streamable HTTP and sessions. A request whose MCP-Protocol-Version names another is refused with 400, unless it is the version the session's program answered "initialize" with (X247). */
export const LOCAL_VERSIONS = Object.freeze(['2025-11-25', '2025-06-18', '2025-03-26']);
/** How a revision of the specification is written: a date. Only a header value of this form is named in the log (X287). */
const REVISION = /^\d{4}-\d{2}-\d{2}$/;
/** The member of params that Mcp-Name mirrors, for each method that has one, as the 2026-07-28 revision's table of standard request headers says (X110). */
const MIRRORED_NAME = new Map([['tools/call', 'name'], ['prompts/get', 'name'], ['resources/read', 'uri'], ['tasks/get', 'taskId'], ['tasks/update', 'taskId'], ['tasks/cancel', 'taskId']]);
/** A number as JSON writes one (RFC 8259): no hexadecimal, no space, no "Infinity", none of what Number() would take besides. */
// eslint-disable-next-line security/detect-unsafe-regex -- no repetition inside repetition can match the same text two ways (runs of digits kept apart by a full stop and an "e" the digits cannot match), so matching takes time in step with the text.
const JSON_NUMBER = /^(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/;

/** SHA-256 of a secret, in base64url: the form the settings hold (the same as the gateway's). */
export function secretHash(secret) {
  return createHash('sha256').update(secret, 'utf8').digest('base64url');
}

/** A new secret for an agent: 32 random bytes in base64url. */
export function newSecret() {
  return randomBytes(32).toString('base64url');
}

// --- the settings ---

/**
 * Read the settings of the HTTP executor and say what is wrong with them,
 * without opening any key, slip or credential. Gives
 * {settings, problems, warnings, partial}; "settings" is complete only
 * where there are no problems, and "partial" is what could be read. With
 * "keysOnly", the passkeys' thumbprints and the agents' secret hashes are
 * not needed (readSettings).
 */
export function readHttpSettings(config, root, { keysOnly = false } = {}) {
  const problems = [];
  const warnings = [];
  const s = {};
  const at = (what, text) => {
    if (!(keysOnly && NOT_FOR_KEYS.test(what))) problems.push(`${what}: ${text}`);
  };
  if (!isObject(config)) return { settings: null, problems: ['The settings must be a JSON object.'], warnings };
  readIdentity(config, s, at);

  const listen = config.listen ?? {};
  if (!isObject(listen)) at('listen', 'must be an object: host, port.');
  else {
    s.listen = { host: listen.host ?? '127.0.0.1', port: listen.port ?? 8796 };
    if (typeof s.listen.host !== 'string' || s.listen.host === '') at('listen.host', 'must be the address to listen on; 127.0.0.1 unless the settings say otherwise.');
    else if (!['127.0.0.1', 'localhost', '::1'].includes(s.listen.host)) warnings.push(`listen.host: ${s.listen.host} is not the local address. Every agent that can reach that address can try secrets against the executor; keep it behind an encrypted connection.`);
    if (!Number.isInteger(s.listen.port) || s.listen.port < 0 || s.listen.port > 65535) at('listen.port', 'must be a whole number from 0 to 65535.');
  }
  s.path = config.path ?? '/mcp';
  if (typeof s.path !== 'string' || !/^\/[A-Za-z0-9._~\-/]*$/.test(s.path) || s.path.includes('//')) at('path', 'must be the path of the MCP endpoint, beginning with "/", such as "/mcp".');
  else if (s.path === ADMIN_PATH || s.path.startsWith(`${ADMIN_PATH}/`)) at('path', `must not be ${ADMIN_PATH} or under it: those are the executor's own addresses, for the administrator.`);
  // Signing in through OAuth (oauth.mjs): the public address, the clients' list and the state file.
  readOAuthSettings(config, root, s, at, warnings, pathFrom);
  if (s.oauth && typeof s.path === 'string' && [OAUTH_PATH, WELL_KNOWN].some((p) => s.path === p || s.path.startsWith(`${p}/`))) at('path', `must not be ${OAUTH_PATH} or ${WELL_KNOWN}, or under them: with "oauth", those are the executor's own addresses.`);

  // The administrator's secret, kept as its hash: without one, the executor's own addresses (status, seal, acknowledge) answer nothing.
  s.admin = null;
  if (config.admin !== undefined) {
    if (!isObject(config.admin) || typeof config.admin.secretHash !== 'string' || !SECRET_HASH.test(config.admin.secretHash)) at('admin.secretHash', 'must be the hash of the administrator\'s secret (provared-mcp-executor secret makes one).');
    else s.admin = { secretHash: config.admin.secretHash };
    if (isObject(config.admin)) for (const k of Object.keys(config.admin)) if (k !== 'secretHash') warnings.push(`admin.${k}: not a setting; set aside.`);
  }

  // What the executor stands in front of: an upstream HTTP MCP server ("upstream"), or a local program it starts ("server", as the stdio executor's, read by the same code), never both (X231).
  const up = config.upstream;
  const local = config.server !== undefined;
  if (local && up !== undefined) at('upstream', 'is given beside "server": the executor stands in front of one tool server, an HTTP MCP server ("upstream") or a local program it starts ("server"), never both.');
  else if (local) {
    readServerSettings(config, s, at, warnings, root, 'http');
    readShutdownWait(config, s, at);
    readSessionSettings(config, s, at, warnings);
  } else if (!isObject(up)) at('upstream', 'must be an object: url, credential. Or, for a local program the executor starts, give "server" in its place.');
  else {
    s.upstream = {};
    let url = null;
    try {
      url = new URL(up.url);
    } catch {
      url = null;
    }
    if (!url || !['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash) at('upstream.url', 'must be the address of the upstream MCP endpoint (http or https, with no user, password or fragment).');
    else {
      s.upstream.url = url.href;
      if (url.protocol === 'http:' && !['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)) warnings.push(`upstream.url: ${url.href} is not encrypted and not on this computer, so the credential travels in the clear.`);
    }
    if (up.credential === undefined) {
      s.upstream.credential = null;
      if (up.oauth === undefined) warnings.push('upstream.credential: none is named, so the upstream is called with no credential of the executor\'s. The agents\' own are still removed.');
    } else if (!isObject(up.credential) || typeof up.credential.file !== 'string' || up.credential.file === '' || Object.keys(up.credential).some((k) => k !== 'file')) at('upstream.credential', 'must be {"file": <path>}: the file that holds the upstream\'s bearer token, readable by the executor alone.');
    else s.upstream.credential = { file: pathFrom(root, up.credential.file) };
    // OAuth towards the upstream, a connection for each agent (upstream-oauth.mjs; DESIGN.md, section 15).
    readUpstreamOAuthSettings(up, s, root, at, warnings, pathFrom);
    for (const k of Object.keys(up)) if (!['url', 'credential', 'oauth'].includes(k)) warnings.push(`upstream.${k}: not a setting; set aside.`);
    // Tasks: every agent reaches the upstream as one caller, so they are refused unless the settings allow them, and then each is kept to the agent whose call made it.
    s.allowTasks = config.allowTasks ?? false;
    if (typeof s.allowTasks !== 'boolean') at('allowTasks', 'must be true or false: whether agents may use tasks of the upstream (a call that asks for a task; tasks/get, tasks/result, tasks/cancel and tasks/list), each task kept to the agent whose call made it. Default false: refused.');
  }

  s.agents = new Map();
  if (!isObject(config.agents) || Object.keys(config.agents).length === 0) at('agents', 'must be an object with one member for each agent: its secretHash, slip, book, keys, issuerKeys and, where wanted, copy and copyKey.');
  else {
    const seen = new Map();
    for (const [name, a] of Object.entries(config.agents)) {
      const prefix = `agents.${name}`;
      if (!SHORT_NAME.test(name)) {
        at(prefix, 'is not an agent name (1 to 64 lower-case letters, digits, full stops, hyphens or underscores).');
        continue;
      }
      if (!isObject(a)) {
        at(prefix, 'must be an object: secretHash, slip, book, keys, issuerKeys.');
        continue;
      }
      const paths = readAgentPaths(a, root, at, prefix);
      paths.name = name;
      // An agent signs in with its secret, or is a connection made through OAuth ("oauth": true), never both.
      if (a.oauth !== undefined) {
        if (a.oauth !== true) at(`${prefix}.oauth`, 'must be true: the agent is a connection made through OAuth, approved by the owner.');
        else if (a.secretHash !== undefined) at(prefix, 'has both "secretHash" and "oauth": an agent signs in one way.');
        else if (!s.oauth) at(`${prefix}.oauth`, 'needs the "oauth" settings: issuer and clients.');
        else paths.oauth = true;
      } else if (typeof a.secretHash !== 'string' || !SECRET_HASH.test(a.secretHash)) at(`${prefix}.secretHash`, 'must be the hash of the agent\'s secret (provared-mcp-executor secret makes one), or the agent "oauth": true.');
      else if (s.admin && a.secretHash === s.admin.secretHash) at(`${prefix}.secretHash`, 'is also admin.secretHash: an agent must not hold the administrator\'s secret.');
      else paths.secretHash = a.secretHash;
      const copy = a.copy ?? `copies/${name}.jsonl`;
      if (typeof copy !== 'string' || copy === '') at(`${prefix}.copy`, 'must be a path.');
      else paths.copy = pathFrom(root, copy);
      const copyKey = a.copyKey ?? `${copy}.key`;
      if (typeof copyKey !== 'string' || copyKey === '') at(`${prefix}.copyKey`, 'must be a path.');
      else paths.copyKey = pathFrom(root, copyKey);
      // Nothing of one agent may be another's: a shared book, copy or key would let one agent's record stand for another's.
      for (const k of ['secretHash', 'slip', 'book', 'keys', 'copy', 'copyKey']) {
        if (paths[k] === undefined) continue;
        const key = `${k}\n${paths[k]}`;
        if (seen.has(key)) at(`${prefix}.${k}`, `is also agents.${seen.get(key)}.${k}: each agent has its own.`);
        else seen.set(key, name);
      }
      // The scope of this agent's own connection to the upstream, in place of upstream.oauth.scope (X469, X474).
      if (a.upstreamScope !== undefined) {
        if (!s.upstream?.oauth) warnings.push(`${prefix}.upstreamScope: a setting only with upstream.oauth; set aside.`);
        else if (!isScope(a.upstreamScope)) at(`${prefix}.upstreamScope`, 'must be the scope to ask for this agent\'s connection to the upstream: names separated by single spaces.');
        else paths.upstreamScope = a.upstreamScope;
      }
      for (const k of Object.keys(a)) if (!['secretHash', 'oauth', 'slip', 'book', 'keys', 'issuerKeys', 'copy', 'copyKey', 'upstreamScope'].includes(k)) warnings.push(`${prefix}.${k}: not a setting; set aside.`);
      s.agents.set(name, paths);
    }
    // Tasks only for one agent: the ownership kept by the executor is not relied on to keep several agents apart.
    if (s.allowTasks === true && Object.keys(config.agents).length !== 1) at('allowTasks', 'can be true only where the settings name exactly one agent, because several agents share one caller at the tool server, so one agent could reach another\'s task.');
  }

  const ex = config.executor;
  if (!isObject(ex)) at('executor', 'must be an object: keys.');
  else {
    s.executor = {};
    if (typeof ex.keys !== 'string' || ex.keys === '') at('executor.keys', 'must be a path.');
    else s.executor.keys = pathFrom(root, ex.keys);
    readFormerKeys(ex, s, at, root);
    for (const k of Object.keys(ex)) if (k !== 'keys' && k !== 'formerKeys') warnings.push(`executor.${k}: not a setting here (each agent has its own copy and copyKey); set aside.`);
  }

  readToolRules(config, s, at);
  readKnobs(config, s, at, root);
  if (s.oauth) {
    // A client gives a tool call up to CLIENT_LIMIT: the executor answers first, by default (X213).
    if (config.timeout === undefined) s.timeout = OAUTH_TIMEOUT;
    else if (Number.isInteger(s.timeout) && s.timeout > CLIENT_LIMIT) warnings.push(`timeout: ${s.timeout} ms is longer than the ${CLIENT_LIMIT} ms a client gives a tool call, so a slow call may be given up by the client before the executor answers it. Its receipt is still written.`);
  }
  readRecorderSettings(config, s, at, root, warnings);
  s.bodyLimit = config.bodyLimit ?? BODY_LIMIT;
  if (!Number.isInteger(s.bodyLimit) || s.bodyLimit < 1024 || s.bodyLimit > 1024 * 1024 * 1024) at('bodyLimit', 'must be a whole number of bytes from 1,024 to 1,073,741,824.');
  s.waitingBytes = config.waitingBytes ?? WAITING_BYTES;
  if (!Number.isInteger(s.waitingBytes) || s.waitingBytes < 0 || s.waitingBytes > 1024 * 1024 * 1024) at('waitingBytes', 'must be a whole number of bytes from 0 to 1,073,741,824: the most the bodies of one agent\'s requests in flight may hold together.');
  else if (Number.isInteger(s.bodyLimit) && s.waitingBytes < s.bodyLimit) warnings.push('waitingBytes: is less than bodyLimit, so a body of the largest size the executor takes can never be held.');
  s.allowedOrigins = config.allowedOrigins ?? [];
  if (!Array.isArray(s.allowedOrigins) || !s.allowedOrigins.every((o) => typeof o === 'string' && /^https?:\/\/[^/\s]+$/.test(o))) at('allowedOrigins', 'must be a list of origins (scheme, host and port, such as "http://localhost:3000") whose pages may call the executor; with none, a call that names an Origin is refused.');
  for (const k of Object.keys(config)) {
    if (![...SHARED_KEYS, 'listen', 'path', 'upstream', 'agents', 'executor', 'bodyLimit', 'waitingBytes', 'allowedOrigins', 'admin', 'oauth', ...(local ? ['server', 'shutdownWait', 'sessions'] : ['allowTasks'])].includes(k)) warnings.push(`${k}: not a setting${['shutdownWait', 'sessions'].includes(k) ? ' without "server", a local program' : (k === 'allowTasks' ? ' in front of a local program, where each session has a program of its own and so tasks of its own' : '')}; set aside.`);
  }
  if (s.unlisted === 'forward') warnings.push(UNLISTED_FORWARD_WARNING);
  return { settings: problems.length ? null : s, problems, warnings, partial: s };
}

/** The upstream's credential, read once at start and held in memory. Never logged. (Exported for the command "tools", which reaches the upstream as the executor does.) */
export function readUpstreamCredential(settings) {
  if (!settings.upstream?.credential) return null;
  const token = readCredentialFile(settings.upstream.credential.file, 'upstream.credential');
  if (token === '' || /[^\x21-\x7e]/.test(token)) throw new Error('upstream.credential: the file holds no token, or one with a space, a line break or a character that cannot be sent in a header.');
  // Until 0.5.3 a short token was warned of; now one the scrub could not take out reliably stops the start (X526).
  const why = unsafeSecret(token);
  if (why) throw new Error(`upstream.credential: the token ${why}, which the executor does not take, since it could not take it out reliably of what goes to an agent. Use a token of 16 characters or more with no quote mark or backslash (X526).`);
  return { token, header: `Bearer ${token}`, secrets: [token] };
}

/**
 * Check the settings, the keys, each agent's slip and the credential, as a
 * start would, without listening and without writing anything. As with
 * checkConfig, every problem that can be found on its own is listed in one
 * run; the slips are held against the keys and the rules only where none is.
 */
export async function checkHttpConfig(config, root) {
  const { settings, problems: found, warnings, partial } = readHttpSettings(config, root);
  const tools = settings ? describeTools(settings) : [];
  const problems = placeholderProblems(config, found);
  if (partial) {
    if (partial.upstream?.credential && !isPlaceholder(config.upstream?.credential?.file)) {
      try {
        readUpstreamCredential(partial);
      } catch (e) {
        problems.push(e.message);
      }
    }
    // A local program: its program, its folder and its credentials, as the stdio executor's "check" looks at them.
    if (partial.server) problems.push(...programProblems(config, partial, root));
    problems.push(...(await missingFiles(partial, [...(partial.agents ?? new Map())].map(([name, paths]) => [`agents.${name}`, paths]))));
  }
  if (problems.length) return { problems, warnings, tools };
  try {
    let program = null;
    if (settings.server) {
      resolveProgram(settings, root, warnings, 'http');
      program = { program: settings.server.resolved, credentials: readProgramEnvironment(settings).credentialNames, sessions: settings.sessions };
    }
    const shared = await prepareShared(settings);
    warnings.push(...shared.warnings);
    readUpstreamCredential(settings);
    // OAuth towards the upstream: the key and the tokens file are opened, and each agent's connection is described (X483). Nothing is sent anywhere.
    const upstreamOAuth = settings.upstream?.oauth ? describeUpstream(settings) : null;
    const agents = {};
    for (const [name, paths] of settings.agents) {
      const p = await prepareAgent(paths, settings, shared, { readOnly: true });
      warnings.push(...p.warnings.map((w) => `agents.${name}: ${w}`));
      agents[name] = { slip: describeSlip(p.about), contentRules: describeContentRules(settings, shared.content, p.about), unfinished: unfinished(p.read).length };
    }
    if (!shared.sealer) warnings.push(NO_RECORDER_WARNING);
    if (!settings.admin) warnings.push('admin: no administrator\'s secret is named, so GET /provared/status, POST /provared/seal and POST /provared/acknowledge answer nothing; "seal", "acknowledge" and "status" then work only with --offline, on a stopped executor.');
    return { problems: [], warnings, tools, ...(program ?? { upstream: settings.upstream.url, credential: settings.upstream.credential !== null }), ...(upstreamOAuth ? { upstreamOAuth } : {}), pins: describePins(settings, shared.pins), listen: settings.listen, path: settings.path, agents, recorder: describeRecorder(settings, shared.sealer), admin: settings.admin !== null };
  } catch (e) {
    return { problems: [e.message], warnings, tools };
  }
}

/** The "status" of an HTTP executor from its files, where it is not running to be asked (reportFromFiles): {executor, from: 'files', recorder, agents}. Nothing is written. */
export async function httpStatusFromFiles(config, root, { now = Date.now } = {}) {
  const { settings, problems } = readHttpSettings(config, root);
  if (problems.length) throw new Error(`The settings have problems:\n- ${problems.join('\n- ')}`);
  const shared = await prepareShared(settings);
  const agents = {};
  for (const [name, paths] of settings.agents) agents[name] = await reportFromFiles(paths, settings, shared, { now });
  return { executor: 'provared-mcp-executor', from: 'files', recorder: describeRecorder(settings, shared.sealer), agents };
}

// --- server-sent events ---

/**
 * A reader of a stream of server-sent events: "feed" it the text as it
 * arrives, and each whole event is handed to "onEvent" as {raw, data,
 * others}: "raw" the event's lines as they came, with their line endings
 * and the blank line that ended it; "data" the joined data lines, or null
 * where there were none; "others" the lines that are not data (event, id,
 * retry, comments), worked out from "raw" when first asked for. The event
 * is counted after each piece of the stream given to "feed": one over
 * "limit" characters is not read, "onTooLong" is called once and the stream
 * should be closed; so an event that ends in the piece that takes it over
 * "limit" is still handed on, longer by at most that piece. The event not
 * yet whole is held as its text, a few thousand pieces at a time, never a
 * line at a time, so that an event of many short lines costs about what
 * one text of its length does (X536).
 */
export function sseReader({ onEvent, onTooLong, limit = ANSWER_LIMIT }) {
  // The text of the event not yet whole, and its length; how much of it is the line not yet whole.
  let held = joiner();
  let heldLength = 0;
  let lineHeld = 0;
  // A CR at the very end of what came, which may be the first half of CRLF: kept back until more comes, or the stream ends.
  let carry = '';
  let over = false;
  let first = true;
  return {
    /** How many characters are held of the event not yet whole. */
    pending: () => heldLength + carry.length,
    /** The stream has ended: a lone CR at the very end is a line ending after all, and the event it ends is handed on (X532). */
    end() {
      if (!over && carry !== '') this.feed('', true);
    },
    feed(text, last = false) {
      if (over) return;
      let buffer = carry + text;
      carry = '';
      if (first) {
        // Every U+FEFF at the start is taken away, not one: a stream that began with one the agent's reader then took for the start of a line would be read differently by it (X566).
        let k = 0;
        while (k < buffer.length && buffer.charCodeAt(k) === 0xfeff) k++;
        buffer = buffer.slice(k);
        if (buffer.length === 0 && !last) return;
        first = false;
      }
      // Where the part of the event not yet held begins, and where the line being read begins.
      let from = 0;
      let at = 0;
      for (;;) {
        const i = lineEnd(buffer, at);
        if (i === buffer.length) break;
        // A lone CR at the very end may be the first half of CRLF: wait for more, unless the stream has ended.
        if (!last && i === buffer.length - 1 && buffer.charCodeAt(i) === 13) {
          carry = '\r';
          break;
        }
        const next = breakEnd(buffer, i);
        // A blank line ends the event, if it has a line.
        if (i === at && lineHeld === 0) {
          if (heldLength + (at - from) > 0) {
            const raw = held.text() + buffer.slice(from, next);
            held = joiner();
            heldLength = 0;
            onEvent(sseEventOf(raw));
          }
          from = next;
        }
        lineHeld = 0;
        at = next;
      }
      const kept = buffer.length - carry.length;
      if (kept > from) {
        held.add(buffer.slice(from, kept));
        heldLength += kept - from;
      }
      lineHeld += kept - at;
      if (heldLength + carry.length > limit) {
        over = true;
        onTooLong(heldLength + carry.length);
      }
    },
  };
}

/**
 * One request to an HTTP upstream that no agent's connection waits on: the
 * command "tools", and the list the executor asks for itself before a first
 * call (X582). Gives {status, headers, found}: "found" is what "pick" gives
 * of the JSON body's text, or of the data of the first event it gives
 * something for, or null. A redirection is not followed. At most
 * "timeout" milliseconds, and ANSWER_LIMIT bytes of a body or of an event.
 */
export function upstreamOnce(url, timeout, method, headers, body, pick) {
  const lib = url.protocol === 'https:' ? https : http;
  // What "pick" throws on is taken as nothing found: no text of the upstream's ends the executor (X567).
  const picked = (text) => {
    try {
      return pick(text);
    } catch {
      return null;
    }
  };
  return new Promise((done, failed) => {
    let req;
    let over = false;
    const finish = (f, v) => {
      if (over) return;
      over = true;
      clearTimeout(timer);
      f(v);
    };
    const timer = setTimeout(() => {
      req?.destroy();
      finish(failed, new Error(`The upstream gave no whole answer within ${timeout} ms.`));
    }, timeout);
    try {
      req = lib.request(url, { method, headers: body === undefined ? headers : { ...headers, 'content-length': Buffer.byteLength(body) }, agent: false });
    } catch (e) {
      return finish(failed, new Error(`The executor could not send the message to the upstream (${e.code ?? 'error'}).`));
    }
    req.on('error', (e) => finish(failed, new Error(`The message to the upstream failed before a whole answer came (${e.code ?? 'error'}).`)));
    req.on('response', (up) => {
      const status = up.statusCode ?? 0;
      const type = String(up.headers['content-type'] ?? '').toLowerCase();
      up.on('aborted', () => finish(failed, new Error('The upstream closed the connection before its answer was complete.')));
      up.on('error', () => finish(failed, new Error('The upstream closed the connection before its answer was complete.')));
      if (type.startsWith('text/event-stream') && status >= 200 && status < 300) {
        const decoder = new TextDecoder();
        const reader = sseReader({
          onTooLong: () => {
            req.destroy();
            finish(failed, new Error(`The upstream sent an event longer than ${ANSWER_LIMIT} characters, which the executor does not read.`));
          },
          onEvent: (event) => {
            const found = event.data === null ? null : picked(event.data);
            if (!found) return;
            req.destroy();
            finish(done, { status, headers: up.headers, found });
          },
        });
        up.on('data', (chunk) => reader.feed(decoder.decode(chunk, { stream: true })));
        up.on('end', () => {
          reader.feed(decoder.decode());
          reader.end();
          finish(done, { status, headers: up.headers, found: null });
        });
        return;
      }
      const chunks = [];
      let size = 0;
      up.on('data', (chunk) => {
        size += chunk.length;
        if (size > ANSWER_LIMIT) {
          req.destroy();
          return finish(failed, new Error(`The upstream's answer was larger than ${ANSWER_LIMIT} bytes, the most the executor takes.`));
        }
        chunks.push(chunk);
      });
      up.on('end', () => {
        const bytes = Buffer.concat(chunks);
        let found = null;
        if (bytes.length > 0) {
          try {
            found = picked(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes));
          } catch {
            found = null;
          }
        }
        finish(done, { status, headers: up.headers, found });
      });
    });
    if (body !== undefined) req.end(body);
    else req.end();
  });
}

/** An event as sseReader hands it on, from its text: {raw, data, others}, "others" worked out when first asked for. */
function sseEventOf(raw) {
  const data = joiner('\n');
  let lines = 0;
  for (let at = 0; at < raw.length; ) {
    const i = lineEnd(raw, at);
    if (isDataLine(raw, at, i)) {
      lines += 1;
      data.add(raw.slice(dataFrom(raw, at), i));
    }
    at = breakEnd(raw, i);
  }
  let others = null;
  return {
    raw,
    data: lines ? data.text() : null,
    get others() {
      if (others === null) {
        others = [];
        for (let at = 0; at < raw.length; ) {
          const i = lineEnd(raw, at);
          if (i > at && !isDataLine(raw, at, i)) others.push(raw.slice(at, i));
          at = breakEnd(raw, i);
        }
      }
      return others;
    },
  };
}

/** An event's id the executor hands on: visible ASCII, at most 512 characters. */
const EVENT_ID = /^[\x21-\x7e]{1,512}$/;
/** An event's type the executor hands on. */
const EVENT_TYPE = /^[A-Za-z0-9_.:-]{1,128}$/;
/** The executor's own comment, sent to the agent in place of the upstream's comments (X568): a comment line and the blank line after it, which a reader of events takes for no event. */
export const KEEP_ALIVE = ': keep-alive\n\n';
/** At most one KEEP_ALIVE in this many milliseconds on one stream: short, so that the upstream's own timing goes through (X579), and not none, so that a burst of comments gives one. */
export const KEEP_ALIVE_MS = 1000;

/**
 * The lines of an upstream's event that the executor writes again, itself,
 * before the data it writes: "id", "event" and "retry", each only where its
 * value is one the executor checked (EVENT_ID, EVENT_TYPE, a whole number of
 * at most 9 digits), in the order they came. Nothing else goes: no comment,
 * no line of another field, no line the agent's reader could read otherwise
 * (X566). {head, id, comment, left}: the lines, each ended with a line
 * feed, the last id given, if any, whether the event held a comment (a line
 * that begins with a colon), which is not handed on (X568), and whether it
 * held a line that is neither a comment, a data line nor one kept (X569).
 */
function knownHead(raw) {
  const head = joiner();
  let id;
  let comment = false;
  let left = false;
  for (let at = 0; at < raw.length; ) {
    const i = lineEnd(raw, at);
    if (i > at && raw.charCodeAt(at) === 58) comment = true;
    else if (i > at && !isDataLine(raw, at, i)) {
      const colon = raw.indexOf(':', at);
      let kept = false;
      if (colon > at && colon < i) {
        const field = raw.slice(at, colon);
        const value = raw.slice(colon + (raw.charCodeAt(colon + 1) === 32 ? 2 : 1), i);
        if (field === 'id' && EVENT_ID.test(value)) {
          head.add(`id: ${value}\n`);
          id = value;
          kept = true;
        } else if (field === 'event' && EVENT_TYPE.test(value)) {
          head.add(`event: ${value}\n`);
          kept = true;
        } else if (field === 'retry' && /^[0-9]{1,9}$/.test(value)) {
          head.add(`retry: ${value}\n`);
          kept = true;
        }
      }
      if (!kept) left = true;
    }
    at = breakEnd(raw, i);
  }
  return { head: head.text(), id, comment, left };
}

/**
 * A copy of a text that shares no memory with the text it was cut from, for
 * what is kept after an event is done with (X537). In V8 a part of 13
 * characters or more cut from a text keeps the whole text alive: an id cut
 * from an event of 1 MiB, kept, kept the 1 MiB. Written out as UTF-16 and
 * read back, which changes no character.
 */
function ownText(text) {
  return Buffer.from(text, 'utf16le').toString('utf16le');
}

/** One event as text: the lines that are not data as they were, then one data line for each line of the data, then the blank line (X524). */
export function sseEvent(others, data) {
  return eventWith(others.map((l) => `${l}\n`).join(''), data);
}

/** One event as text from "head", its lines that are not data each ended with a line feed, and its data (X524). */
const eventWith = (head, data) => `${head}${dataLines(String(data))}\n`;

// --- the executor ---

/**
 * Open the HTTP executor on its settings: the executor's keys, each agent's
 * keys, slip, book and copy, and the upstream's credential are read now;
 * "listen" starts the server, "handle" takes one request (for tests, or a
 * server of the caller's own). Each agent's unfinished calls are given
 * their receipts now (openAgent).
 *
 * @param {object} config the settings, as in executor-http.example.json
 * @param {{root?: string, now?: () => number, log?: (event: object) => void, serverStderr?: NodeJS.WritableStream|null, offline?: boolean, lockWait?: number, identify?: typeof identify}} [more] "serverStderr": where the standard error of a local program goes (by default, the executor's own; null, nowhere); "lockWait": how long a start asks again for a book's lock, or the state file's, that is held, in place of LOCK_WAIT_MS (for tests); "identify": what signs a challenge sent to POST /provared/hello, in place of identity.mjs's (for tests, which make it slow)
 */
export async function openHttpExecutor(config, more = {}) {
  const root = more.root ?? process.cwd();
  const now = more.now ?? Date.now;
  const log = more.log ?? ((event) => process.stderr.write(`${JSON.stringify({ provared: 'mcp-executor', ...event })}\n`));
  const { settings, problems, warnings } = readHttpSettings(config, root);
  if (problems.length) throw new Error(`The settings have problems:\n- ${problems.join('\n- ')}`);
  const shared = await prepareShared(settings);
  warnings.push(...shared.warnings);
  // Opened to work on the files of an executor that is not running ("seal", "acknowledge" with --offline): the upstream's credential is not read, and it does not listen.
  const offline = more.offline === true;
  const credential = offline ? null : readUpstreamCredential(settings);
  // A local program ("server"): found now, and its credentials read now, as a stdio executor's start does, so that a missing one stops the start (X238).
  if (settings.server && !offline) resolveProgram(settings, root, warnings, 'http');
  const program = settings.server && !offline ? readProgramEnvironment(settings) : { env: {}, credentialNames: [] };
  const admin = settings.admin ? Buffer.from(settings.admin.secretHash) : null;
  // The OAuth front door (oauth.mjs), where the settings name "oauth": opened below, once every agent's lock is held. With it, where the settings name upstream.oauth, the connections to the upstream (upstream-oauth.mjs).
  let door = null;
  let upstreamOAuth = null;
  const agents = new Map();
  /** Give up every lock taken so far: at close, and where the opening fails part-way. */
  const releases = [];
  const releaseAll = async () => {
    for (const release of releases.splice(0)) await release();
  };
  try {
    // The front door's state file is locked for this program first, before anything is read: a second executor whose settings name the same state file, with whatever agents, does not start (lock.mjs, X285). A command at work on the agents' files (offline) does not open the state file, and takes no lock for it; the command "owner", which writes it, takes the lock itself.
    // A start asks again for it as for a book's lock, for 10 seconds, while the executor before it may still be ending (X289).
    if (settings.oauth && !offline) releases.push((await lockState(settings.oauth.state, { wait: more.lockWait ?? LOCK_WAIT_MS })).release);
    for (const [name, paths] of settings.agents) {
      // Each agent's book and copy are locked for this program before anything of theirs is read (lock.mjs).
      // A start asks again for the lock for 10 seconds, while the executor before it may still be ending; a command asks once.
      const prepared = await prepareAgent(paths, settings, shared, { now, lockWait: offline ? 0 : (more.lockWait ?? LOCK_WAIT_MS) });
      releases.push(prepared.release);
      warnings.push(...prepared.warnings.map((w) => `agents.${name}: ${w}`));
      // A command at work on the files (offline) is not a start: it writes no late receipt by itself.
      const agent = await openAgent(prepared, { settings, executorKeys: shared.executorKeys, now, log, name, sealer: shared.sealer, late: !offline, formerKeys: shared.formerKeys });
      // From here the agent's own release is used: with a central sealer it first sends what the sealer lacks.
      releases[releases.length - 1] = agent.release;
      agent.hash = paths.secretHash ? Buffer.from(paths.secretHash) : null;
      agent.open = 0;
      /** The bytes of bodies this agent's requests in flight hold, being read or waiting for their answers: at most waitingBytes. */
      agent.held = 0;
      /** The bytes of the upstream's answers to this agent the executor holds, read and not yet handed on, or waiting for the agent's connection: at most waitingBytes, counted apart from the bodies. */
      agent.answers = 0;
      /** The sessions this agent opened, oldest first. */
      agent.sessions = new Set();
      /** In front of an upstream: the tasks this agent's calls made (allowTasks), and the ids of the events it was given, oldest first. */
      agent.tasks = new Set();
      agent.eventIds = new Set();
      /** In front of an upstream: the requests of the upstream's own handed on to this agent and not yet answered, by session and id, oldest first. */
      agent.asks = new Set();
      /** The end of this agent's queue of messages to read (readInTurn). */
      agent.reading = Promise.resolve();
      agents.set(name, agent);
    }
    // The front door's state file is read only now, with the locks held, its own among them: the command "owner" works on it under the same locks, so what it wrote is what is read, and nothing it writes later is undone. "ownerCheck" is the owner's check at its page: left out (as the command "http" leaves it), the one by the owner's passkey (owner.mjs); null, none.
    // The connections to the upstream through OAuth, one for each agent (upstream-oauth.mjs): the key and the tokens file are read now, under the state file's lock, and a key or a file that cannot be read stops the start (X477).
    if (settings.upstream?.oauth && !offline) upstreamOAuth = openUpstreamOAuth({ settings, now, log, ...(more.upstreamFetch ? { fetch: more.upstreamFetch } : {}) });
    if (settings.oauth && !offline) door = openFrontDoor({ settings, now, log, ownerCheck: more.ownerCheck, upstream: upstreamOAuth });
  } catch (e) {
    await releaseAll();
    throw e;
  }
  for (const w of warnings) log({ event: 'warning', message: w });
  // The JSON reader is tested at each start; a fault is warned of and does not stop the start, and from then on no message with a member name written with an escape is read (X571, X576).
  const readerFault = testReader();
  if (readerFault) log({ event: 'warning', code: 'json-reader-fault', node: process.version, message: readerFault });
  const core = callCore({ settings, content: shared.content, pins: shared.pins, executorKeys: shared.executorKeys, now });
  /** The approved definitions of the ruled tools, where the settings name "pins" (pins.mjs); null otherwise. */
  const pins = shared.pins;
  const newServerId = serverIds();
  const upstream = settings.upstream ? new URL(settings.upstream.url) : null;
  const lib = upstream?.protocol === 'https:' ? https : http;
  // The sessions of a local program, each with a program of its own, where the settings name "server" in place of "upstream" (local.mjs; DESIGN.md, section 10.1).
  const local = settings.server ? openLocalSessions({ settings, env: program.env, credentialNames: program.credentialNames, log, backlog: BACKLOG_LIMIT, ...(more.serverStderr === undefined ? {} : { serverStderr: more.serverStderr }) }) : null;

  /**
   * The text with the upstream's credential taken out; through OAuth, every
   * token and secret X481 names, of any agent. The text is searched as it is
   * written, and inside each string read as JSON reads it, to four levels of
   * strings inside strings (X481, X521). Everything that goes to an agent
   * passes through here: scrubEvents for a text of server-sent events, each
   * event's data joined as an SSE client joins it. Where the scrub throws,
   * the error is logged and thrown again as UNSCRUBBED: each caller then
   * hands on the executor's own error, and nothing of the text (X521).
   */
  const noSecrets = [];
  const secretsNow = upstreamOAuth ? () => upstreamOAuth.secrets() : credential ? () => credential.secrets : () => noSecrets;
  const isJson = (t) => {
    try {
      JSON.parse(t);
      return true;
    } catch {
      return false;
    }
  };
  // "checked": a text that was JSON and is no longer JSON once scrubbed is not handed on (X527).
  // "agent": the agent the text goes to; a value its maps hold is swapped in every text to it, whatever its kind (X650). The
  // administrator's own answers say so with ADMINISTRATOR, and are not read for values; a text that names neither is not
  // handed on (X667).
  const scrubbing = (f, checked) => (text, agent) => {
    try {
      const out = f(text, secretsNow(), CREDENTIAL_REMOVED);
      if (checked && out !== text && isJson(text) && !isJson(out)) throw new Error('the text was JSON, and was no longer JSON once scrubbed');
      const swapped = agent === ADMINISTRATOR ? out : checked ? swapKnownText(out, isJson(out), agent) : swapKnownEvents(out, agent);
      if (swapped === null) {
        log({ event: 'message-withheld', reason: 'a value swapped for a placeholder stands where it cannot be swapped' });
        throw Object.assign(new Error(MESSAGE_WITHHELD), { withheld: true });
      }
      return swapped;
    } catch (e) {
      if (e?.withheld) throw e;
      log({ event: 'scrub-failed', error: e?.message ?? String(e) });
      throw Object.assign(new Error(UNSCRUBBED), { unscrubbed: true });
    }
  };
  // "more.scrubbed" and "more.scrubbedEvents", for tests alone: a scrub in place of upstream-oauth.mjs's, to show that one that throws fails closed.
  const scrub = scrubbing(more.scrubbed ?? scrubbed, true);
  const scrubEvents = scrubbing(more.scrubbedEvents ?? scrubbedEvents, false);

  /** Set by close(): no new request is taken, no waiting call is sent, and a call with the upstream is settled as the executor's stop. */
  let stopping = false;
  /** The agents' responses whose message has been sent on, to the upstream or a session's program: an error of the executor's own after that says its outcome is not known (X521). */
  const sentOn = new WeakSet();

  // What the upstream's tools/list said of each tool's arguments: for each tool, the Mcp-Param-<name> (lower case) each x-mcp-header annotation names, and the path of the annotated property in the call's arguments. Learnt from every tools/list answer that passes, before any filtering.
  const annotations = new Map();
  const walkSchema = (schema, path, found, depth) => {
    if (!isObject(schema) || depth > 8 || found.size >= 64) return;
    if (path.length && typeof schema['x-mcp-header'] === 'string' && /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/.test(schema['x-mcp-header'])) found.set(schema['x-mcp-header'].toLowerCase(), path);
    if (isObject(schema.properties)) for (const [key, sub] of Object.entries(schema.properties)) walkSchema(sub, [...path, key], found, depth + 1);
  };
  /** The answer, under the agent's id, where the upstream's list of tools is to be filtered and could not be read. */
  const listNotRead = (clientId) => responseText(clientId, { error: { code: CODES.internal, message: LIST_NOT_READ } });
  const learnAnnotations = (m) => {
    const tools = m?.result?.tools;
    if (!Array.isArray(tools)) return;
    for (const tool of tools) {
      if (!isObject(tool) || typeof tool.name !== 'string') continue;
      const found = new Map();
      walkSchema(tool.inputSchema, [], found, 0);
      annotations.delete(tool.name);
      annotations.set(tool.name, found);
      if (annotations.size > MAX_ANNOTATED_TOOLS) annotations.delete(annotations.keys().next().value);
    }
  };
  /** The value of a mirrored header as the body holds it: the Base64 form (=?base64?...?=) decoded, as the specification says a server must before comparing; null where it cannot be. */
  const decodeMirrored = (value) => {
    const m = /^=\?base64\?([A-Za-z0-9+/]*={0,2})\?=$/.exec(value);
    if (!m) return value;
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(m[1], 'base64'));
    } catch {
      return null;
    }
  };
  /**
   * A number's exact value as text, one text however it is written (42, 42.0
   * and 4.2e1 alike), or null where the text is not a number in JSON's form.
   * Exact, where Number() would round: a header that differs from the body
   * only past what a double holds must not pass as equal to it (X110).
   */
  const exactNumber = (text) => {
    const m = JSON_NUMBER.exec(text);
    if (!m) return null;
    const [, sign, whole, fraction = '', exponent = '0'] = m;
    const digits = (whole + fraction).replace(/^0+/, '');
    let end = digits.length;
    while (end > 0 && digits[end - 1] === '0') end -= 1;
    if (end === 0) return '0';
    return `${sign}${digits.slice(0, end)}e${Number(exponent) - fraction.length + digits.length - end}`;
  };
  /** The instance value at the exact property path in the call's arguments, or undefined. */
  const argumentAt = (args, path) => {
    let at = args;
    for (const key of path) {
      if (!isObject(at) || !Object.hasOwn(at, key)) return undefined;
      at = at[key];
    }
    return at;
  };

  // Sessions the upstream opened (Mcp-Session-Id), each owned by the agent that opened it and held to the connection made through OAuth it was begun under (null for an agent's own secret), as a local program's session is (X234). An agent past its cap loses its own oldest, never another's.
  // Through OAuth towards the upstream, a session is also held to the agent's connection there that it was begun with ("upstream"; null for none): a new connection for the agent, maybe to another account, uses none begun before it (X468).
  const sessions = new Map();
  const ownSession = (id, agent, connection, upstreamConnection = null) => {
    if (sessions.has(id)) return;
    sessions.set(id, { agent: agent.name, connection, upstream: upstreamConnection });
    agent.sessions.add(id);
    if (agent.sessions.size > MAX_SESSIONS) {
      const oldest = agent.sessions.values().next().value;
      agent.sessions.delete(oldest);
      sessions.delete(oldest);
    }
  };
  const forgetSession = (id, agent) => {
    sessions.delete(id);
    agent.sessions.delete(id);
  };
  /** Whether the upstream's session under this id is this agent's, begun under this connection. One used under another connection than its own is forgotten: no connection of the agent's may use it after. */
  const upstreamSession = (id, agent, connection) => {
    const s = sessions.get(id);
    if (!s || s.agent !== agent.name) return false;
    if (s.connection === connection && s.upstream === (upstreamOAuth?.connectionOf(agent.name) ?? null)) return true;
    agent.log({ event: 'session-ended', why: 'another-connection' });
    forgetSession(id, agent);
    return false;
  };
  /**
   * Count for the request's agent what the executor holds of the upstream's
   * answer to it: "buffered", what has been read and not yet handed on, and
   * what waits for the agent's connection to take it (res.writableLength).
   * The count is in agent.answers until the response has gone: apart from
   * the bodies (agent.held), so that bodies at their budget leave room for
   * their answers, and against the same limit, waitingBytes. Gives whether
   * the agent is still within it.
   */
  const holdAnswer = (ctx, buffered = ctx.buffered ?? 0) => {
    const { res, agent } = ctx;
    ctx.buffered = buffered;
    const now = buffered + (res.destroyed || res.writableFinished ? 0 : res.writableLength);
    agent.answers += now - (ctx.answerHeld ?? 0);
    ctx.answerHeld = now;
    return agent.answers <= settings.waitingBytes;
  };
  /** The key a call in flight is held by, in front of an upstream: its session and its id where a session id is given, since an id is unique only within its session (as in front of a local program, X236); its id alone where none is. */
  const callKey = (sessionId, id) => (sessionId === undefined ? idKey(id) : `session\n${sessionId}\n${idKey(id)}`);

  // Tasks the upstream made for an agent's call (allowTasks), each held to that agent: to the upstream every agent is one caller, so nothing there keeps one agent's tasks from another. An agent past its cap loses its own oldest, never another's.
  const taskOwners = new Map();
  /** The owner of a task two agents' answers named: no agent. */
  const DISPUTED = Symbol('disputed');
  const ownTask = (taskId, agent) => {
    if (typeof taskId !== 'string' || taskId === '' || taskId.length > 512) return;
    if (taskOwners.has(taskId)) {
      // A task an answer to another agent named before: neither agent's from now on (X456). Else an agent that got an id named in an answer of its own, before the upstream made that task for another agent's call, would have the other agent's task.
      const owner = taskOwners.get(taskId);
      if (owner !== agent.name && owner !== DISPUTED) {
        agents.get(owner)?.tasks.delete(taskId);
        taskOwners.set(taskId, DISPUTED);
        agent.log({ event: 'task-disputed' });
      }
      return;
    }
    taskOwners.set(taskId, agent.name);
    agent.tasks.add(taskId);
    if (agent.tasks.size > MAX_TASKS) {
      const oldest = agent.tasks.values().next().value;
      agent.tasks.delete(oldest);
      taskOwners.delete(oldest);
    }
  };
  /** Whether a value is a JSON object, and not a number kept as written (JSON.rawJSON, which is an object too): only such a value's members are walked. */
  const members = (v) => isObject(v) && !JSON.isRawJSON(v);
  /** Whether a result is a task's flat handle (2026-07-28: {resultType: "task", taskId}). */
  const flatHandle = (result) => isObject(result) && result.resultType === 'task';
  /** A result that is a task's handle (2025-11-25, CreateTaskResult: {task: {taskId, ...}}, where "asked"; 2026-07-28, the flat handle, in any answer): the task is the agent's. */
  const learnTask = (result, agent, asked = true) => {
    if (asked && isObject(result) && isObject(result.task)) ownTask(result.task.taskId, agent);
    if (flatHandle(result)) ownTask(result.taskId, agent);
  };
  /**
   * The message with the extension of tasks (2026-07-28) taken out of the
   * client capabilities its _meta declares, names in other capitals counted
   * as themselves (an upstream that reads without regard to capitals would
   * take them so); null where it declares none. Without allowTasks, what an
   * agent sends on declares no tasks, so the upstream, which decides, makes
   * none and answers at once (X454).
   */
  const withoutTasksExtension = (m) => {
    const meta = isObject(m) && isObject(m.params) && members(m.params._meta) ? m.params._meta : null;
    if (!meta) return null;
    let changed = false;
    const out = { ...meta };
    for (const [k, caps] of Object.entries(meta)) {
      if (foldName(k) !== foldName(CLIENT_CAPABILITIES) || !members(caps)) continue;
      const kept = { ...caps };
      for (const [e, extensions] of Object.entries(caps)) {
        if (foldName(e) !== foldName('extensions') || !members(extensions)) continue;
        const names = Object.keys(extensions).filter((name) => foldName(name) !== foldName(TASKS_EXTENSION));
        if (names.length === Object.keys(extensions).length) continue;
        kept[e] = Object.fromEntries(names.map((name) => [name, extensions[name]]));
        changed = true;
      }
      out[k] = kept;
    }
    return changed ? { ...m, params: { ...m.params, _meta: out } } : null;
  };
  /** The text to send on for an agent's message under the upstream's id "serverId": without allowTasks, with the extension of tasks taken out where it declares it, every number kept as the agent wrote it; else its text with the id spliced in. */
  const sentText = (m, text, serverId, agent) => {
    // Read again with every number as the agent wrote it where that reading is the value checked; else the value checked itself (X567).
    const without = settings.allowTasks || !withoutTasksExtension(m) ? null : withoutTasksExtension(exactAs(text, m) ?? m);
    if (without) {
      agent.log({ event: 'tasks-extension-removed' });
      return JSON.stringify({ ...without, id: serverId });
    }
    return spliceId(text, serverId) ?? JSON.stringify({ ...m, id: serverId });
  };
  /**
   * With "pins", in front of an upstream: one page of the upstream's
   * tools/list, for a call to a ruled tool not listed to the agent since the
   * start (X582). It is asked under an id of the executor's own, with the
   * headers the call goes with ("headers", as headersFor gave them: the
   * agent's session, its protocol version, the credential), the mirrored
   * headers of the call left out and Mcp-Method given as tools/list where
   * the call had one; its _meta holds the call's protocol version and client
   * capabilities, where the call's has them. Through OAuth, with the agent's
   * own token, renewed once after a 401, as an exchange is (X479). The answer
   * is read strictly, and goes to no agent. Within "ms" milliseconds, the
   * renewal's second try included. Gives {text, message} or {failed: words}.
   */
  const askUpstreamList = async (agent, headers, call, params, ms = settings.timeout) => {
    const until = Date.now() + ms;
    const serverId = newServerId();
    const callMeta = isObject(call?.params?._meta) ? call.params._meta : {};
    const meta = Object.fromEntries([PROTOCOL_VERSION_META, CLIENT_CAPABILITIES].filter((k) => Object.hasOwn(callMeta, k)).map((k) => [k, callMeta[k]]));
    const message = { jsonrpc: '2.0', id: serverId, method: 'tools/list', params: { ...params, ...(Object.keys(meta).length ? { _meta: meta } : {}) } };
    const body = sentText(message, JSON.stringify(message), serverId, agent);
    const sending = Object.fromEntries(Object.entries(headers).filter(([n]) => n !== 'mcp-method' && n !== 'mcp-name' && !n.startsWith('mcp-param-') && n !== 'last-event-id'));
    if (headers['mcp-method'] !== undefined) sending['mcp-method'] = 'tools/list';
    sending['content-type'] = 'application/json';
    sending.accept = 'application/json, text/event-stream';
    const pick = (text) => {
      const read = readServerMessage(Buffer.from(text));
      if (read.refused) return topLevelId(text)?.value === serverId ? { unreadable: true } : null;
      return read.kind === 'response' && read.message.id === serverId ? { text: read.text, message: read.message } : null;
    };
    let sentWith = null;
    const token = async (given) => {
      const t = given ?? (await upstreamOAuth.tokenFor(agent.name));
      if (t.refusal) return { failed: t.refusal };
      const sid = sending['mcp-session-id'];
      if (typeof sid === 'string' && sessions.get(sid)?.upstream !== t.connection) return { failed: 'the session was begun under this agent\'s connection to the upstream before the one it has now' };
      sentWith = t;
      sending.authorization = `Bearer ${t.token}`;
      return null;
    };
    let r;
    try {
      if (upstreamOAuth) {
        const no = await token(null);
        if (no) return no;
      }
      r = await upstreamOnce(upstream, Math.max(1, until - Date.now()), 'POST', sending, body, pick);
      if (r.status === 401 && upstreamOAuth && sentWith) {
        const next = await upstreamOAuth.refused(agent.name, sentWith.token, sentWith.connection);
        if (next) {
          const no = await token(next);
          if (no) return no;
          r = await upstreamOnce(upstream, Math.max(1, until - Date.now()), 'POST', sending, body, pick);
        }
      }
    } catch (e) {
      return { failed: e.message };
    }
    if (r.status >= 300 && r.status < 400) return { failed: `the upstream answered with a redirection (HTTP ${r.status}), which the executor does not follow` };
    if (r.status === 401 || r.status === 403) return { failed: `the upstream refused the executor's credential (HTTP ${r.status})` };
    if (r.found?.unreadable) return { failed: 'the upstream\'s answer to tools/list could not be read' };
    if (!r.found) return { failed: `the upstream answered tools/list (HTTP ${r.status}) with no response under the executor's id that it could read` };
    return r.found;
  };
  /** The task a message of the upstream's names: the taskId of notifications/tasks/status or notifications/tasks, or of its _meta's related task; undefined where none. */
  const taskNamed = (m) => {
    if (!isObject(m)) return undefined;
    if ((m.method === 'notifications/tasks/status' || m.method === 'notifications/tasks') && isObject(m.params)) return m.params.taskId;
    const meta = isObject(m.params?._meta) ? m.params._meta : (isObject(m.result?._meta) ? m.result._meta : null);
    return isObject(meta?.[RELATED_TASK]) ? meta[RELATED_TASK].taskId : undefined;
  };
  /** Whether a message names a task the executor holds for another agent. */
  const othersTask = (m, agent) => {
    const owner = taskOwners.get(taskNamed(m));
    return owner !== undefined && owner !== agent.name;
  };
  /**
   * Why an agent's request about tasks is not sent on, or null where it may
   * be: without allowTasks, every method of tasks and every request that
   * asks for a task (params.task); with it, a method of tasks the executor
   * does not know, and one that names a task not this agent's. A method or
   * name in other capitals counts as itself: an upstream that reads without
   * regard to capitals would take it so.
   */
  const taskRefusal = (m, agent) => {
    const params = isObject(m.params) ? m.params : {};
    const tasksMethod = foldName(m.method).startsWith('tasks/');
    const asks = Object.keys(params).some((k) => foldName(k) === 'task');
    // Through OAuth each agent has its own credential at the upstream, and tasks stay refused all the same, as before (X484).
    const why = upstreamOAuth
      ? 'In front of an upstream the executor does not take tasks unless the settings allow them (allowTasks), even where each agent reaches it with a credential of its own.'
      : 'In front of an upstream every agent reaches it with the executor\'s one credential, as one caller, so one agent\'s task could be read or cancelled by another; the settings do not allow tasks (allowTasks).';
    // A subscription (2026-07-28) that names tasks, in params.notifications.taskIds: without allowTasks, refused; with it, only where every task it names is this agent's (X455).
    if (foldName(m.method) === foldName('subscriptions/listen')) {
      if (misspelt(params, ['notifications']) !== null) return { rpc: CODES.invalidParams, message: 'The params name "notifications" in other capitals, which two readers may read differently.' };
      const n = isObject(params.notifications) ? params.notifications : {};
      if (Object.keys(n).some((k) => foldName(k) === foldName('taskIds'))) {
        if (!settings.allowTasks) return { rpc: CODES.invalidParams, message: `This subscription names tasks (notifications.taskIds), which the executor does not send on. ${why}` };
        if (misspelt(n, ['taskIds']) !== null) return { rpc: CODES.invalidParams, message: 'The notifications name "taskIds" in other capitals, which two readers may read differently.' };
        if (!Array.isArray(n.taskIds) || n.taskIds.some((t) => taskOwners.get(t) !== agent.name)) return { rpc: CODES.invalidParams, message: 'The subscription names a task that is not known to the executor, or is not this agent\'s.' };
      }
    }
    if (!settings.allowTasks) {
      if (tasksMethod) return { rpc: CODES.methodNotFound, message: `The executor does not send ${m.method.slice(0, 80)} on. ${why}` };
      if (asks) return { rpc: CODES.invalidParams, message: `This request asks for a task (params.task), which the executor does not send on. ${why}` };
      return null;
    }
    if (tasksMethod && !TASK_METHODS.includes(m.method)) return { rpc: CODES.methodNotFound, message: `${m.method.slice(0, 80)} is not a method of tasks the executor knows (${TASK_METHODS.join(', ')}), so it cannot keep it to this agent's tasks, and does not send it on.` };
    if (misspelt(params, ['task']) !== null) return { rpc: CODES.invalidParams, message: 'The params name "task" in other capitals, which two readers may read differently.' };
    if (tasksMethod && m.method !== 'tasks/list') {
      if (misspelt(params, ['taskId']) !== null) return { rpc: CODES.invalidParams, message: 'The params name "taskId" in other capitals, which two readers may read differently.' };
      if (taskOwners.get(params.taskId) !== agent.name) return { rpc: CODES.invalidParams, message: 'The task is not known to the executor, or is not this agent\'s.' };
    }
    if (othersTask(m, agent)) return { rpc: CODES.invalidParams, message: 'The message names a task that is not this agent\'s.' };
    return null;
  };
  /** A filter's answer: "value" written on one line and read back (agentText), with how many were left out; null where it did not read back as itself (X567). */
  const offered = (value, hidden) => {
    const text = agentText(value);
    return text === null ? null : { text, value, hidden };
  };
  /** "o" without the members named "name" in any capitals. */
  const without = (o, name) => Object.fromEntries(Object.entries(o).filter(([k]) => foldName(k) !== foldName(name)));
  /**
   * Without allowTasks, the upstream's offer of tasks is not handed on, so
   * that a client is not asked to use what the executor refuses (X457): a
   * tools/list answer (filtered as hideUnlisted says, too) loses each tool's
   * execution.taskSupport, and the answer to initialize or server/discover
   * loses capabilities.tasks and the tasks extension of
   * capabilities.extensions; names in other capitals count as themselves.
   * Gives {text, hidden} under the agent's id, or null where it cannot be
   * read.
   */
  const toolsOffered = (text, m, clientId, agent) => {
    // With "pins", the list is read and rebuilt whatever hideUnlisted says, without the ruled tools that changed (X542).
    const filtering = settings.hideUnlisted || pins !== null;
    const listed = filtering ? filteredList(text, m, clientId, settings, pins, agent) : null;
    if (filtering && !listed) return null;
    if (settings.allowTasks) return listed;
    if (!Object.hasOwn(m, 'result') || !isObject(m.result) || !Array.isArray(m.result.tools)) return null;
    // The list as the filter of the tools left it, or the text read again with every number as written; either way the value the strict reader read (X567).
    const exact = listed ? listed.value : exactAs(text, m);
    if (exact === null) return null;
    const tools = exact.result.tools.map((t) => (members(t) ? Object.fromEntries(Object.entries(t).map(([k, v]) => [k, foldName(k) === foldName('execution') && members(v) ? without(v, 'taskSupport') : v])) : t));
    return offered({ ...exact, id: clientId, result: { ...exact.result, tools } }, listed?.hidden ?? 0);
  };
  /** The result of an answer to initialize or server/discover (as read with every number kept as written) without the offer of tasks: capabilities.tasks (2025-11-25), and the tasks extension in capabilities.extensions (2026-07-28); other extensions are kept. */
  const withoutTasks = (result) => {
    const kept = (caps) => Object.fromEntries(Object.entries(without(caps, 'tasks')).map(([k, v]) => [k, foldName(k) === foldName('extensions') && members(v) ? without(v, TASKS_EXTENSION) : v]));
    return Object.fromEntries(Object.entries(result).map(([k, v]) => [k, foldName(k) === foldName('capabilities') && members(v) ? kept(v) : v]));
  };
  const capabilitiesOffered = (text, m, clientId) => {
    if (!Object.hasOwn(m, 'result') || !isObject(m.result)) return null;
    const exact = exactAs(text, m);
    if (exact === null) return null;
    return offered({ ...exact, id: clientId, result: withoutTasks(exact.result) }, 0);
  };
  /** A tasks/list answer with only this agent's tasks in it, under the agent's id; null where it cannot be read. */
  const filteredTasks = (text, m, clientId, agent) => {
    if (!Object.hasOwn(m, 'result') || !isObject(m.result) || !Array.isArray(m.result.tasks) || misspelt(m.result, ['tasks']) !== null) return null;
    // Read again with every number kept as the server wrote it, so that filtering changes nothing else (as filteredList does), where that is the value read first (X567).
    const exact = exactAs(text, m);
    if (exact === null) return null;
    const tasks = exact.result.tasks.filter((t) => isObject(t) && typeof t.taskId === 'string' && taskOwners.get(t.taskId) === agent.name && misspelt(t, ['taskId']) === null);
    return offered({ ...exact, id: clientId, result: { ...exact.result, tasks } }, exact.result.tasks.length - tasks.length);
  };

  /** An event's id given to this agent: a Last-Event-ID that names it may go on. */
  const gaveEvent = (agent, id) => {
    if (id === undefined || id === '' || id.length > 512) return;
    agent.eventIds.delete(id);
    agent.eventIds.add(ownText(id));
    if (agent.eventIds.size > MAX_EVENT_IDS) agent.eventIds.delete(agent.eventIds.values().next().value);
  };
  /**
   * Read one of an agent's messages in its turn: an agent's messages are read
   * one at a time, each in a turn of the event loop of its own. Reading takes
   * time in proportion to a message's member names (a message of 1 MiB with
   * 95,000 of them, about 150 ms), and the agent's budget lets it have about
   * 30 such in flight; read back to back, they held the one thread for
   * seconds while another agent's request waited. Now another agent's
   * request waits for the message being read and little more (X452).
   */
  const readInTurn = (agent, body) => {
    const turn = agent.reading
      .then(() => new Promise((done) => setImmediate(done)))
      .then(() => readMessage(body, { pinned: pins !== null }))
      .then(async (read) => {
        // With "pins": a request whose handling or answer the pins decide waits, in this agent's turn, while the pins file, changed on disk, is read again, and again where it changed once more meanwhile (X669, X673).
        if (pins !== null && read.kind === 'request' && read.message && judgedByPins(read.message.method)) await pins.upToDate(agent.log);
        return read;
      });
    agent.reading = turn.then(() => {}, () => {});
    return turn;
  };
  /** A request of the upstream's own handed on to this agent, on a stream of a request of its, or of its session: its answer may come from this agent alone, under the same session, once. */
  const askedOf = (ctx, m) => {
    if (!isId(m.id)) return;
    const key = callKey(ctx.sessionId, m.id);
    ctx.agent.asks.delete(key);
    ctx.agent.asks.add(key);
    if (ctx.agent.asks.size > MAX_ASKS) ctx.agent.asks.delete(ctx.agent.asks.values().next().value);
  };

  /** Who a bearer secret signs in: {agent, token}, where "token" is null for an agent's own secret and {connection, expires} for an access token; or null. */
  const signedIn = (header) => {
    const given = Buffer.from(secretHash(header));
    for (const agent of agents.values()) if (agent.hash && given.length === agent.hash.length && timingSafeEqual(given, agent.hash)) return { agent, token: null };
    // Else an access token the front door issued, for one agent marked "oauth".
    const token = door?.agentFor(header) ?? null;
    const agent = token ? agents.get(token.agent) : null;
    return agent ? { agent, token } : null;
  };
  /** The bearer secret of a request: exactly one Authorization header, "Bearer <secret>". */
  const bearer = (req) => {
    const all = req.headersDistinct.authorization ?? [];
    if (all.length !== 1) return null;
    const m = /^Bearer ([\x21-\x7e]{1,512})$/i.exec(all[0]);
    return m ? m[1] : null;
  };

  // --- answering the agent ---

  const JSON_TYPE = 'application/json; charset=utf-8';
  const json = (res, status, text, extra = {}) => {
    if (res.headersSent || res.writableEnded || res.destroyed) return;
    const body = Buffer.from(`${text}\n`);
    res.writeHead(status, { 'content-type': JSON_TYPE, 'content-length': body.length, 'cache-control': 'no-store', ...extra });
    res.end(body);
  };
  /** An error of the executor's own, as a JSON-RPC error under the request's id (null where none was read), with the HTTP status given. */
  const refuse = (res, status, id, code, message, extra = {}) => json(res, status, responseText(id, { error: { code, message } }), extra);

  /**
   * The agreed headers for the upstream: the agent's few that pass, the
   * body's protocol version, and the mirrored headers of the 2026-07-28
   * revision (Mcp-Method, Mcp-Name, Mcp-Param-*) where each agrees with the
   * body (X110). A header that does not, or that cannot be checked, is a
   * problem, and nothing goes to the upstream.
   */
  function headersFor(req, message, body, agent) {
    const dropped = [];
    const headers = {};
    for (const [name, values] of Object.entries(req.headersDistinct)) {
      // Last-Event-ID asks the upstream to replay a stream after that event. To the upstream every agent is one caller, so it goes on only where it names an event the executor gave this agent, once.
      if (name === 'last-event-id' && upstream && !(values.length === 1 && agent?.eventIds.has(values[0]))) dropped.push(name);
      else if (FORWARDED_HEADERS.includes(name)) headers[name] = values.length === 1 ? values[0] : values;
      else if (name === 'mcp-protocol-version' || name === 'mcp-method' || name === 'mcp-name' || name.startsWith('mcp-param-')) continue;
      else if (!QUIET_HEADERS.includes(name) && !name.startsWith('sec-')) dropped.push(name);
    }
    const meta = isObject(message?.params) && isObject(message.params._meta) ? message.params._meta : null;
    const versions = req.headersDistinct['mcp-protocol-version'] ?? [];
    if (versions.length > 1) return { problem: 'The MCP-Protocol-Version header is given twice.' };
    const bodyVersion = meta?.[PROTOCOL_VERSION_META];
    if (bodyVersion !== undefined && typeof bodyVersion !== 'string') return { problem: `The body's _meta.${PROTOCOL_VERSION_META} must be text.` };
    if (versions.length === 1 && bodyVersion !== undefined && versions[0] !== bodyVersion) return { problem: `The MCP-Protocol-Version header (${versions[0]}) does not agree with the body's _meta.${PROTOCOL_VERSION_META} (${bodyVersion}).` };
    if (bodyVersion !== undefined) headers['mcp-protocol-version'] = bodyVersion;
    else if (versions.length === 1) headers['mcp-protocol-version'] = versions[0];
    // The mirrored headers of the 2026-07-28 revision go on only where each agrees with the body; a mismatch, or a header the executor cannot check, stops the request (X110).
    const mirrored = Object.entries(req.headersDistinct).filter(([name]) => name === 'mcp-method' || name === 'mcp-name' || name.startsWith('mcp-param-'));
    for (const [name, values] of mirrored) {
      if (!message) return { problem: `The header ${name} mirrors a member of a message, and this request carries no message.` };
      if (values.length !== 1) return { problem: `The header ${name} is given twice.` };
      const given = decodeMirrored(values[0]);
      if (given === null) return { problem: `The header ${name} is in the Base64 form (=?base64?...?=) and cannot be decoded.` };
      if (name === 'mcp-method') {
        if (typeof message.method !== 'string') return { problem: `The header ${name} mirrors a request's method, and this message is a response.` };
        if (given !== message.method) return { problem: `The header ${name} (${given}) does not agree with the body's method (${message.method}).` };
      } else if (name === 'mcp-name') {
        const member = MIRRORED_NAME.get(message.method);
        if (!member) return { problem: `The header ${name} mirrors a member of a request of one of these methods: ${[...MIRRORED_NAME.keys()].join(', ')}; and this message is none of them.` };
        const bodyName = message.params?.[member];
        if (typeof bodyName !== 'string') return { problem: `The header ${name} mirrors the body's params.${member}, which this message does not have as text.` };
        if (given !== bodyName) return { problem: `The header ${name} does not agree with the body's params.${member}.` };
      } else {
        // Mcp-Param-<name> mirrors the call's argument whose inputSchema property the upstream annotated with x-mcp-header: <name>, as its tools/list said.
        const param = name.slice('mcp-param-'.length);
        if (message.method !== 'tools/call' || typeof message.params?.name !== 'string') return { problem: `The header ${name} mirrors an argument of a tools/call, and this message is not one.` };
        const path = annotations.get(message.params.name)?.get(param);
        if (!path) return { problem: `The header ${name} names no argument of the tool "${message.params.name}" that the upstream's tools/list annotates with x-mcp-header, so the executor cannot check it against the body.` };
        const value = argumentAt(message.params.arguments, path);
        const number = typeof value === 'number' ? exactNumber(String(value)) : null;
        const agrees = typeof value === 'string' ? value === given : (typeof value === 'boolean' ? String(value) === given : number !== null && number === exactNumber(given));
        if (!agrees) return { problem: `The header ${name} does not agree with the body's arguments at ${path.join('.')}.` };
      }
      headers[name] = values[0];
    }
    if (body !== undefined) {
      headers['content-type'] = 'application/json';
      headers.accept ??= 'application/json, text/event-stream';
    }
    if (credential) headers.authorization = credential.header;
    return { headers, dropped };
  }

  /**
   * One exchange with the upstream, streamed to the agent. "kind" says what
   * the agent's message was: "call" (a tools/call: the response under
   * "serverId" is the outcome, handed to "onOutcome" and not written; every
   * HTTP failure is an outcome too), "request" (any other request: the
   * response under "serverId" goes to the agent under "clientId", filtered
   * where it answers a tools/list), or "other" (a notification or a
   * response: whatever comes back is relayed). Gives {end: Promise, cancel}.
   */
  function exchange(ctx, { method, headers, body, kind, clientId, serverId, list: listKind = null, learn, task = false, onOutcome, lookAgain = null }) {
    const { res, agent } = ctx;
    // The answer to a list that is to be filtered: a tools/list ("tools": the tools with no rule left out) or a tasks/list ("tasks": other agents' tasks left out). One that cannot be read is not handed on.
    // With "pins" ("pinned", the request's method): the answer to initialize or server/discover without instructions, or a title and description of the server, that are not approved (and, without allowTasks, without the offer of tasks), or a list of prompts, resources or resource templates without what is not approved (X590, X592, X610).
    const pinnedFilter = (text, m) => {
      const got = pinnedAnswer(text, m, clientId, listKind.pinned, pins, agent, (listKind.pinned === 'initialize' || listKind.pinned === 'server/discover') && !settings.allowTasks ? withoutTasks : null);
      for (const line of got?.events ?? []) agent.log(line);
      return got === null ? null : { text: got.text, value: got.value, hidden: 0 };
    };
    const pinnedList = { filter: pinnedFilter, notRead: 'pinned-answer-not-read', logged: { method: listKind?.pinned }, hidden: null, answer: () => responseText(clientId, { error: { code: CODES.internal, message: PINNED_NOT_READ } }) };
    const list = listKind?.pinned ? pinnedList : listKind === 'tasks'
      ? { filter: (text, m) => filteredTasks(text, m, clientId, agent), notRead: 'tasks-list-not-read', hidden: 'tasks-hidden', answer: () => responseText(clientId, { error: { code: CODES.internal, message: TASKS_NOT_READ } }) }
      : listKind === 'capabilities'
        ? { filter: (text, m) => capabilitiesOffered(text, m, clientId), notRead: 'capabilities-not-read', hidden: 'tasks-offer-hidden', answer: () => responseText(clientId, { error: { code: CODES.internal, message: CAPABILITIES_NOT_READ } }) }
        : (listKind ? { filter: (text, m) => toolsOffered(text, m, clientId, agent), notRead: 'tools-list-not-read', hidden: 'tools-hidden', answer: () => (settings.hideUnlisted || pins !== null ? listNotRead(clientId) : responseText(clientId, { error: { code: CODES.internal, message: CAPABILITIES_NOT_READ } })) } : null);
    // The upstream's own error under the executor's id goes on, written afresh, wherever a list is filtered. A text that is not JSON no longer goes on as it came where only the offer of tasks is taken out (K2 of the re-check of 0.5.2 is replaced by X566): nothing the executor did not read strictly goes on.
    /** What the response under the executor's id teaches: the upstream's annotations, from a tools/list; the task it made for this agent, from a request that asked for one. */
    const learnFrom = (m) => {
      if (learn) learnAnnotations(m);
      if (settings.allowTasks && Object.hasOwn(m, 'result')) learnTask(m.result, agent, task);
    };
    let finished = false;
    let settledOutcome = false;
    let timer = null;
    let req = null;
    let streaming = false;
    /** The upstream's response, once it has come: paused while the agent is not reading. */
    let up_ = null;
    let stallTimer = null;
    let done;
    const end = new Promise((d) => {
      // At the end of the exchange, what was read of the answer is held no longer; what waits for the agent's connection still counts (waitingBytes).
      done = (v) => {
        holdAnswer(ctx, 0);
        d(v);
      };
    });
    const finishAnd = (f) => (...a) => {
      f(...a);
      done();
    };
    /** The agent's connection is not taking what the executor has waiting: the exchange is cut, since it would otherwise hold memory and a slot for ever. */
    const stalled = (why) => {
      agent.log({ event: 'agent-not-reading', kind, held: res.writableLength, reason: why });
      req?.destroy();
      fail_(502, `The agent's connection did not take what the executor had waiting (${why}), so the exchange with the upstream was cut.`);
      res.destroy();
    };
    /** Write to the agent, unless it has gone. Where the agent's connection takes no more, the upstream is paused until it drains; an agent whose connection does not fully drain within the timeout, even one reading slowly, or for which more than the limit is waiting, is cut off (X113). */
    /** What the executor holds of the upstream's answer would take this agent past waitingBytes: the exchange is cut (a JSON answer is refused, a stream closed). */
    const tooMuchHeld = () => {
      agent.log({ event: 'refused', code: 'answer-too-much-held', kind, held: agent.answers });
      req?.destroy();
      fail_(503, `The upstream's answer would take what the executor holds of answers for this agent past ${settings.waitingBytes} bytes (waitingBytes), so the exchange with the upstream was cut.`);
    };
    const toAgent = (text) => {
      if (res.destroyed || res.writableEnded || finished) return;
      if (res.writableLength > BACKLOG_LIMIT) return stalled(`more than ${BACKLOG_LIMIT} bytes waiting`);
      const taken = res.write(text);
      if (!holdAnswer(ctx)) return tooMuchHeld();
      if (taken || !up_ || stallTimer) return;
      up_.pause();
      stallTimer = setTimeout(() => stalled(`not all taken within ${settings.timeout} ms`), settings.timeout);
      stallTimer.unref();
      res.once('drain', () => {
        clearTimeout(stallTimer);
        stallTimer = null;
        if (!finished) up_.resume();
      });
    };
    const endAgent = () => {
      if (!res.destroyed && !res.writableEnded) res.end();
    };
    const finish = () => {
      if (finished) return;
      finished = true;
      if (timer) clearTimeout(timer);
      if (stallTimer) clearTimeout(stallTimer);
      ctx.upstream = null;
    };
    /** The outcome of a call, once. */
    const outcome = (o) => {
      if (kind !== 'call' || settledOutcome) return;
      settledOutcome = true;
      onOutcome(o);
    };
    /** End the agent's side with an error of the executor's own: a JSON-RPC error for a request; for a call the outcome speaks. Once a stream other than a call's has begun, it simply ends, with no error (X521). */
    const fail = (status, text) => {
      finish();
      if (kind === 'call') return outcome({ kind: 'error', text, code: CODES.noAnswer });
      if (streaming) return endAgent();
      refuse(res, status, kind === 'request' ? clientId : null, CODES.noAnswer, text);
    };
    const fail_ = finishAnd(fail);
    /** Through OAuth towards the upstream, the agent's token this exchange was sent with, and its connection there (X478, X479). */
    let sentWith = null;
    /** Through OAuth towards the upstream, the end of the watch on the agent's connection (X519). */
    let unwatch = null;
    /** Send the request; "again", through OAuth, the renewed token it is sent with once more after a 401 (X479). */
    const send = async (again = null) => {
      let sending = headers;
      if (upstreamOAuth) {
        // The agent's own token, renewed first where it ends soon; an agent with none reaches nothing (X468, X478).
        const t = again ?? (await upstreamOAuth.tokenFor(agent.name));
        if (finished) return done();
        if (t.refusal) return fail_(502, t.refusal);
        // With "pins": what was judged by them is looked at again once the token is in hand, the first time and after a 401, since the wait for it may be long; nothing that waits comes after this look before the request goes out (X678). Where it holds the request back, it has answered the agent, and nothing is sent.
        if (lookAgain) {
          let held;
          try {
            held = await lookAgain();
          } catch {
            return fail_(502, 'The executor could not judge this again just before sending it, so it was not sent.');
          }
          if (finished) return done();
          if (held) {
            finish();
            return done();
          }
        }
        // The session is held to the connection when the token is put on, not only when the request came: a connection made again meanwhile uses no session begun before it (X468, X519).
        const sid = headers['mcp-session-id'];
        if (typeof sid === 'string' && sessions.get(sid)?.upstream !== t.connection) {
          agent.log({ event: 'session-ended', why: 'another-connection' });
          forgetSession(sid, agent);
          return fail_(404, 'The session was begun under this agent\'s connection to the upstream before the one it has now, so nothing was sent. Begin a new session.');
        }
        sentWith = t;
        sending = { ...headers, authorization: `Bearer ${t.token}` };
        // What is under way with this connection ends where the agent is connected again or its tokens go, as the front door's own connections do (X519).
        if (!unwatch) {
          unwatch = upstreamOAuth.watch(agent.name, t.connection, () => {
            unwatch = null;
            if (finished) return;
            agent.log({ event: 'upstream-connection-ended', kind });
            req?.destroy();
            fail_(502, `The agent's connection to the upstream was made again, or its tokens were taken away, while this was under way, so it was cut.${kind === 'call' ? ' The call had been sent to the upstream, so its outcome is not known.' : ''}`);
          });
          end.then(() => unwatch?.());
        }
      }
      let mine;
      try {
        // The length is of the body as sent (the executor's id spliced in), never of the agent's text.
        mine = lib.request(upstream, { method, headers: body === undefined ? sending : { ...sending, 'content-length': Buffer.byteLength(body) }, agent: false });
        sentOn.add(res);
      } catch (e) {
        fail_(502, `The executor could not send the message to the upstream (${e.code ?? 'error'}).`);
        return;
      }
      req = mine;
      ctx.upstream = req;
      if (kind !== 'stream' && !timer) {
        timer = setTimeout(() => {
          fail_(504, `The upstream gave no whole answer within ${settings.timeout} ms.`);
          req.destroy();
        }, settings.timeout);
        timer.unref();
      }
      req.on('error', (e) => {
        // A request given up for the one sent again after a 401 says nothing more.
        if (mine !== req) return;
        if (finished) return done();
        fail_(502, `The message to the upstream failed before a whole answer came (${e.code ?? 'error'}).`);
      });
      req.on('response', async (up) => {
        if (mine !== req) return up.resume();
        up_ = up;
        const status = up.statusCode ?? 0;
        const type = String(up.headers['content-type'] ?? '').toLowerCase();
        const returned = {};
        // The few headers that come back are scrubbed as a body is: a header is a way to carry a token too.
        try {
          for (const name of RETURNED_HEADERS) if (up.headers[name] !== undefined && typeof up.headers[name] === 'string') returned[name] = scrub(up.headers[name], agent);
        } catch {
          req.destroy();
          return fail_(502, `${UNSCRUBBED} ${SENT_NOT_KNOWN}`);
        }
        const sessionId = up.headers['mcp-session-id'];
        if (typeof sessionId === 'string' && SESSION_ID.test(sessionId) && status < 300) ownSession(sessionId, agent, ctx.token?.connection ?? null, sentWith?.connection ?? null);
        // Never followed: a redirection would carry the credential elsewhere. And the upstream's refusal of the executor's credential is the executor's problem, not the agent's: nothing of it is relayed.
        if (status >= 300 && status < 400) {
          req.destroy();
          agent.log({ event: 'upstream-redirect', status });
          return fail_(502, `The upstream answered with a redirection (HTTP ${status}), which the executor does not follow.`);
        }
        if (status === 401 || status === 403) {
          req.destroy();
          if (upstreamOAuth && sentWith) {
            // Through OAuth: a 401 is renewed once and the request sent once more, since the upstream did not take it in (X479); a 403 for scope keeps the scope named for the owner's next connection (X480).
            const challenge = bearerChallenge(up.headers['www-authenticate']);
            if (status === 401 && again === null) {
              // The exchange that asks is not under way while it waits: the upstream did not take it in. Its watch ends first, so that the tokens going here do not cut it, and it is answered below as a refusal (X525); the request sent once more is watched again.
              unwatch?.();
              unwatch = null;
              const next = await upstreamOAuth.refused(agent.name, sentWith.token, sentWith.connection);
              if (finished) return done();
              if (next) return send(next);
            } else if (status === 403 && challenge?.error === 'insufficient_scope') {
              return fail_(502, upstreamOAuth.scopeNeeded(agent.name, challenge.scope ?? null));
            }
          }
          agent.log({ event: 'upstream-refused-credential', status });
          return fail_(502, `The upstream refused the executor's credential (HTTP ${status}).`);
        }
        // A call's answer on a non-2xx status is read whole: the specification refuses with a 4xx and a JSON-RPC error under the id (X116).
        if (type.startsWith('text/event-stream') && (kind !== 'call' || (status >= 200 && status < 300))) {
          // Each event goes on as it arrives; the one that answers under the executor's id is taken.
          streaming = true;
          ctx.streaming = true;
          if (!res.headersSent && !res.destroyed) res.writeHead(status, { ...returned, 'content-type': 'text/event-stream', 'cache-control': 'no-store' });
          res.flushHeaders?.();
          const decoder = new TextDecoder('utf-8');
          // An event to the agent, scrubbed; where the scrub cannot be done, nothing of it goes, and the stream ends there: with the executor's own error for a tool call, with none for any other request (X521).
          const toAgentScrubbed = (text) => {
            let clean;
            try {
              clean = scrubEvents(text, agent);
            } catch {
              req.destroy();
              return fail_(502, `${UNSCRUBBED} ${SENT_NOT_KNOWN}`);
            }
            return toAgent(clean);
          };
          // No event of the upstream's ends the executor: what throws in handling one is logged, and the stream to the agent ends there with the executor's own error, as where a scrub fails (X567).
          const guarded = (handle) => (event) => {
            try {
              handle(event);
            } catch (e) {
              agent.log({ event: 'server-event-failed', error: String(e?.message ?? e).slice(0, 200) });
              req.destroy();
              fail_(502, 'The executor could not handle an event of the upstream\'s, so the stream was ended.');
            }
          };
          // The executor's own keep-alive comment, sent where the upstream sent a comment, at most one every KEEP_ALIVE_MS, and only while the upstream's stream is open (X568).
          let lastKeepAlive = -Infinity;
          const keepAlive = () => {
            const at = Date.now();
            if (at - lastKeepAlive < KEEP_ALIVE_MS) return;
            lastKeepAlive = at;
            toAgent(KEEP_ALIVE);
          };
          const reader = sseReader({
            limit: ANSWER_LIMIT,
            onTooLong: (length) => {
              agent.log({ event: 'upstream-event-dropped', code: 'too-long', length });
              req.destroy();
              fail_(502, `The upstream sent an event longer than ${ANSWER_LIMIT} characters, which the executor does not read.`);
            },
            // Every event the agent is given is the executor's own (X566): the "id", "event" and "retry" lines it checked (knownHead), then one data line, a message it read strictly and wrote afresh. Nothing else of the upstream's event goes on.
            onEvent: guarded((event) => {
              if (finished) return;
              const { head, id: eventId, comment, left } = knownHead(event.raw);
              // The upstream's comments are not handed on; where it sent one, the agent is sent the executor's own fixed comment in its place, at most one every KEEP_ALIVE_MS, so that a quiet stream is not taken for a dead one (X568).
              if (comment) keepAlive();
              // An event with no message (no data, or empty data, as an event that only gives an id): its checked lines alone, where there are any.
              if (event.data === null || event.data === '') {
                gaveEvent(agent, eventId);
                if (head !== '') return toAgentScrubbed(`${head}\n`);
                // Lines the executor does not keep, a comment beside them or not: nothing of them goes, and the log says so (X569).
                if (left) agent.log({ event: 'server-event-dropped', reason: 'no-data' });
                return undefined;
              }
              const read = readServerMessage(Buffer.from(event.data));
              const m = read.refused ? null : read.message;
              // A message that names a task the executor holds for another agent (its status, or a message tied to it) is not this agent's to see: to the upstream every agent is one caller, so it may send it on any of their streams.
              if (m && othersTask(m, agent)) {
                agent.log({ event: 'event-dropped', code: 'another-agents-task' });
                return;
              }
              const foundId = read.refused ? topLevelId(event.data)?.value : m?.id;
              const ours = serverId !== undefined && foundId === serverId && (read.refused || read.kind === 'response');
              if (ours && kind === 'call') {
                finish();
                req.destroy();
                gaveEvent(agent, eventId);
                ctx.finalEvent = ownText(head);
                if (read.refused) {
                  agent.log({ event: 'server-answer-dropped', reason: read.refused.logCode ?? 'not-read', matched: 'call' });
                  outcome({ kind: 'unreadable' });
                } else if (Object.hasOwn(m, 'result')) outcome({ kind: 'answer', text: read.text, message: m, result: m.result, unsafe: unsafeInteger(read.text) !== null });
                else outcome({ kind: 'server-error', text: read.text, message: m, errorText: `The tool server answered with an error: ${JSON.stringify(m.error)}` });
                return done();
              }
              if (ours) {
                gaveEvent(agent, eventId);
                // Under this exchange's id, but not read strictly: nothing of it goes; the agent is given the executor's own error under its id.
                if (read.refused) {
                  agent.log({ event: 'server-answer-dropped', reason: read.refused.logCode ?? 'not-read', matched: list ? 'list' : 'request' });
                  if (list) agent.log({ event: list.notRead, ...(list.logged ?? {}) });
                  return toAgentScrubbed(eventWith(head, list ? list.answer() : responseText(clientId, { error: { code: CODES.internal, message: NOT_ITS_ANSWER } })));
                }
                learnFrom(m);
                const filtered = list ? list.filter(read.text, m) : null;
                if (filtered?.hidden) agent.log({ event: list.hidden, hidden: filtered.hidden });
                // A list that is to be filtered and cannot be read is not handed on: the agent is answered with an error under its id (X250). The upstream's own error goes on, written afresh.
                if (list && !filtered && !Object.hasOwn(m, 'error')) {
                  agent.log({ event: list.notRead, ...(list.logged ?? {}) });
                  return toAgentScrubbed(eventWith(head, list.answer()));
                }
                const written = filtered ? filtered.text : writtenChecked(read, clientId);
                if (written !== null) return toAgentScrubbed(eventWith(head, written));
                // Written again, it did not read back as what was read (X567): the executor's own error in its place.
                agent.log({ event: 'server-answer-dropped', reason: 'read-differently', matched: list ? 'list' : 'request' });
                return toAgentScrubbed(eventWith(head, list ? list.answer() : responseText(clientId, { error: { code: CODES.internal, message: NOT_ITS_ANSWER } })));
              }
              // Any other response, and any event that cannot be read strictly, answers nothing this exchange asked: dropped, an error too (X561, X566). The stream the agent opens with GET carries no request of the executor's, so no response on it goes on.
              if (read.refused || read.kind === 'response') {
                agent.log({ event: 'server-answer-dropped', reason: read.refused ? (read.refused.logCode ?? 'not-read') : 'not-in-flight' });
                return;
              }
              // A request or a notification of the upstream's own, written afresh and read back (X567); dropped where it did not read back as what was read.
              const written = writtenChecked(read);
              if (written === null) {
                agent.log({ event: 'server-answer-dropped', reason: 'read-differently' });
                return;
              }
              gaveEvent(agent, eventId);
              if (read.kind === 'request') askedOf(ctx, m);
              toAgentScrubbed(eventWith(head, written));
            }),
          });
          up.on('data', (chunk) => {
            if (finished) return;
            reader.feed(decoder.decode(chunk, { stream: true }));
            // The part of an event not yet whole counts for the agent, as what waits for its connection does.
            if (!finished && !holdAnswer(ctx, reader.pending())) tooMuchHeld();
          });
          up.on('error', () => fail_(502, 'The upstream closed the stream before it was complete.'));
          up.on('aborted', () => fail_(502, 'The upstream closed the stream before its answer came.'));
          up.on('end', () => {
            // What is left of the text, and a last event ended by a lone CR, are read before the end is taken (X532).
            if (!finished) {
              reader.feed(decoder.decode());
              reader.end();
            }
            if (finished) return done();
            finish();
            if (kind === 'call') return done(outcome({ kind: 'error', text: 'The upstream ended the stream before it answered this call, so its outcome is not known.', code: CODES.noAnswer }));
            endAgent();
            done();
          });
          return;
        }
        // One JSON body, or none (202 to a notification): read whole, up to the limit.
        const chunks = [];
        let size = 0;
        up.on('data', (chunk) => {
          if (finished) return;
          size += chunk.length;
          if (size > ANSWER_LIMIT) {
            req.destroy();
            return fail_(502, `The upstream's answer was larger than ${ANSWER_LIMIT} bytes, the most the executor takes.`);
          }
          // What is read of the answer counts for the agent until it has been handed on (waitingBytes).
          if (!holdAnswer(ctx, size)) return tooMuchHeld();
          chunks.push(chunk);
        });
        up.on('error', () => fail_(502, 'The upstream closed the connection before its answer was complete.'));
        up.on('aborted', () => fail_(502, 'The upstream closed the connection before its answer was complete.'));
        // No body of the upstream's ends the executor: what throws in handling one is logged; a call is settled as one whose outcome is not known, and any other request is answered with the executor's own error (X567).
        const guardedEnd = (handle) => () => {
          try {
            handle();
          } catch (e) {
            agent.log({ event: 'server-answer-failed', error: String(e?.message ?? e).slice(0, 200) });
            if (kind === 'call') return done(outcome({ kind: 'error', text: 'The executor could not handle the upstream\'s answer to this call, so its outcome is not known.', code: CODES.noAnswer }));
            if (kind === 'request') json(res, 502, responseText(clientId, { error: { code: CODES.internal, message: NOT_ITS_ANSWER } }));
            else if (!res.headersSent && !res.destroyed) {
              res.writeHead(502);
              res.end();
            }
            done();
          }
        };
        up.on('end', guardedEnd(() => {
          if (finished) return done();
          finish();
          // A call's outcome is recorded whether or not the agent is still there to hear it.
          if (res.destroyed && kind !== 'call') return done();
          const bytes = Buffer.concat(chunks);
          if (kind === 'other') {
            // A body that answers a notification, or the agent's response, carries no answer of the executor's: only a request or a notification read strictly goes on, written afresh; anything else, an error too, is dropped and the status alone is handed on (X561, X566).
            const other = bytes.length === 0 ? null : readServerMessage(bytes);
            // Written again and read back (X567): one that does not read back as what was read is dropped as one not read.
            const written = other && !other.refused && other.kind !== 'response' ? writtenChecked(other) : null;
            if (other && (other.refused || other.kind === 'response' || written === null)) {
              agent.log({ event: 'server-answer-dropped', reason: other.refused ? (other.refused.logCode ?? 'not-read') : other.kind === 'response' ? 'not-in-flight' : 'read-differently' });
              const { 'content-type': _type, ...rest } = returned;
              res.writeHead(status, rest);
              return done(res.end());
            }
            if (bytes.length === 0) {
              res.writeHead(status, returned);
              return done(res.end());
            }
            let body_;
            try {
              body_ = Buffer.from(oneLine(scrub(written, agent)));
            } catch {
              return fail_(502, `${UNSCRUBBED} ${SENT_NOT_KNOWN}`);
            }
            res.writeHead(status, { ...returned, 'content-type': JSON_TYPE, 'content-length': body_.length });
            return done(res.end(body_));
          }
          if (bytes.length === 0) {
            if (kind === 'call') return done(outcome({ kind: 'error', text: `The upstream answered HTTP ${status} with no message to this call, so its outcome is not known.`, code: CODES.noAnswer }));
            res.writeHead(status, returned);
            return done(res.end());
          }
          const read = readServerMessage(bytes);
          const text = utf8OrNull(bytes);
          const m = read.refused ? null : read.message;
          const foundId = read.refused ? (text === null ? undefined : topLevelId(text)?.value) : m?.id;
          if (kind === 'call') {
            const ok = status >= 200 && status < 300;
            if (foundId !== serverId) {
              agent.log({ event: 'upstream-other-id', id: typeof foundId === 'string' ? foundId.slice(0, 80) : (foundId ?? null) });
              return done(outcome({ kind: 'error', text: ok ? 'The upstream answered this call with a message that is not its response (another id, or no message), so its outcome is not known.' : `The upstream answered HTTP ${status} to this call with no response under its id, so its outcome is not known.`, code: CODES.noAnswer }));
            }
            if (!ok) {
              // The specification's way of refusing: a 4xx with a JSON-RPC error under the call's id. That error is the outcome, relayed with its status; anything else on a non-2xx is no outcome.
              if (read.refused || read.kind !== 'response' || !Object.hasOwn(m, 'error')) return done(outcome({ kind: 'error', text: `The upstream answered HTTP ${status} to this call without a JSON-RPC error under its id, so its outcome is not known.`, code: CODES.noAnswer }));
              agent.log({ event: 'upstream-refused-call', status, code: typeof m.error.code === 'number' ? m.error.code : null });
              ctx.answerStatus = status;
              return done(outcome({ kind: 'server-error', text: read.text, message: m, errorText: `The tool server answered with an error: ${JSON.stringify(m.error)}` }));
            }
            if (read.refused) {
              agent.log({ event: 'server-answer-dropped', reason: read.refused.logCode ?? 'not-read', matched: 'call' });
              return done(outcome({ kind: 'unreadable' }));
            }
            if (read.kind !== 'response') return done(outcome({ kind: 'error', text: 'The upstream answered this call with a message that is not a response, so its outcome is not known.', code: CODES.noAnswer }));
            if (Object.hasOwn(m, 'result')) return done(outcome({ kind: 'answer', text: read.text, message: m, result: m.result, unsafe: unsafeInteger(read.text) !== null }));
            return done(outcome({ kind: 'server-error', text: read.text, message: m, errorText: `The tool server answered with an error: ${JSON.stringify(m.error)}` }));
          }
          // A request's answer: the response under the executor's id, read strictly and written afresh under the client's id, filtered where it lists tools. Nothing else the upstream wrote goes on (X566).
          let out;
          let own = false;
          const notIts = () => {
            own = true;
            if (list) agent.log({ event: list.notRead, ...(list.logged ?? {}) });
            return list ? list.answer() : responseText(clientId, { error: { code: CODES.internal, message: NOT_ITS_ANSWER } });
          };
          const ours = serverId !== undefined && foundId === serverId && (read.refused || read.kind === 'response');
          if (ours && !read.refused) {
            learnFrom(m);
            const filtered = list ? list.filter(read.text, m) : null;
            if (filtered?.hidden) agent.log({ event: list.hidden, hidden: filtered.hidden });
            // A list that is to be filtered and cannot be read is not handed on: the agent is answered with an error under its id (X250). The upstream's own error under the request's id goes on, written afresh, with its status.
            if (list && !filtered && !Object.hasOwn(m, 'error')) out = notIts();
            else {
              out = filtered ? filtered.text : writtenChecked(read, clientId);
              // Written again, it did not read back as what was read (X567): the executor's own error in its place.
              if (out === null) {
                agent.log({ event: 'server-answer-dropped', reason: 'read-differently', matched: list ? 'list' : 'request' });
                out = notIts();
              }
            }
          } else if (read.refused || read.kind === 'response') {
            // Under this exchange's id but not read strictly, under another id, or no message: the agent is given the executor's own error under its id, with the upstream's status (X561, X566). An error under another id, or a null one, too: it could stand in for another answer.
            agent.log({ event: 'server-answer-dropped', reason: read.refused ? (read.refused.logCode ?? 'not-read') : 'not-in-flight', ...(ours ? { matched: list ? 'list' : 'request' } : {}) });
            out = notIts();
          } else {
            // A request or a notification of the upstream's own, written afresh and read back (X567); where it does not read back as what was read, the executor's own error in its place.
            out = writtenChecked(read);
            if (out === null) {
              agent.log({ event: 'server-answer-dropped', reason: 'read-differently' });
              out = notIts();
            } else if (read.kind === 'request') askedOf(ctx, m);
          }
          let body_;
          try {
            body_ = Buffer.from(oneLine(scrub(out, agent)));
          } catch {
            return fail_(502, `${UNSCRUBBED} ${SENT_NOT_KNOWN}`);
          }
          // The body is JSON the executor wrote. Its own error is not to be stored: the upstream's word on caching was about the body that is not handed on (X260).
          res.writeHead(status, { ...returned, 'content-type': JSON_TYPE, ...(own ? { 'cache-control': 'no-store' } : {}), 'content-length': body_.length });
          done(res.end(body_));
        }));
      });
      if (body !== undefined) req.end(body);
      else req.end();
    };
    send();
    return {
      end,
      /** Close the stream to the upstream: the transport's cancellation. */
      cancel() {
        if (finished) return;
        finish();
        req?.destroy();
      },
    };
  }

  // --- one request ---

  /**
   * Read the request's body, up to the limit: the bytes, or null where it is
   * too large. A body that does not arrive whole within the timeout fails
   * with code BODY_TIMEOUT: the server's own request timeout is off, since a
   * GET stream or a long answer must not be cut, so the body's reading has
   * a limit of its own (X119).
   *
   * With "held" ({agent, bytes}), the body's bytes are counted for the agent
   * (agent.held) as they arrive, its declared length at once, and kept until
   * the caller gives them back; a body that would take the agent past
   * waitingBytes gives TOO_MUCH_HELD, and is read no further.
   */
  function readBody(req, limit = settings.bodyLimit, wait = settings.timeout, held = null) {
    const declared = Number(req.headers['content-length']);
    if (Number.isFinite(declared) && declared > limit) return Promise.resolve(null);
    const share = (more) => {
      if (!held) return true;
      if (held.agent.held + more > settings.waitingBytes) return false;
      held.agent.held += more;
      held.bytes += more;
      return true;
    };
    const reserved = Number.isFinite(declared) && declared > 0 ? declared : 0;
    if (!share(reserved)) return Promise.resolve(TOO_MUCH_HELD);
    return new Promise((done, failed) => {
      const chunks = [];
      let size = 0;
      let over = false;
      const timer = setTimeout(() => failed(Object.assign(new Error('The body did not arrive whole in time.'), { code: 'BODY_TIMEOUT' })), wait);
      timer.unref();
      const settle = (f) => (v) => {
        clearTimeout(timer);
        f(v);
      };
      req.on('data', (chunk) => {
        if (over) return;
        size += chunk.length;
        if (size > reserved && !share(Math.min(chunk.length, size - reserved))) {
          over = true;
          chunks.length = 0;
          return settle(done)(TOO_MUCH_HELD);
        }
        if (size > limit) {
          over = true;
          chunks.length = 0;
          return settle(done)(null);
        }
        chunks.push(chunk);
      });
      req.on('end', settle(() => done(over ? null : Buffer.concat(chunks))));
      req.on('error', settle(failed));
      req.on('close', settle(() => failed(Object.assign(new Error('The connection closed before the body was whole.'), { code: 'BODY_CLOSED' }))));
    });
  }

  /**
   * Handle one request, for Node.js's own server: (request, response).
   * @param {import('node:http').IncomingMessage} req
   * @param {import('node:http').ServerResponse} res
   */
  async function handle(req, res) {
    try {
      await take(req, res);
    } catch (e) {
      log({ event: 'executor-error', error: e.message });
      // Once something has been sent to the upstream, the executor does not say it was not (X521), nor answers 1001, which says the call was not sent (X572).
      if (!res.headersSent) refuse(res, 500, null, sentOn.has(res) ? CODES.noAnswer : CODES.notRecorded,`${e?.unscrubbed ? UNSCRUBBED : e?.withheld ? MESSAGE_WITHHELD : 'The executor met something it did not expect.'} ${sentOn.has(res) ? SENT_NOT_KNOWN : 'The message did not reach the upstream.'}`);
      else res.destroy();
    }
  }

  // --- the executor's own addresses, for the administrator ---

  /** How many POST /provared/hello are being signed for, in all and for the callers at each address. */
  let hellos = 0;
  const hellosBy = new Map();
  /** What signs a challenge: identity.mjs's, or a test's in its place. */
  const signHello = more.identify ?? identify;
  const isAdmin = (secret) => {
    const given = Buffer.from(secretHash(secret));
    return admin !== null && given.length === admin.length && timingSafeEqual(given, admin);
  };
  /** An answer of one of the executor's own addresses: JSON, in the gateway's form. Nothing of the upstream's is in it; it passes through the scrub all the same. */
  const adminJson = (res, status, value, extra = {}) => json(res, status, scrub(JSON.stringify(value), ADMINISTRATOR), extra);
  const adminRefuse = (res, status, code, message, extra = {}) => adminJson(res, status, { taken: false, code, message }, extra);

  /**
   * GET /provared/status, POST /provared/seal and POST /provared/acknowledge,
   * as the gateway's: for the administrator alone, by a secret of the
   * administrator's own, which no agent holds. Without an administrator's
   * secret in the settings they answer nothing. A request that names an
   * Origin (a web page's) is refused whatever "allowedOrigins" says.
   */
  async function adminAddress(req, res, path) {
    if (req.headers.origin !== undefined) {
      log({ event: 'refused', code: 'origin-refused', address: path });
      return adminRefuse(res, 403, 'origin-refused', 'The executor\'s own addresses take no request from a web page (a request that names an Origin).', { connection: 'close' });
    }
    if (admin === null) return adminRefuse(res, 404, 'not-found', 'This executor has no administrator\'s secret ("admin"), so its own addresses answer nothing.');
    // Before a command sends the secret it asks the executor to show that it is the executor (identity.mjs). No secret is needed, and none should be sent.
    if (req.method === 'POST' && path === `${ADMIN_PATH}/hello`) {
      // Anyone may ask, so little is read, for a short time: a challenge is some 60 bytes of JSON.
      let asked;
      try {
        asked = JSON.parse((await readBody(req, HELLO_BODY_LIMIT, HELLO_WAIT_MS))?.toString('utf8') ?? '');
      } catch {
        asked = null;
      }
      if (!isObject(asked) || typeof asked.challenge !== 'string' || !CHALLENGE.test(asked.challenge)) return adminRefuse(res, 400, 'bad-request', 'Send a challenge of 32 random bytes in base64url: {"challenge": "<43 characters>"}.', { connection: 'close' });
      // Only a question that has arrived whole takes a place, and keeps it for the two signatures alone: the places bound
      // the signing, and a caller who sends a body slowly, or never ends it, holds none. Callers at one address share part of them.
      const caller = plainAddress(req.socket.remoteAddress);
      const theirs = hellosBy.get(caller) ?? 0;
      if (hellos >= HELLO_AT_ONCE || theirs >= HELLO_PER_CALLER) return adminRefuse(res, 503, 'busy', `The executor is answering ${hellos >= HELLO_AT_ONCE ? `${HELLO_AT_ONCE} such questions, the most it takes at once` : `${HELLO_PER_CALLER} such questions from this address, the most it takes from one address at once`}. Ask again.`, { connection: 'close' });
      hellos += 1;
      hellosBy.set(caller, theirs + 1);
      try {
        const address = plainAddress(req.socket.localAddress);
        const port = req.socket.localPort;
        return adminJson(res, 200, { executor: 'provared-mcp-executor', address, port, signatures: await signHello(shared.executorKeys.privateKeys, asked.challenge, address, port) });
      } finally {
        hellos -= 1;
        const left = hellosBy.get(caller) - 1;
        if (left > 0) hellosBy.set(caller, left);
        else hellosBy.delete(caller);
      }
    }
    const secret = bearer(req);
    if (!secret || !isAdmin(secret)) {
      log({ event: 'not-signed-in', address: path });
      return adminRefuse(res, 401, 'not-signed-in', 'The executor\'s own addresses need the administrator\'s secret, in one header: Authorization: Bearer <secret>.', { 'www-authenticate': 'Bearer' });
    }
    if (stopping) return adminRefuse(res, 503, 'stopping', 'The executor is stopping and takes no request.', { connection: 'close' });
    if (req.method === 'GET' && path === `${ADMIN_PATH}/status`) return adminJson(res, 200, await report());
    const posted = req.method === 'POST' && [`${ADMIN_PATH}/seal`, `${ADMIN_PATH}/acknowledge`].includes(path);
    if (!posted) return adminRefuse(res, 404, 'not-found', 'The executor\'s own addresses are GET /provared/status, POST /provared/seal, POST /provared/acknowledge and POST /provared/hello.');
    let body;
    try {
      // Read up to the limit of these addresses and no further.
      body = await readBody(req, ADMIN_BODY_LIMIT);
    } catch (e) {
      return adminRefuse(res, e.code === 'BODY_TIMEOUT' ? 408 : 400, 'bad-request', 'The body did not arrive whole.', { connection: 'close' });
    }
    if (body === null) return adminRefuse(res, 413, 'too-large', `A body sent to the executor's own addresses may be ${ADMIN_BODY_LIMIT} bytes at most.`, { connection: 'close' });
    let asked;
    try {
      asked = JSON.parse(body.toString('utf8'));
    } catch {
      asked = null;
    }
    const name = isObject(asked) ? asked.agent : undefined;
    if (path === `${ADMIN_PATH}/seal`) {
      if (typeof name !== 'string' || !agents.has(name)) return adminRefuse(res, 400, 'bad-request', 'Name the agent whose book to seal: {"agent": "<name>"}.');
      try {
        return adminJson(res, 200, await seal(name));
      } catch (e) {
        return adminRefuse(res, 409, 'not-sealed', e.message);
      }
    }
    if (typeof name !== 'string' || !agents.has(name)) return adminRefuse(res, 400, 'bad-request', 'Name the agent whose calls to acknowledge: {"agent": "<name>"}.');
    try {
      return adminJson(res, 200, await acknowledge(name, { setAside: asked.setAside }));
    } catch (e) {
      return adminRefuse(res, 409, 'not-acknowledged', e.message);
    }
  }

  /** Seal an agent's book now, with the recorder's keys: {agent, entry, fingerprint}, with "stamped" or "stampProblem" where a time-stamp was asked for. */
  async function seal(name) {
    const agent = agents.get(name);
    if (!agent) throw new Error(`The executor has no agent named "${name}".`);
    const { entry, fingerprint, stamped, stampedBy, stampProblem } = await agent.seal();
    return { agent: name, entry, fingerprint, ...(stamped !== undefined ? { stamped } : {}), ...(stampedBy ? { stampedBy } : {}), ...(stampProblem ? { stampProblem } : {}) };
  }

  /** The administrator acknowledges an agent's calls sent under a permission no longer in force, and may set some aside (openAgent's "acknowledge"): {agent, written, setAside, remaining}. */
  async function acknowledge(name, o = {}) {
    const agent = agents.get(name);
    if (!agent) throw new Error(`The executor has no agent named "${name}".`);
    return { agent: name, ...(await agent.acknowledge(o)) };
  }

  /** What the executor says about itself: the recorder, and for each agent its book, its last seal, whether the book passes its check and the calls waiting to be acknowledged. */
  async function report() {
    const out = {};
    for (const [name, agent] of agents) out[name] = await agent.report();
    return { executor: 'provared-mcp-executor', from: 'running', recorder: describeRecorder(settings, shared.sealer), agents: out };
  }

  const timer = settings.recorder?.sealEvery ? sealTimer([...agents.values()], settings.recorder.sealEvery) : null;

  async function take(req, res) {
    const path = (req.url ?? '').split('?')[0];
    if (path === ADMIN_PATH || path.startsWith(`${ADMIN_PATH}/`)) return adminAddress(req, res, path);
    if (door?.owns(path)) {
      if (stopping) return refuse(res, 503, null, CODES.notRecorded, 'The executor is stopping and takes no request.', { connection: 'close' });
      return door.take(req, res, path);
    }
    if (path !== settings.path) return refuse(res, 404, null, CODES.invalidRequest, `The MCP endpoint is ${settings.path}.`);
    // A browser page's request names its Origin; none may call unless the settings name it (the transport's rule against DNS rebinding).
    const origin = req.headers.origin;
    if (origin !== undefined && !settings.allowedOrigins.includes(origin)) {
      log({ event: 'refused', code: 'origin-refused' });
      return refuse(res, 403, null, CODES.invalidRequest, 'The executor takes no request from a web page (an Origin it does not allow).', { connection: 'close' });
    }
    // Who is calling: the agent's own secret, in the one Authorization header. The secret itself is never logged.
    const secret = bearer(req);
    const who = secret ? signedIn(secret) : null;
    const agent = who?.agent ?? null;
    if (!agent) {
      log({ event: 'not-signed-in' });
      // With OAuth, the challenge names the resource's metadata, where a client learns how to sign in (RFC 9728).
      if (door) return refuse(res, 401, null, CODES.invalidRequest, `Sign in to the executor: with your own secret, or through OAuth (the resource's metadata is at ${door.resourceMetadataUrl}). One header: Authorization: Bearer <secret or token>.`, { 'www-authenticate': door.challenge(secret !== null) });
      return refuse(res, 401, null, CODES.invalidRequest, 'Sign in to the executor with your own secret, in one header: Authorization: Bearer <secret>.', { 'www-authenticate': 'Bearer' });
    }
    if (stopping) return refuse(res, 503, null, CODES.notRecorded, 'The executor is stopping and takes no request.', { connection: 'close' });
    if (req.headers.upgrade !== undefined || req.method === 'CONNECT') return refuse(res, 400, null, CODES.invalidRequest, 'The executor takes no upgrade and no tunnel.');
    if (!['POST', 'GET', 'DELETE'].includes(req.method)) return refuse(res, 405, null, CODES.invalidRequest, 'The MCP endpoint takes POST (a message), GET (the stream of server messages) and DELETE (the end of a session).', { allow: 'POST, GET, DELETE' });
    // A session belongs to the agent that opened it.
    const sessionIds = req.headersDistinct['mcp-session-id'] ?? [];
    if (sessionIds.length > 1 || (sessionIds.length === 1 && !SESSION_ID.test(sessionIds[0]))) return refuse(res, 400, null, CODES.invalidRequest, 'The Mcp-Session-Id header must be given once, as 1 to 512 visible ASCII characters.');
    // A local program's session is also held to the connection made through OAuth it was begun under (X234).
    const session = local && sessionIds.length === 1 ? local.owned(sessionIds[0], agent.name, who.token?.connection ?? null) : null;
    if (sessionIds.length === 1 && (local ? !session : !upstreamSession(sessionIds[0], agent, who.token?.connection ?? null))) {
      agent.log({ event: 'refused', code: 'session-not-found' });
      return refuse(res, 404, null, CODES.invalidRequest, 'The session is not known to the executor, or is not this agent\'s. Begin a new one.');
    }
    if (agent.open >= MAX_OPEN) {
      agent.log({ event: 'refused', code: 'too-many-open', open: agent.open });
      return refuse(res, 503, null, CODES.notRecorded, `This agent already has ${MAX_OPEN} requests in flight, the most it may have. Try again when one has ended.`, { connection: 'close' });
    }
    agent.open += 1;
    // The bytes of this request's body, counted for the agent until the request has been answered (waitingBytes).
    const held = { agent, bytes: 0 };
    const ctx = { req, res, agent, token: who.token, upstream: null, streaming: false, finalEvent: null, session, entered: null, held };
    // What waits for the agent's connection counts in its budget until the connection has taken it, or has gone.
    res.on('drain', () => holdAnswer(ctx));
    res.once('finish', () => holdAnswer(ctx));
    res.once('close', () => holdAnswer(ctx, 0));
    // A message in hand keeps its session from being taken for idle; an open stream of the program's own messages does not (X235).
    if (session && req.method !== 'GET') enter(ctx, session);
    try {
      await one(ctx, sessionIds[0]);
    } finally {
      agent.open -= 1;
      agent.held -= held.bytes;
      // The answer as written, where the agent has not yet taken it all.
      holdAnswer(ctx);
      if (ctx.entered) local.leave(ctx.entered);
    }
  }

  // --- a local program: one for each session (local.mjs; DESIGN.md, section 10.1) ---

  /** The request in hand is this session's, until it has been answered. */
  const enter = (ctx, session) => {
    ctx.session = session;
    ctx.entered = session;
    local.enter(session);
  };

  /** The answer to a request other than a tool call, from a session's program ("got" is what local.ask gave), under the agent's id; the answer to a tools/list filtered as on stdio. */
  function answerLocal(ctx, clientId, got, { list = false, pinned = null, extra = {} } = {}) {
    const { res, agent } = ctx;
    if (got.failed === 'gone') return;
    if (got.failed === 'not-reading') return refuse(res, 503, clientId, CODES.noAnswer, 'The tool server is not reading what it is sent, so this request was not sent and the session was ended. Begin a new one.');
    if (got.failed) return refuse(res, got.failed === 'timeout' ? 504 : 502, clientId, CODES.noAnswer, got.failed === 'timeout' ? `The tool server gave no answer within ${settings.timeout} ms.` : 'The tool server ended before it answered.');
    // With "pins" ("pinned", the request's method): the answer to initialize or server/discover without instructions, or a title and description of the server, that are not approved, or a list of prompts, resources or resource templates without what is not approved, as on stdio (X590, X592, X610). One that cannot be read is not handed on; the program's own error goes on.
    if (pinned) {
      const filtered = got.message && !got.unreadable ? pinnedAnswer(got.text, got.message, clientId, pinned, pins, agent) : null;
      for (const line of filtered?.events ?? []) agent.log(line);
      if (!filtered && !(got.message && !got.unreadable && Object.hasOwn(got.message, 'error'))) {
        agent.log({ event: 'pinned-answer-not-read', method: pinned });
        return json(res, 200, responseText(clientId, { error: { code: CODES.internal, message: PINNED_NOT_READ } }), extra);
      }
      if (filtered) {
        let clean;
        try {
          clean = oneLine(scrub(filtered.text, ctx.agent));
        } catch {
          return refuse(res, 502, clientId, CODES.noAnswer, `${UNSCRUBBED} ${SENT_NOT_KNOWN}`);
        }
        return json(res, 200, clean, extra);
      }
    }
    // An answer the program wrote that could not be read strictly: nothing of it goes on, and the agent is given the executor's own error (X566). local.mjs has logged it.
    if (got.unreadable) {
      if (list && (settings.hideUnlisted || pins !== null)) {
        agent.log({ event: 'tools-list-not-read' });
        return json(res, 200, listNotRead(clientId), extra);
      }
      return json(res, 200, responseText(clientId, { error: { code: CODES.internal, message: NOT_ITS_ANSWER } }), extra);
    }
    if (list && got.message) learnAnnotations(got.message);
    // Where tools are to be hidden: those with no rule (hideUnlisted), or, with "pins", the ruled tools that changed (X542).
    const filtering = list && (settings.hideUnlisted || pins !== null);
    const filtered = filtering && got.message ? filteredList(got.text, got.message, clientId, settings, pins, agent) : null;
    if (filtered?.hidden) agent.log({ event: 'tools-hidden', hidden: filtered.hidden });
    // A list of tools that is to be filtered and cannot be read is not handed on: the agent is answered with an error under its id (X250). The program's own error goes on as it is.
    if (filtering && !filtered && !(got.message && Object.hasOwn(got.message, 'error'))) {
      agent.log({ event: 'tools-list-not-read' });
      return json(res, 200, listNotRead(clientId), extra);
    }
    // Written again and read back (X567): where it does not read back as what was read, the executor's own error in its place.
    const written = filtered ? filtered.text : got.message ? writtenChecked({ text: got.text, message: got.message }, clientId) : null;
    if (written === null) {
      agent.log({ event: 'server-answer-dropped', reason: 'read-differently', matched: list ? 'list' : 'request' });
      return json(res, 200, list && filtering ? listNotRead(clientId) : responseText(clientId, { error: { code: CODES.internal, message: NOT_ITS_ANSWER } }), extra);
    }
    let clean;
    try {
      clean = oneLine(scrub(written, ctx.agent));
    } catch {
      return refuse(res, 502, clientId, CODES.noAnswer, `${UNSCRUBBED} ${SENT_NOT_KNOWN}`);
    }
    json(res, 200, clean, extra);
  }

  /** The link the shared call handling uses for a session's program: one line each way, as on stdio. */
  const localLink = (ctx, session) => ({
    newServerId,
    key: (id) => local.key(session, id),
    answer: (text) => json(ctx.res, 200, oneLine(scrub(text, ctx.agent))),
    unavailable: () => (stopping ? 'The executor is stopping, so this call was not sent.' : session.gone || session.ended ? 'The tool server has ended.' : null),
    send: (call, forwarded) => {
      ctx.exchange = true;
      sentOn.add(ctx.res);
      return local.write(session, JSON.stringify(forwarded));
    },
    // On the executor's timeout the program is told, as on stdio; an answer that comes later names nothing in flight, and is dropped.
    cancel: (call, reason) => local.write(session, JSON.stringify({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId: call.serverId, reason } })),
    forward: (id, serverId, text) => {
      ctx.exchange = true;
      sentOn.add(ctx.res);
      ctx.forwarded = local.ask(session, spliceId(text, serverId) ?? text, serverId, id).then((got) => answerLocal(ctx, id, got));
    },
    track: (call) => local.track(session, call),
    untrack: (call) => local.untrack(session, call),
    // With "pins": a page of the program's tools/list, asked under an id of the executor's own and answered to no agent (X582).
    listKey: `local\n${session.id}`,
    stopping: () => stopping,
    askList: async (params, message, ms = settings.timeout) => {
      const serverId = newServerId();
      const got = await local.ask(session, JSON.stringify({ jsonrpc: '2.0', id: serverId, method: 'tools/list', params }), serverId, undefined, { timeout: ms });
      if (got.failed) return { failed: got.failed === 'timeout' ? `the tool server gave no answer within ${ms} ms` : got.failed === 'not-reading' ? 'the tool server is not reading what it is sent' : 'the tool server has ended' };
      if (got.unreadable || !got.message) return { failed: 'the tool server\'s answer to tools/list could not be read' };
      return { text: got.text, message: got.message };
    },
  });

  /** The stream of a session's program's own messages (its requests and notifications), for a GET: {end, cancel}, as "exchange" gives. One stream for a session: a later one takes the place of the earlier (X233). */
  function localStream(ctx, session) {
    const { res, agent } = ctx;
    let done;
    const end = new Promise((d) => {
      done = d;
    });
    session.closeStream?.();
    const write = (text) => {
      if (res.destroyed || res.writableEnded) return false;
      if (res.writableLength > BACKLOG_LIMIT) {
        agent.log({ event: 'agent-not-reading', kind: 'stream', held: res.writableLength });
        res.destroy();
        return false;
      }
      // Where the scrub cannot be done, the stream ends, and nothing of the message goes (X521).
      let clean;
      try {
        clean = scrubEvents(sseEvent([], oneLine(text)), ctx.agent);
      } catch {
        res.end();
        return false;
      }
      res.write(clean);
      return true;
    };
    const close = () => {
      if (session.toStream === write) {
        session.toStream = null;
        session.closeStream = null;
      }
      if (!res.writableEnded && !res.destroyed) res.end();
      done();
    };
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store' });
    res.flushHeaders?.();
    session.toStream = write;
    session.closeStream = close;
    res.on('close', close);
    return { end, cancel: close };
  }

  /**
   * One message for a local program, other than a tool call under a session
   * (which "one" handles with the session's link). An "initialize" without
   * a session begins one, and starts its program; every other message needs
   * its session. A request is answered with one JSON body; a notification
   * or a response with 202 (X232, X233).
   */
  async function localPost(ctx, read) {
    const { res, agent } = ctx;
    const m = read.message;
    const clientId = read.kind === 'request' ? m.id : null;
    if (read.kind === 'request' && m.method === 'initialize') {
      if (ctx.session) return refuse(res, 400, clientId, CODES.invalidRequest, 'A session is begun by an "initialize" sent without an Mcp-Session-Id; this one names a session.');
      // Where the agent has its most programs, this waits for room (X243).
      const begun = await local.begin(agent.name, ctx.token?.connection ?? null);
      // The stop began while this request's body was read, or while it waited for room: no program is started after it (X246).
      if (begun.refused === 'stopping') return refuse(res, 503, clientId, CODES.notRecorded, 'The executor is stopping and takes no request.', { connection: 'close' });
      if (begun.refused === 'too-many') {
        agent.log({ event: 'refused', code: 'too-many-sessions', sessions: settings.sessions.max });
        return refuse(res, 503, clientId, CODES.notRecorded, `This agent already has ${settings.sessions.max} programs running, the most it may have at once (sessions.max), and room could not be made: each of its sessions has a request in flight, or a program that was ended has not gone yet. Try again when one has ended.`, { connection: 'close' });
      }
      if (begun.refused) return refuse(res, 502, clientId, CODES.noAnswer, 'The tool server could not be started, so no session was begun.');
      const session = begun.session;
      enter(ctx, session);
      // The agent went away while room was made: there is no one to give the session to.
      if (res.destroyed) return local.end(session, 'not-begun');
      // A session begun under a connection made through OAuth ends with that connection.
      if (ctx.token) session.release = door.watch(ctx.token.connection, () => local.end(session, 'connection-ended'));
      const serverId = newServerId();
      // "initialize" is never cancelled; where it is not answered in time the program is ended.
      const asked = local.ask(session, spliceId(read.text, serverId) ?? JSON.stringify({ ...m, id: serverId }), serverId, clientId, { cancel: false });
      res.on('close', () => {
        if (!res.writableFinished) local.forget(session, serverId);
      });
      const got = await asked;
      // No session without the program's own result to "initialize": the program is ended, and the agent is told why.
      const begunWell = !got.failed && got.message !== null && Object.hasOwn(got.message, 'result');
      if (!begunWell) local.end(session, 'not-begun');
      // The version the program answered with is one the session's later requests may name in MCP-Protocol-Version (X247).
      else if (isObject(got.message.result) && typeof got.message.result.protocolVersion === 'string') session.version = got.message.result.protocolVersion;
      if (got.failed === 'timeout') return refuse(res, 504, clientId, CODES.noAnswer, `The tool server gave no answer to "initialize" within ${settings.timeout} ms, so no session was begun.`);
      if (got.failed === 'ended') return refuse(res, 502, clientId, CODES.noAnswer, 'The tool server ended before it answered "initialize", so no session was begun.');
      return answerLocal(ctx, clientId, got, { pinned: pinnedMethod(m.method, pins) ? m.method : null, extra: begunWell ? { 'mcp-session-id': session.id } : {} });
    }
    const session = ctx.session;
    if (!session) {
      agent.log({ event: 'refused', code: 'no-session' });
      return refuse(res, 400, clientId, CODES.invalidRequest, 'In front of a local program the executor serves sessions: begin one with "initialize", and send the Mcp-Session-Id it answers with on every message after.');
    }
    const accepted = () => {
      res.writeHead(202);
      res.end();
    };
    if (read.kind === 'request') {
      // With "pins": a prompts/get or a resources/read for what is not approved as last listed to the agent is not sent (X595).
      // Written to the book as a denial first, then answered (X601).
      const refused = pinnedRefusal(m, pins, agent);
      if (refused) return json(res, 200, await core.denyPinned(agent, m, refused));
      const serverId = newServerId();
      const asked = local.ask(session, spliceId(read.text, serverId) ?? JSON.stringify({ ...m, id: serverId }), serverId, clientId);
      res.on('close', () => {
        if (!res.writableFinished) local.forget(session, serverId);
      });
      return answerLocal(ctx, clientId, await asked, { list: m.method === 'tools/list', pinned: pinnedMethod(m.method, pins) ? m.method : null });
    }
    // A message that could not be given to the program is not answered 202: "If the server cannot accept the input, it MUST return an HTTP error status code" (X247).
    const notWritten = () => (session.ended === 'not-reading'
      ? refuse(res, 503, null, CODES.noAnswer, 'The tool server is not reading what it is sent, so this message was not sent and the session was ended. Begin a new one.')
      : refuse(res, 502, null, CODES.noAnswer, 'The tool server has ended, so this message was not sent.'));
    if (read.kind === 'notification') {
      // A request's method sent without an id would reach the program unchecked; only the protocol's own notifications pass.
      if (!m.method.startsWith('notifications/')) return notANotification(ctx, m);
      if (m.method === 'notifications/cancelled' && isId(m.params?.requestId)) {
        // The program knows a request by the executor's id for it, as on stdio.
        const call = agent.calls.get(local.key(session, m.params.requestId));
        if (call && !call.cancelled) {
          call.cancelled = true;
          if (call.state === 'sent' && call.settle) {
            local.write(session, JSON.stringify({ ...m, params: { ...m.params, requestId: call.serverId } }));
            call.settle({ kind: 'error', text: 'The agent cancelled this call while it was with the tool server, so its outcome is not known.', code: CODES.noAnswer });
          }
          return accepted();
        }
        const other = local.serverIdOf(session, m.params.requestId);
        if (other !== undefined) return local.write(session, JSON.stringify({ ...m, params: { ...m.params, requestId: other } })) ? accepted() : notWritten();
      }
    }
    // A notification, or the agent's response to a request of the program's own: as it is.
    return local.write(session, read.text) ? accepted() : notWritten();
  }

  /** A request's method sent without an id: it is not sent on, since it would reach the tool server unchecked, and it is refused with 400, since it was not accepted (X247). */
  function notANotification(ctx, m) {
    ctx.agent.log({ event: 'notification-dropped', method: m.method.slice(0, 80) });
    return refuse(ctx.res, 400, null, CODES.invalidRequest, 'A message with no id is a notification, and only the protocol\'s own notifications (notifications/...) are sent on. This one names a request\'s method, so it was not sent: give it an id.');
  }

  async function one(ctx, sessionId) {
    const { req, res, agent } = ctx;
    ctx.sessionId = sessionId;
    // In front of a local program no one else reads the header, so the executor answers for it: "If the server receives a request with an invalid or unsupported MCP-Protocol-Version, it MUST respond with 400 Bad Request." A request that names no version is taken, as the specification allows (X247).
    const versions = local ? req.headersDistinct['mcp-protocol-version'] ?? [] : [];
    const otherVersion = versions.length === 1 && !LOCAL_VERSIONS.includes(versions[0]) && versions[0] !== ctx.session?.version;
    const refuseVersion = () => {
      // The log names the version only where it is written as a revision is, and says whether a session id came with the request; nothing else of the request (X287).
      agent.log({ event: 'refused', code: 'protocol-version', version: REVISION.test(versions[0]) ? versions[0] : 'other', session: sessionId !== undefined });
      return refuse(res, 400, null, CODES.invalidRequest, `The MCP-Protocol-Version header names a version the executor does not serve in front of a local program. It serves ${LOCAL_VERSIONS.join(', ')}, and the version a session's program answered "initialize" with. An "initialize" sent without an Mcp-Session-Id is taken under any version: the program's answer settles it.`);
    };
    // A POST with no session id may be the "initialize" that begins a session, which is not held to this header: so for such a POST the check waits until its message has been read (below). Every other request is checked here, as before (X287).
    const versionWaits = otherVersion && req.method === 'POST' && sessionId === undefined;
    if (otherVersion && !versionWaits) return refuseVersion();
    if (req.method !== 'POST') {
      // The GET stream of server messages, or the DELETE that ends a session: no message, so no mirrored metadata to check; the same few headers go on.
      const h = headersFor(req, null, undefined, agent);
      if (h.problem) return refuse(res, 400, null, HEADER_MISMATCH, h.problem);
      // In front of an upstream, with more than one agent: a stream of the upstream's messages tied to no session is tied to no agent either, since to the upstream every agent is one caller. What comes on it (its own requests, list changes) could be another agent's, so it is not opened; 405 is the specification's way of saying that no stream is offered (X450).
      if (!local && req.method === 'GET' && sessionId === undefined && agents.size > 1) {
        agent.log({ event: 'refused', code: 'stream-not-tied' });
        return refuse(res, 405, null, CODES.invalidRequest, 'In front of this upstream, with more than one agent, a stream of the server\'s messages is opened only under a session (Mcp-Session-Id): without one, what comes on it is no one agent\'s.', { allow: 'POST, DELETE' });
      }
      if (h.dropped.length) agent.log({ event: 'headers-dropped', headers: h.dropped });
      if (local) {
        // A local program: the stream is of its session's own messages, and a DELETE ends the session and, with it, its program (X233, X234).
        if (!ctx.session) return refuse(res, 400, null, CODES.invalidRequest, 'Name the session: the Mcp-Session-Id that the answer to "initialize" gave.');
        if (req.method === 'DELETE') {
          local.end(ctx.session, 'ended-by-agent');
          res.writeHead(204);
          return res.end();
        }
      }
      const ex = local ? localStream(ctx, ctx.session) : exchange(ctx, { method: req.method, headers: h.headers, kind: req.method === 'GET' ? 'stream' : 'other' });
      res.on('close', () => ex.cancel());
      // A token is checked when its request arrives, and a stream has no end of its own. So a stream opened with an access token is ended when that token stops standing, for whatever reason: it expires, its connection ends, or later tokens push it out; it then no longer holds one of the agent's places (X229). A call already taken is not cut: it ends within the timeout, with its receipt.
      let release = null;
      let expiry = null;
      if (req.method === 'GET' && ctx.token) {
        const endStream = (why) => {
          agent.log({ event: 'stream-ended', why });
          ex.cancel();
          if (!res.headersSent) refuse(res, 401, null, CODES.invalidRequest, 'The access token this stream was opened with has ended. Sign in again.', { 'www-authenticate': door.challenge(true) });
          else if (!res.writableEnded && !res.destroyed) res.end();
        };
        release = door.hold(ctx.token, endStream);
        expiry = setTimeout(() => endStream('token-expired'), Math.max(0, ctx.token.expires - now()));
        expiry.unref();
      }
      try {
        await ex.end;
      } finally {
        release?.();
        if (expiry) clearTimeout(expiry);
      }
      if (req.method === 'DELETE' && sessionId && res.statusCode < 300) forgetSession(sessionId, agent);
      return;
    }
    const type = String(req.headers['content-type'] ?? '').toLowerCase();
    if (!/^application\/json\s*(;|$)/.test(type)) return refuse(res, 415, null, CODES.invalidRequest, 'A message is sent as application/json.');
    let body;
    try {
      body = await readBody(req, settings.bodyLimit, settings.timeout, ctx.held);
    } catch (e) {
      if (e.code === 'BODY_TIMEOUT') {
        agent.log({ event: 'refused', code: 'body-timeout' });
        refuse(res, 408, null, CODES.invalidRequest, `The body did not arrive whole within ${settings.timeout} ms.`, { connection: 'close' });
        return req.destroy();
      }
      if (e.code === 'BODY_CLOSED') return;
      return refuse(res, 400, null, CODES.invalidRequest, 'The body could not be read.');
    }
    if (body === TOO_MUCH_HELD) {
      agent.log({ event: 'refused', code: 'too-much-held', held: agent.held });
      return refuse(res, 503, null, CODES.notRecorded, `This agent's requests in flight already hold ${settings.waitingBytes} bytes of bodies, or would with this one, the most they may (waitingBytes). Try again when one has been answered.`, { connection: 'close' });
    }
    if (body === null) {
      agent.log({ event: 'refused', code: 'body-too-large' });
      return refuse(res, 413, null, CODES.invalidRequest, `The body is larger than ${settings.bodyLimit} bytes, the most the executor takes.`, { connection: 'close' });
    }
    // One message, read strictly: a batch, a repeated name or a shape that is not a message goes no further.
    // "let": a request that only passes through lets go of its message, read and as bytes, once it has been sent on (below).
    let read = await readInTurn(agent, body);
    if (read.refused) {
      agent.log({ event: 'client-message-refused', code: read.refused.logCode ?? read.refused.code });
      return refuse(res, 400, read.id, read.refused.code, read.refused.message);
    }
    let m = read.message;
    // The check of MCP-Protocol-Version that waited for the message: an "initialize" with no session id is taken whatever version the header names, since the version is agreed inside "initialize" and the program's answer becomes the session's; any other message is refused as it would have been above (X287).
    if (versionWaits && !(read.kind === 'request' && m.method === 'initialize')) return refuseVersion();
    const h = headersFor(req, m, read.text, agent);
    if (h.problem) {
      agent.log({ event: 'refused', code: 'header-mismatch' });
      return refuse(res, 400, read.kind === 'request' ? m.id : null, HEADER_MISMATCH, h.problem);
    }
    if (h.dropped.length) agent.log({ event: 'headers-dropped', headers: h.dropped });
    // A legacy session (2025-11-25: a session id, or a protocol version before 2026-07-28) cancels by notification, not by closing the stream (X111).
    const version = h.headers['mcp-protocol-version'];
    const legacy = sessionId !== undefined || (typeof version === 'string' && version < '2026-07-28');
    // A local program: every message but a session's tool call is carried by localPost; the call goes on below, through the same check, with the session's link.
    if (local && !(ctx.session && read.kind === 'request' && m.method === 'tools/call')) return localPost(ctx, read);

    // In front of an upstream: tasks are refused unless the settings allow them, and then kept to the agent whose call made each.
    if (!local) {
      const refusal = read.kind === 'request' ? taskRefusal(m, agent) : (othersTask(m, agent) ? { rpc: CODES.invalidParams, message: 'The message names a task that is not this agent\'s.' } : null);
      if (refusal) {
        agent.log({ event: 'refused', code: settings.allowTasks ? 'task-not-this-agents' : 'tasks-refused', method: typeof m.method === 'string' ? m.method.slice(0, 80) : null });
        // A request is answered 200, as the executor's other refusals of a message it has read, so that the agent's MCP library reads the error as the response (X112); a notification or a response, which has no response, 400.
        return refuse(res, read.kind === 'request' ? 200 : 400, read.kind === 'request' ? m.id : null, refusal.rpc, refusal.message);
      }
    }
    // A request that asks for a task (allowTasks): the task its answer names is this agent's.
    const asksTask = !local && read.kind === 'request' && isObject(m.params) && Object.hasOwn(m.params, 'task');

    if (read.kind === 'request') {
      if (m.method === 'tools/call') {
        const link = ctx.session ? localLink(ctx, ctx.session) : {
          newServerId,
          key: (id) => callKey(sessionId, id),
          answer: (text) => {
            // Where the scrub cannot be done, the agent is given the executor's own error under its id, and nothing of the answer (X521).
            const unscrubbed = () => responseText(m.id, { error: { code: CODES.noAnswer, message: `${UNSCRUBBED} The call had been sent to the upstream, so its outcome is not known.` } });
            if (ctx.streaming) {
              if (res.writableEnded || res.destroyed) return;
              let clean;
              try {
                clean = scrubEvents(eventWith(ctx.finalEvent ?? '', text), ctx.agent);
              } catch {
                clean = sseEvent([], unscrubbed());
              }
              res.end(clean);
              return;
            }
            let clean;
            try {
              clean = oneLine(scrub(text, ctx.agent));
            } catch {
              // 200, as for the executor's other errors to a call, so that the agent's MCP library reads it as the response (X112).
              return json(res, 200, unscrubbed());
            }
            json(res, ctx.answerStatus ?? 200, clean);
          },
          unavailable: () => (stopping ? 'The executor is stopping, so this call was not sent.' : null),
          send: (call, forwarded) => {
            const ex = exchange(ctx, { method: 'POST', headers: h.headers, body: sentText(forwarded, JSON.stringify(forwarded), call.serverId, agent), kind: 'call', serverId: call.serverId, onOutcome: (o) => {
              if (settings.allowTasks && o.kind === 'answer') learnTask(o.result, agent, asksTask);
              // Without allowTasks no task was asked for, nor declared: a call answered with a task all the same is one whose outcome is not known, since its result is with the upstream, where the executor does not reach it (X454).
              else if (o.kind === 'answer' && (flatHandle(o.result) || (isObject(o.result) && isObject(o.result.task)))) {
                agent.log({ event: 'upstream-made-task' });
                return call.settle?.({ kind: 'error', text: 'The tool server answered this call with a task, which the executor does not take (allowTasks is false), so the call\'s outcome is not known.', code: CODES.noAnswer });
              }
              call.settle?.(o);
            }, lookAgain: call.lookAgain ? async () => {
              // Through OAuth, the call's look at the pins once more after the wait for the token (X678): a call held back is settled as not sent, so that no stub is written.
              const refusal = await call.lookAgain();
              if (!refusal) return false;
              call.settle?.({ kind: 'not-sent', refusal });
              return true;
            } : null });
            ctx.exchange = ex;
            // Closing the stream to the upstream is the transport's cancellation: on the executor's timeout, the agent's closing of its stream, or its notification.
            call.cancelUpstream = ex.cancel;
            return true;
          },
          cancel: (call) => call.cancelUpstream?.(),
          forward: (id, serverId, text) => {
            const ex = exchange(ctx, { method: 'POST', headers: h.headers, body: sentText(m, text, serverId, agent), kind: 'request', clientId: id, serverId, task: asksTask });
            ctx.exchange = ex;
            ctx.forwarded = ex.end;
            // As a request that only passes through: its text, as sent, is all the exchange needs, and the message as read, which may cost many times its bytes, is let go while the upstream answers.
            read = null;
            m = null;
            body = null;
          },
          track: () => {},
          untrack: () => {},
          // With "pins": the upstream's list, on this call's session (X582).
          listKey: `upstream\n${sessionId ?? ''}`,
          stopping: () => stopping,
          askList: (params, call, ms) => askUpstreamList(agent, h.headers, call, params, ms),
        };
        // The call this request began, once handleCall has begun it (it does so before its first await); not one already in progress under the same id, which handleCall refuses.
        const key = link.key ? link.key(m.id) : idKey(m.id);
        const before = agent.calls.get(key);
        const handled = core.handleCall(agent, link, m.id, m, read.text);
        const begun = agent.calls.get(key);
        const call = begun && begun !== before ? begun : null;
        // The agent closing the response stream is its cancellation (2026-07-28): the stream to the upstream is closed, and the outcome is not known, as on stdio. On a legacy session it is not ("Disconnection SHOULD NOT be interpreted as the client cancelling its request"): a call that was sent runs on, bounded by the timeout, and its outcome is recorded; the agent is not there for the answer.
        res.on('close', () => {
          if (res.writableFinished || !call || call.cancelled) return;
          if (legacy && !stopping && call.state === 'sent') return agent.log({ event: 'agent-gone', legacy: true });
          call.cancelled = true;
          if (call.state === 'sent' && call.settle) {
            call.cancelUpstream?.();
            call.settle({ kind: 'error', text: stopping ? EXECUTOR_STOPPED : 'The agent closed the connection while this call was with the tool server, so its outcome is not known.', code: CODES.noAnswer });
          }
        });
        await handled;
        if (ctx.forwarded) await ctx.forwarded;
        // Withdrawn before it was sent: nothing to answer but that the connection ends.
        if (!res.writableEnded && !res.headersSent && !res.destroyed && !ctx.exchange) res.end();
        return;
      }
      // With "pins": a prompts/get or a resources/read for what is not approved as last listed to the agent is not sent (X595).
      // Written to the book as a denial first, then answered (X601).
      const refused = pinnedRefusal(m, pins, agent);
      if (refused) return json(res, 200, await core.denyPinned(agent, m, refused));
      // Through OAuth, a prompts/get or a resources/read is judged again once the agent's token is in hand, just before it goes out, and refused as above where its approval changed meanwhile (X678). The message is kept for that.
      const looked = upstreamOAuth && pins !== null && PINNED_REQUESTS.has(m.method) ? m : null;
      const lookAgain = looked ? async () => {
        await pins.upToDate(agent.log);
        const again = pinnedRefusal(looked, pins, agent);
        if (!again) return false;
        json(res, 200, await core.denyPinned(agent, looked, again));
        return true;
      } : null;
      // Every other request goes under an id of the executor's own, and its answer comes back under the agent's.
      const serverId = newServerId();
      const ex = exchange(ctx, { method: 'POST', headers: h.headers, body: sentText(m, read.text, serverId, agent), kind: 'request', clientId: m.id, serverId, lookAgain, list:m.method === 'tools/list' && (settings.hideUnlisted || pins !== null || !settings.allowTasks) ? 'tools' : (m.method === 'tasks/list' ? 'tasks' : (pinnedMethod(m.method, pins) ? { pinned: m.method } : ((m.method === 'initialize' || m.method === 'server/discover') && !settings.allowTasks ? 'capabilities' : null))), learn: m.method === 'tools/list', task: asksTask });
      // Its text, as sent, is all the exchange needs: the message as read, which may cost many times its bytes, is let go while the upstream answers.
      read = null;
      m = null;
      body = null;
      res.on('close', () => ex.cancel());
      await ex.end;
      return;
    }
    if (read.kind === 'notification') {
      // A request's method sent without an id would reach the upstream unchecked; only the protocol's own notifications pass.
      if (!m.method.startsWith('notifications/')) return notANotification(ctx, m);
      let text = read.text;
      if (m.method === 'notifications/cancelled' && isId(m.params?.requestId)) {
        // The call of this session under that id: a cancellation under another session, or none, names another call.
        const call = agent.calls.get(callKey(sessionId, m.params.requestId));
        if (call && !call.cancelled) {
          call.cancelled = true;
          const cancelled = () => {
            if (call.state !== 'sent' || !call.settle) return;
            call.cancelUpstream?.();
            call.settle({ kind: 'error', text: 'The agent cancelled this call while it was with the tool server, so its outcome is not known.', code: CODES.noAnswer });
          };
          if (legacy && call.state === 'sent') {
            // 2025-11-25: "To cancel, the client SHOULD explicitly send an MCP CancelledNotification." It goes on under the upstream's id for the call, with the upstream's answer (202) as the agent's; then the stream is closed.
            const ex = exchange(ctx, { method: 'POST', headers: h.headers, body: JSON.stringify({ ...m, params: { ...m.params, requestId: call.serverId } }), kind: 'other' });
            res.on('close', () => ex.cancel());
            await ex.end;
            cancelled();
            return;
          }
          // 2026-07-28: "closing the SSE response stream is itself the cancellation signal and no notifications/cancelled message is expected." The upstream knows the call by the executor's id; its stream is closed, and nothing more goes to it.
          cancelled();
          res.writeHead(202);
          return res.end();
        }
      }
      const ex = exchange(ctx, { method: 'POST', headers: h.headers, body: text, kind: 'other' });
      read = null;
      m = null;
      body = null;
      res.on('close', () => ex.cancel());
      await ex.end;
      return;
    }
    // The agent's response to a request of the upstream: relayed as it is, where it answers a request the executor handed on to this agent under this session, once; anything else could answer another agent's, to an upstream that tells no caller from another, and is not sent on (X451).
    const asked = callKey(sessionId, m.id);
    if (!agent.asks.has(asked)) {
      agent.log({ event: 'refused', code: 'response-not-asked' });
      return refuse(res, 400, null, CODES.invalidRequest, 'The message answers no request the upstream sent to this agent, or one already answered, so it was not sent on.');
    }
    agent.asks.delete(asked);
    const ex = exchange(ctx, { method: 'POST', headers: h.headers, body: read.text, kind: 'other' });
    read = null;
    m = null;
    body = null;
    res.on('close', () => ex.cancel());
    await ex.end;
  }

  let server = null;
  return {
    settings,
    /** The names of the agents. */
    agents: [...agents.keys()],
    /** One agent's stub writer and copy, for tests and tools: {writer, stopped, calls}. */
    agent: (name) => {
      const a = agents.get(name);
      return a ? { writer: a.writer, stopped: a.stopped, slip: { fingerprint: a.about.fingerprint }, calls: () => a.calls.size, open: () => a.open, held: () => ({ bodies: a.held, answers: a.answers }), sessions: () => (local ? local.count(name) : a.sessions.size) } : null;
    },
    /** In front of a local program: how many of its programs are running now, those of sessions just ended among them; null in front of an upstream HTTP server. */
    programs: () => (local ? local.programs() : null),
    executorKeys: shared.executorKeys.keys,
    /** The recorder that seals: its name, the fingerprint of its key set and the timer; null where the settings name none. */
    recorder: describeRecorder(settings, shared.sealer),
    handle,
    seal,
    acknowledge,
    report,
    /** Start listening as the settings say (or on "port", for tests). Gives {address, port}. The books are sealed on a timer from now, where the settings say so. */
    listen({ port = settings.listen.port, host = settings.listen.host } = {}) {
      if (server) throw new Error('The executor is already listening.');
      if (offline) throw new Error('The executor was opened to work on its files (offline), and does not listen.');
      // No request timeout of the server's own, which would cut a long GET stream; the headers have a minute, and the body's reading its own limit (readBody).
      server = http.createServer({ requestTimeout: 0, headersTimeout: 60000 }, handle);
      server.on('clientError', (e, socket) => {
        if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n');
      });
      return new Promise((done, failed) => {
        server.once('error', failed);
        server.listen(port, host, () => {
          const at = server.address();
          log({ event: 'listening', address: at.address, port: at.port, path: settings.path, ...(local ? { server: settings.server.resolved, credentials: program.credentialNames } : { upstream: settings.upstream.url, credential: credential !== null }), agents: [...agents.keys()] });
          // Through OAuth towards the upstream: the page where the owner connects each agent, and the agents not connected yet (step 2 of section 15).
          if (upstreamOAuth) {
            const connected = upstreamOAuth.connected();
            log({ event: 'upstream-oauth', page: upstreamOAuth.page, connected, notConnected: [...agents.keys()].filter((n) => !connected.includes(n)) });
          }
          // The timer starts only once the executor is listening: a start that cannot listen seals nothing.
          timer?.start();
          done({ address: at.address, port: at.port });
        });
      });
    },
    /**
     * Stop: no new request is taken; every call that is with the upstream is
     * settled as the executor's stop (EXECUTOR_STOPPED), its receipt written
     * and the agent answered; a call waiting its turn is not sent and is
     * answered so; then the connections are closed and every agent's writer
     * finishes what it has. The answers are waited for up to STOP_WAIT ms.
     *
     * Gives {endsNotWritten}: the connections made through OAuth that were
     * ended while the executor ran and whose end could not be written to
     * the state file, even now ({agent, client, why} each; none in the usual
     * case). The file still holds them, so a start from it would bring them
     * back: whoever stops the executor must be told (the command "http" says
     * so and ends with code 1; DESIGN.md, X210). And, only where the
     * settings name upstream.oauth, {tokensNotWritten}: whether tokens renewed while it ran
     * are still not in the tokens file (X478); the command then ends with 1.
     */
    async close() {
      stopping = true;
      // No program is started from here on: an "initialize" already in hand, whose body arrives later, begins no session (X246).
      local?.noMore();
      timer?.stop();
      const s = server;
      server = null;
      for (const a of agents.values()) {
        for (const call of a.calls.values()) {
          if (call.state === 'sent' && call.settle) {
            call.cancelUpstream?.();
            call.settle({ kind: 'error', text: EXECUTOR_STOPPED, code: CODES.noAnswer });
          }
        }
        // With "pins": a list the executor is asking for itself ends now; the calls that wait for it are answered 1001, not judged, and nothing is written for them (X582).
        for (const list of a.fetching.values()) list.end('the executor is stopping');
      }
      const deadline = Date.now() + STOP_WAIT;
      while ([...agents.values()].some((a) => a.calls.size > 0) && Date.now() < deadline) await new Promise((d) => setTimeout(d, 20));
      // Every session of a local program ends with the executor, and no program is started after this: each program's input is closed, and one that has not ended within "shutdownWait" is ended by force (SIGTERM, then SIGKILL). This always finishes (X242).
      if (local) await local.close();
      if (s) {
        await new Promise((done) => {
          s.close(() => done());
          s.closeAllConnections?.();
        });
      }
      for (const a of agents.values()) await a.inTurn(() => {});
      // The front door's last write, while the locks are still held: the end of a connection that the state file does not hold yet.
      const endsNotWritten = door ? door.close() : [];
      // And the tokens file's, where renewed tokens are in memory only: the command "http" then ends with 1 (X478).
      const tokensNotWritten = upstreamOAuth ? upstreamOAuth.close() : false;
      // With "pins": the seen file's writes for the lists judged so far, its last (X587).
      if (pins?.seen) await pins.seen.settled();
      // Nothing more is written: another program may now open the files.
      await releaseAll();
      // The maps of placeholders are let go with the executor (X643).
      for (const agent of agents.values()) forgetAgent(agent);
      return upstreamOAuth ? { endsNotWritten, tokensNotWritten } : { endsNotWritten };
    },
  };
}
