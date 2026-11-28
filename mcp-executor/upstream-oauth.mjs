// OAuth towards the upstream (DESIGN.md, section 15, choices X467 to X484).
//
// Where the settings name "upstream.oauth", the executor is an OAuth client
// of the upstream's authorisation server, with one connection for each
// agent: the owner signs in at the provider, from the executor's page
// /oauth/upstream (oauth.mjs), once for each agent, with the account that
// agent is to act as. The executor then holds that agent's access token and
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
/** How many of each agent's access tokens are kept to be taken out of what goes to the agents (X481). */
export const KEPT_ACCESS = 32;
/** How long the connection page uses what discovery found, and a failure of it, before it looks again, in milliseconds. */
export const PAGE_KEPT = 5 * 60 * 1000;
export const PAGE_RETRY = 60 * 1000;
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

const isObject = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const filled = (v) => typeof v === 'string' && v.length > 0 && v.length <= 8192;

/** Whether a scope is one in RFC 6749's form: names separated by single spaces. */
export function isScope(text) {
  return typeof text === 'string' && text.length > 0 && text.length <= 1024 && text.split(' ').every((n) => SCOPE_NAME.test(n));
}
/** The names of one or more scopes together, each once, in the order first given. */
const joinScopes = (...scopes) => [...new Set(scopes.filter((s) => typeof s === 'string' && s !== '').flatMap((s) => s.split(' ')))].join(' ') || null;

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

const agentOk = (e) =>
  isObject(e) && filled(e.id) && filled(e.issuer) && filled(e.resource) && filled(e.tokenEndpoint) && REGISTRATIONS.includes(e.registration) && filled(e.clientId) && (e.scope === null || typeof e.scope === 'string') && filled(e.access) && (e.expires === null || Number.isInteger(e.expires)) && (e.refresh === null || filled(e.refresh)) && Number.isInteger(e.connected) && typeof e.fallback === 'boolean' && (e.scopeNeeded === null || typeof e.scopeNeeded === 'string');
const clientOk = (c) => isObject(c) && filled(c.id) && (c.secret === null || filled(c.secret)) && AUTH_METHODS.includes(c.auth) && Number.isInteger(c.expires) && filled(c.redirect);
const hasOnly = (v, keys) => Object.keys(v).length === keys.length && keys.every((k) => Object.hasOwn(v, k));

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
  if (!isObject(inner) || !hasOnly(inner, ['agents', 'clients']) || !isObject(inner.agents) || !isObject(inner.clients) || !Object.values(inner.agents).every(agentOk) || !Object.values(inner.clients).every(clientOk)) throw new Error(NOT_FORM);
  return inner;
}

/** The tokens file, opened: empty where there is no file yet. */
export function readTokensFile(path, key) {
  let text;
  try {
    text = untilFree(() => readFileSync(path, 'utf8'));
  } catch (e) {
    if (e.code === 'ENOENT') return { agents: {}, clients: {} };
    throw new Error(`upstream.oauth.tokens: the file could not be read (${e.code ?? e.message}).`);
  }
  return openTokens(key, text);
}

/**
 * The command "upstream --forget [<agent>]" (X483), on a stopped executor:
 * one agent's tokens, or every agent's, are taken out of the file, the
 * registrations kept. With no key, or one that does not open the file, the
 * file goes whole. Gives {whole, agents}: whether the file went whole, and
 * the agents whose tokens went.
 */
export function forgetUpstream(settings, agent = null) {
  const o = settings.upstream.oauth;
  if (!existsSync(o.tokens)) return { whole: false, agents: [] };
  let key = null;
  let held = null;
  try {
    key = readTokensKey(o.key);
    held = readTokensFile(o.tokens, key);
  } catch {
    held = null;
  }
  if (held === null) {
    untilFree(() => rmSync(o.tokens, { force: true }));
    return { whole: true, agents: [] };
  }
  const names = agent === null ? Object.keys(held.agents) : Object.keys(held.agents).filter((n) => n === agent);
  for (const n of names) delete held.agents[n];
  writeState(o.tokens, sealTokens(key, held));
  return { whole: false, agents: names };
}

/** What "check" says of each agent's connection, from the file (X483); throws where the key or the file cannot be read. */
export function describeUpstream(settings) {
  const o = settings.upstream.oauth;
  const held = readTokensFile(o.tokens, readTokensKey(o.key));
  if (o.client?.secretFile && !TOKEN_TEXT.test(readCredentialFile(o.client.secretFile, 'upstream.oauth.client.secret'))) throw new Error('upstream.oauth.client.secret: the file holds no secret, or one with a space or a line break inside it.');
  const out = {};
  for (const name of settings.agents.keys()) {
    const e = held.agents[name];
    out[name] = e
      ? { connected: true, issuer: e.issuer, registration: e.registration, scope: e.scope, accessEnds: e.expires === null ? null : new Date(e.expires).toISOString(), refreshToken: e.refresh !== null, ...(e.fallback ? { resourceMetadata: 'none found: the upstream\'s origin was used' } : {}) }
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

/** What discovery found, for "upstream --discover": one line for each thing, each beginning with two spaces. */
export function describeFound(found) {
  const s = found.server;
  const lines = [
    `resource sent: ${found.resource}`,
    `resource metadata: ${found.fallback ? 'none found (the 2025-03-26 way): the resource sent is the upstream\'s address' : found.resourceDocument.at}`,
    `issuer: ${found.issuer}`,
    `server metadata: ${found.serverAt}`,
    `authorization_endpoint: ${s.authorization_endpoint}`,
    `token_endpoint: ${s.token_endpoint}`,
    `PKCE: S256 offered (code_challenge_methods_supported: ${s.code_challenge_methods_supported.join(', ')})`,
    `iss in the answer: ${s.authorization_response_iss_parameter_supported === true ? 'said to be sent, so an answer without it is refused' : 'not said to be sent; checked where it is'}`,
    `ways of signing in at the token endpoint offered: ${Array.isArray(s.token_endpoint_auth_methods_supported) ? s.token_endpoint_auth_methods_supported.join(', ') : 'not named'}`,
  ];
  return lines.map((l) => `  ${l}\n`).join('');
}

/** The scope to ask for (X474): the agent's, the settings', the 401's, the resource's; with offline_access where the server offers it. "before": the agent's connection, where a refusal for scope named more. */
export function scopeToAsk({ agentScope = null, settingsScope = null, found, before = null }) {
  let scope;
  if (before?.scopeNeeded) scope = joinScopes(before.scope, before.scopeNeeded);
  else {
    const listed = found.resourceDocument?.document.scopes_supported;
    const fromResource = Array.isArray(listed) ? joinScopes(...listed.filter((n) => typeof n === 'string' && SCOPE_NAME.test(n))) : null;
    scope = agentScope ?? settingsScope ?? found.challengeScope ?? fromResource ?? null;
  }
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
  const expires = typeof v.expires_in === 'number' && Number.isFinite(v.expires_in) && v.expires_in > 0 ? now() + Math.floor(v.expires_in * 1000) : null;
  return { tokens: { access: v.access_token, expires, refresh: v.refresh_token ?? null, scope: typeof v.scope === 'string' && (v.scope === '' || isScope(v.scope)) ? v.scope || null : undefined } };
}

// --- the connections ---

const NOT_CONNECTED = (page) => `The upstream is not connected for this agent: the owner must connect it, at ${page}.`;

/**
 * Open the connections to the upstream, one for each agent (X468): the key,
 * the client's secret where the settings name one, and the tokens file are
 * read now, and any of them that cannot be stops the start. Gives the
 * object http.mjs and oauth.mjs use; "warnings" gets what the start says.
 */
export function openUpstreamOAuth({ settings, now = Date.now, log = () => {}, fetch = fetchJson, warnings = [] }) {
  const o = settings.upstream.oauth;
  const issuer = settings.oauth.issuer;
  const local = issuer.startsWith('http:');
  const page = `${issuer}${UPSTREAM_PATH}`;
  const callback = `${issuer}${CALLBACK_PATH}`;
  const clientDocumentUrl = `${issuer}${CLIENT_PATH}`;
  const key = readTokensKey(o.key);
  const byHand = o.client ? { id: o.client.id, auth: o.client.auth, secret: o.client.secretFile ? readCredentialFile(o.client.secretFile, 'upstream.oauth.client.secret') : null } : null;
  if (o.client?.secretFile && !TOKEN_TEXT.test(byHand.secret)) throw new Error('upstream.oauth.client.secret: the file holds no secret, or one with a space or a line break inside it.');
  const held = readTokensFile(o.tokens, key);

  // Every token and secret held since the start, to be taken out of what goes to any agent (X481): each agent's last KEPT_ACCESS access tokens; every refresh token and secret.
  const accessSeen = new Map();
  const otherSeen = new Set();
  const shortWarning = (what) => `upstream.oauth: ${what} is shorter than 16 characters, so any text of the upstream's that happens to hold it is replaced on its way to an agent.`;
  const remember = (agent, { access = null, refresh = null, secret = null }, say = (w) => log({ event: 'warning', message: w })) => {
    if (access) {
      const list = accessSeen.get(agent) ?? [];
      list.push(access);
      if (list.length > KEPT_ACCESS) list.splice(0, list.length - KEPT_ACCESS);
      accessSeen.set(agent, list);
      if (access.length < 16) say(shortWarning(`an access token of agent "${agent}"`));
    }
    for (const [what, v] of [['a refresh token', refresh], ['a client secret', secret]]) {
      if (!v) continue;
      otherSeen.add(v);
      if (v.length < 16) say(shortWarning(what));
    }
  };
  const atStart = (w) => warnings.push(w);
  if (byHand?.secret) remember(null, { secret: byHand.secret }, atStart);
  for (const [name, e] of Object.entries(held.agents)) remember(name, { access: e.access, refresh: e.refresh }, atStart);
  for (const c of Object.values(held.clients)) remember(null, { secret: c.secret }, atStart);

  // --- writing the file: at once, and where that fails, again every WRITE_RETRY ms until it is written (X478) ---
  let unwritten = false;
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

  /** The client an agent's connection signs in with at the token endpoint. */
  const clientOf = (e) => {
    if (e.registration === 'settings') return byHand && byHand.id === e.clientId ? byHand : { id: e.clientId, auth: 'none', secret: null };
    if (e.registration === 'document') return { id: e.clientId, auth: 'none', secret: null };
    const c = held.clients[e.issuer];
    return c && c.id === e.clientId ? c : { id: e.clientId, auth: 'none', secret: null };
  };
  /** The agent's connection waits for the owner again: its tokens go, from memory and from the file (X479). */
  const needsOwner = (agent, why) => {
    delete held.agents[agent];
    save(agent);
    log({ event: 'upstream-needs-owner', agent, why });
  };
  /** A registration the provider no longer takes (invalid_client) is forgotten, so the next connection registers again (X473). */
  const dropRegistration = (issuerOf, agent) => {
    if (!held.clients[issuerOf]) return;
    delete held.clients[issuerOf];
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
      if (got.error) {
        log({ event: 'upstream-refresh-failed', agent, code: got.error });
        if (got.error === 'invalid_client' && e.registration === 'registered') dropRegistration(e.issuer, agent);
        if (got.error === 'invalid_grant' || got.error === 'invalid_client') needsOwner(agent, got.error);
        return false;
      }
      const t = got.tokens;
      e.access = t.access;
      e.expires = t.expires;
      if (t.refresh) e.refresh = t.refresh;
      if (t.scope !== undefined && t.scope !== null) e.scope = t.scope;
      remember(agent, t);
      // Used once the file holds them; where it cannot be written, used all the same, since the provider may have spent the old refresh token (X478).
      save(agent);
      log({ event: 'upstream-refreshed', agent });
      return true;
    })().finally(() => renewing.delete(agent));
    renewing.set(agent, p);
    return p;
  };

  // The connections begun at the page and waiting for the provider's answer, by "state": in memory, for CONNECT_LIFE, used once (X475).
  const waiting = new Map();
  const tidy = () => {
    for (const [k, w] of waiting) if (w.expires <= now()) waiting.delete(k);
  };

  /** The client to sign in with at this server, registering where it must (X473): {client, registration} or {problem}. */
  async function clientFor(found) {
    const way = registrationWay(byHand, found.server);
    if (way === 'settings') return { client: byHand, registration: 'settings' };
    if (way === 'document') return { client: { id: clientDocumentUrl, auth: 'none', secret: null }, registration: 'document' };
    if (way === null) return { problem: `the provider offers no way for the executor to register itself, so the client must be registered by hand at the provider. Give it the redirect address ${callback}, then name the client it gives in the settings, as upstream.oauth.client.` };
    const kept = held.clients[found.issuer];
    if (kept && kept.redirect === callback && (kept.expires === 0 || kept.expires * 1000 > now())) return { client: kept, registration: 'registered' };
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
    const method = v.token_endpoint_auth_method ?? (secret === null ? 'none' : 'client_secret_basic');
    if (!AUTH_METHODS.includes(method) || (method === 'none') !== (secret === null)) return { problem: `the provider registered the executor for a way of signing in it does not use (${String(method).slice(0, 40)}).` };
    const client = { id: v.client_id, secret, auth: method, expires: Number.isInteger(v.client_secret_expires_at) ? v.client_secret_expires_at : 0, redirect: callback };
    held.clients[found.issuer] = client;
    remember(null, { secret });
    save(null);
    return { client, registration: 'registered' };
  }

  /**
   * Discovery (X470 to X472), one at a time. With "fresh" false, as the
   * connection page asks it, what was found within PAGE_KEPT ms (a failure:
   * PAGE_RETRY ms) is used again, so that opening the page, which anyone
   * may, makes few requests to the upstream and its provider.
   */
  let lastFound = null;
  let finding = null;
  const discovered = ({ fresh }) => {
    if (finding) return finding;
    if (!fresh && lastFound && now() - lastFound.at < (lastFound.found.problem ? PAGE_RETRY : PAGE_KEPT)) return Promise.resolve(lastFound.found);
    finding = discoverUpstream({ url: settings.upstream.url, issuer: o.issuer, local, fetch })
      .then((found) => {
        lastFound = { at: now(), found };
        return found;
      })
      .finally(() => {
        finding = null;
      });
    return finding;
  };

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
    /** Every token and secret to take out of what goes to an agent, longest first (X481). */
    secrets() {
      const all = new Set(otherSeen);
      for (const list of accessSeen.values()) for (const t of list) all.add(t);
      return [...all].sort((a, b) => b.length - a.length);
    },
    /** For the connection page: the provider's issuer and the origin of its authorisation page, which the page's form may be sent on to; or {problem}. */
    async target() {
      const found = await discovered({ fresh: false });
      if (found.problem) return { problem: found.problem };
      return { issuer: found.issuer, origin: new URL(found.server.authorization_endpoint).origin };
    },
    /** The id of the agent's connection, or null: what an upstream session is held to (X468). */
    connectionOf: (agent) => held.agents[agent]?.id ?? null,
    /** The names of the agents connected, and those not. */
    connected: () => [...settings.agents.keys()].filter((n) => held.agents[n]),
    /**
     * The access token for one of the agent's calls (X478): renewed first
     * where it ends within RENEW_BEFORE and a refresh token is held. Gives
     * {token, connection}, or {refusal} where the agent is not connected.
     */
    async tokenFor(agent) {
      let e = held.agents[agent];
      if (e && e.expires !== null && e.expires - now() <= RENEW_BEFORE && e.refresh) {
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
    /** The upstream answered 403 insufficient_scope (X480): the scope it named is kept for the next connection. Gives the agent's message. */
    scopeNeeded(agent, scope) {
      const e = held.agents[agent];
      if (e && isScope(scope)) {
        e.scopeNeeded = joinScopes(e.scopeNeeded, scope);
        save(agent);
      }
      log({ event: 'upstream-scope-needed', agent });
      return `The upstream needs a wider scope for this agent's call: the owner must connect this agent to the upstream again, at ${page}, to grant more.`;
    },
    /**
     * Begin a connection for an agent, once the owner's check has passed
     * (X475): discovery, registration where needed, and the address to send
     * the browser to. Gives {to} or {problem}.
     */
    async begin(agent) {
      const found = await discovered({ fresh: true });
      if (found.problem) return { problem: found.problem };
      const reg = await clientFor(found);
      if (reg.problem) return { problem: reg.problem };
      const scope = scopeToAsk({ agentScope: settings.agents.get(agent)?.upstreamScope ?? null, settingsScope: o.scope, found, before: held.agents[agent] ?? null });
      const verifier = randomBytes(32).toString('base64url');
      const state = randomBytes(32).toString('base64url');
      tidy();
      // A new connection begun for an agent ends any that waits for the same agent.
      for (const [k, w] of waiting) if (w.agent === agent) waiting.delete(k);
      waiting.set(state, { agent, verifier, issuer: found.issuer, resource: found.resource, client: reg.client, registration: reg.registration, scope, tokenEndpoint: found.server.token_endpoint, issParameter: found.server.authorization_response_iss_parameter_supported === true, fallback: found.fallback, expires: now() + CONNECT_LIFE });
      const to = new URL(found.server.authorization_endpoint);
      const params = { response_type: 'code', client_id: reg.client.id, redirect_uri: callback, code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256', state, resource: found.resource, ...(scope ? { scope } : {}) };
      for (const [k, v] of Object.entries(params)) to.searchParams.append(k, v);
      log({ event: 'upstream-connect-begun', agent, issuer: found.issuer, registration: reg.registration, ...(found.fallback ? { resourceMetadata: 'origin' } : {}) });
      return { to: to.href };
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
      waiting.delete(st);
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
      const got = await tokenRequest(w.tokenEndpoint, { grant_type: 'authorization_code', code, redirect_uri: callback, code_verifier: w.verifier, resource: w.resource }, w.client, { now, fetch });
      if (got.error) {
        log({ event: 'upstream-connect-failed', agent: w.agent, code: got.error });
        if (got.error === 'invalid_client' && w.registration === 'registered') dropRegistration(w.issuer, w.agent);
        return { status: 502, title: 'The connection was not made', lines: [`The provider's token endpoint refused the code (${got.error}).${got.error === 'invalid_client' && w.registration === 'registered' ? ' The executor registers itself again at the next connection.' : ''}`, 'Begin again at the connection page.'] };
      }
      const t = got.tokens;
      // A new connection replaces the agent's one before, with its tokens (X468).
      const e = { id: randomBytes(16).toString('base64url'), issuer: w.issuer, resource: w.resource, tokenEndpoint: w.tokenEndpoint, registration: w.registration, clientId: w.client.id, scope: t.scope === undefined ? w.scope : t.scope, access: t.access, expires: t.expires, refresh: t.refresh, connected: now(), fallback: w.fallback, scopeNeeded: null };
      held.agents[w.agent] = e;
      remember(w.agent, t);
      const kept = save(w.agent);
      log({ event: 'upstream-connected', agent: w.agent, issuer: e.issuer, registration: e.registration, scope: e.scope });
      return {
        status: 200,
        title: `Agent ${w.agent} is connected to the upstream`,
        lines: [
          `Agent ${w.agent} now reaches ${settings.upstream.url} with the account you signed in with at ${e.issuer}.`,
          `Scope granted: ${e.scope ?? 'none named'}.`,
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
