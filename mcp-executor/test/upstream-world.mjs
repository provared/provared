// The world of the tests of OAuth towards the upstream (DESIGN.md, section
// 15): a stand-in MCP server that takes only access tokens of its own
// authorisation server, a stand-in authorisation server, both on the local
// address, and the executor in front of them with two agents. The owner's
// browser is played by plain HTTP requests: the test follows each
// redirection itself. Nothing leaves this computer.
//
// The stand-ins' metadata is modelled on shapes that hosted servers publish:
// resource metadata named by the 401, at the path-inserted address, or at
// the root only; none at all, with the server's metadata at the MCP
// server's own origin; an issuer with a path; a host whose own document
// names another issuer; a resource that differs by a closing slash; PKCE
// offered as S256 alone or beside plain; "iss" sent and said, or neither.
// All hosts are this computer's.
//
// Imported with import(), after local-library.mjs.

import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { join } from 'node:path';
import { httpWorld } from './http-world.mjs';
import { freePort, openOrClose, reopen, send } from './oauth-world.mjs';

export const OWNER_WORD = 'it-is-the-owner';
/** A stand-in for the owner's check that says the passkey passed where the page's word is right: the tests of the flow, with the passkey's own check tested apart. */
export const PASSKEY_STANDIN = {
  form: () => '<p><label>The owner\'s word <input type="password" name="owner"></label></p>',
  check: async (fields) => (fields.get('owner') === OWNER_WORD ? 'passkey' : false),
};

const b64 = (bytes) => bytes.toString('base64url');
const sha = (text) => createHash('sha256').update(text).digest('base64url');

/** A text "depth" strings deep whose deepest string holds "filler" as it is, then "token" with its second character written as a \u escape, so that only its reading holds it: every string above it is written again when it is scrubbed (X535). */
export function nestedRaw(filler, token, depth) {
  let t = `"${filler}${token[0]}\\u${token.charCodeAt(1).toString(16).padStart(4, '0')}${token.slice(2)}"`;
  for (let d = 1; d < depth; d += 1) t = `"${t.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  return t;
}

function readBody(req) {
  return new Promise((done) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => done(Buffer.concat(chunks).toString('utf8')));
  });
}
function json(res, status, value, headers = {}) {
  const body = typeof value === 'string' ? value : JSON.stringify(value);
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(body);
}
async function listen(handler) {
  const server = http.createServer((req, res) => {
    handler(req, res).catch((e) => {
      res.writeHead(500);
      res.end(String(e?.stack ?? e));
    });
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  return { server, base: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((done) => { server.close(() => done()); server.closeAllConnections(); }) };
}

/**
 * The two stand-ins. "cfg" (changed by the tests as they go):
 *   resource metadata: prmAt ('named' | 'inserted' | 'root' | 'none'), resource (what the document names), prmScopes, challengeScope
 *   the server: issuerPath ('' or a path), metadataAt ('oauth' | 'oidc' | 'oidc-suffix' | 'all'), metaIssuer (an issuer to name in place of the true one),
 *     pkce, issAdvertised, sendIss (true | false | 'other'), cimd, dcr, dcrSecret, asScopes, authMethods, metaMode ('big' | 'not-json')
 *   the MCP server's own origin: rsMetadata (serve server metadata there, naming rsMetadataIssuer or its own origin)
 *   tokens: expiresIn, rotate, refreshError, tokenError, tokenDelay, giveRefresh, nextAccount, insufficient (a tool name answered 403), echo (what the tool echoes)
 *   the MCP server's prompts: prompts (a list, answered at prompts/list; prompts/get gives one message)
 */
export async function standIns(cfg = {}) {
  const s = { cfg: { prmAt: 'named', issuerPath: '', metadataAt: 'oauth', pkce: ['S256'], issAdvertised: true, sendIss: true, cimd: false, dcr: true, dcrSecret: false, expiresIn: 3600, rotate: true, giveRefresh: true, nextAccount: 'account-one', ...cfg } };
  s.seen = [];
  s.hits = new Map();
  s.codes = new Map();
  s.access = new Map();
  s.refresh = new Map();
  s.clients = new Map();
  s.sessions = new Map();
  s.registered = 0;
  s.refreshed = 0;
  s.authorize = [];
  s.tokenRequests = [];
  /** Every token and secret the server gave out, for the tests of the scrub. */
  s.given = [];
  const hit = (base, req) => {
    const key = `${base}${req.url.split('?')[0]}`;
    s.hits.set(key, (s.hits.get(key) ?? 0) + 1);
    s.seen.push({ method: req.method, url: key, headers: req.headers });
  };

  // --- the authorisation server ---
  const as = await listen(async (req, res) => {
    hit(as.base, req);
    const c = s.cfg;
    const u = new URL(req.url, as.base);
    const path = u.pathname;
    if (req.method === 'GET' && s.metadataPaths().includes(path)) return serverMetadata(res, s.issuer());
    if (req.method === 'GET' && path === '/authorize') {
      const p = Object.fromEntries(u.searchParams);
      s.authorize.push(p);
      const back = new URL(p.redirect_uri);
      // The issuer the metadata last served named: the authorisation server's own, or the MCP server's origin where that serves it.
      const iss = c.sendIss === true ? (s.served ?? s.issuer()) : c.sendIss === 'other' ? 'https://other-issuer.example' : null;
      if (c.authorizeError) back.searchParams.set('error', c.authorizeError);
      else {
        const code = b64(randomBytes(16));
        s.codes.set(code, { client: p.client_id, redirect: p.redirect_uri, challenge: p.code_challenge, method: p.code_challenge_method, resource: p.resource, scope: p.scope ?? null, account: c.nextAccount });
        back.searchParams.set('code', code);
      }
      back.searchParams.set('state', p.state);
      if (iss) back.searchParams.set('iss', iss);
      res.writeHead(302, { location: back.href });
      return res.end();
    }
    if (req.method === 'POST' && path === '/register') {
      const v = JSON.parse(await readBody(req));
      s.registered += 1;
      s.registration = v;
      const id = `dyn-client-${s.registered}`;
      const secret = c.dcrSecret ? (c.dcrSecretLength ? 's'.repeat(c.dcrSecretLength) : `dyn-secret-${b64(randomBytes(12))}`) : null;
      s.clients.set(id, { secret, auth: secret ? 'client_secret_basic' : 'none' });
      if (secret) s.given.push(secret);
      // "dcrSecretEnds": the secret ends this many seconds after the registration (client_secret_expires_at).
      const ends = c.dcrSecretEnds ? Math.floor(Date.now() / 1000) + c.dcrSecretEnds : 0;
      return json(res, 201, { client_id: id, ...(secret ? { client_secret: secret, client_secret_expires_at: ends, token_endpoint_auth_method: 'client_secret_basic' } : { token_endpoint_auth_method: 'none' }) });
    }
    if (req.method === 'POST' && path === '/token') {
      const form = new URLSearchParams(await readBody(req));
      const f = Object.fromEntries(form);
      s.tokenRequests.push({ form: f, authorization: req.headers.authorization ?? null });
      if (c.tokenDelay) await new Promise((d) => setTimeout(d, c.tokenDelay));
      // The client: one the stand-in registered, one named by hand (s.clients), or a metadata document's address (public).
      const known = s.clients.get(f.client_id) ?? (f.client_id?.startsWith('http') ? { secret: null, auth: 'none' } : null);
      if (!known) return json(res, 401, { error: 'invalid_client' });
      if (known.auth === 'client_secret_basic') {
        const expected = `Basic ${Buffer.from(`${encodeURIComponent(f.client_id)}:${encodeURIComponent(known.secret)}`).toString('base64')}`;
        if (req.headers.authorization !== expected || f.client_secret !== undefined) return json(res, 401, { error: 'invalid_client' });
      } else if (known.auth === 'client_secret_post') {
        if (f.client_secret !== known.secret || req.headers.authorization !== undefined) return json(res, 401, { error: 'invalid_client' });
      } else if (f.client_secret !== undefined || req.headers.authorization !== undefined) return json(res, 401, { error: 'invalid_client' });
      if (f.grant_type === 'authorization_code') {
        if (c.tokenError) return json(res, 400, { error: c.tokenError });
        const code = s.codes.get(f.code);
        s.codes.delete(f.code);
        if (!code || code.client !== f.client_id || code.redirect !== f.redirect_uri || code.method !== 'S256' || sha(f.code_verifier ?? '') !== code.challenge || code.resource !== f.resource) return json(res, 400, { error: 'invalid_grant' });
        return json(res, 200, s.issue(code.account, code.client, code.resource, code.scope));
      }
      if (f.grant_type === 'refresh_token') {
        s.refreshed += 1;
        if (c.refreshError) return json(res, c.refreshStatus ?? 400, { error: c.refreshError });
        const r = s.refresh.get(f.refresh_token);
        if (!r || r.client !== f.client_id || r.resource !== f.resource || f.scope !== undefined) return json(res, 400, { error: 'invalid_grant' });
        if (c.rotate) s.refresh.delete(f.refresh_token);
        return json(res, 200, s.issue(r.account, r.client, r.resource, r.scope, { keep: !c.rotate }));
      }
      return json(res, 400, { error: 'unsupported_grant_type' });
    }
    res.writeHead(404);
    res.end();
  });
  s.as = as;
  s.issuer = () => `${as.base}${s.cfg.issuerPath}`;
  s.metadataPaths = () => {
    const p = s.cfg.issuerPath;
    const all = { oauth: `/.well-known/oauth-authorization-server${p}`, oidc: `/.well-known/openid-configuration${p}`, 'oidc-suffix': `${p}/.well-known/openid-configuration` };
    return s.cfg.metadataAt === 'all' ? Object.values(all) : [all[s.cfg.metadataAt]];
  };
  function serverMetadata(res, issuer) {
    const c = s.cfg;
    if (c.metaMode === 'not-json') return json(res, 200, '<html>not json</html>');
    const doc = {
      issuer: c.metaIssuer ?? issuer,
      authorization_endpoint: `${as.base}/authorize${c.authorizeSuffix ?? ''}`,
      token_endpoint: `${as.base}/token`,
      ...(c.dcr ? { registration_endpoint: `${as.base}/register` } : {}),
      response_types_supported: ['code'],
      ...(c.pkce === null ? {} : { code_challenge_methods_supported: c.pkce }),
      ...(c.asScopes ? { scopes_supported: c.asScopes } : {}),
      ...(c.cimd ? { client_id_metadata_document_supported: true } : {}),
      ...(c.issAdvertised ? { authorization_response_iss_parameter_supported: true } : {}),
      ...(c.authMethods ? { token_endpoint_auth_methods_supported: c.authMethods } : {}),
    };
    if (c.metaMode === 'big') doc.padding = 'x'.repeat(70 * 1024);
    s.served = doc.issuer;
    return json(res, 200, doc);
  }
  /** New tokens for an account: the access token, and a refresh token where the settings give one. */
  // "tokenForm" 'base64': access tokens in plain Base64, with "/", "+" and "="; "expiresIn" null: no end given; "shortRefresh": refresh tokens of 8 characters.
  s.issue = (account, client, resource, scope, { keep = false } = {}) => {
    // "accessSuffix": added to each access token (a quote mark, say).
    const access = `${s.cfg.tokenForm === 'base64' ? `at-${account}-${randomBytes(12).toString('base64')}/+=` : `at-${account}-${b64(randomBytes(12))}`}${s.cfg.accessSuffix ?? ''}`;
    s.access.set(access, { account, expires: s.cfg.expiresIn === null ? Infinity : Date.now() + s.cfg.expiresIn * 1000, resource });
    s.given.push(access);
    const out = { access_token: access, token_type: 'bearer', ...(s.cfg.expiresIn === null ? {} : { expires_in: s.cfg.expiresIn }), ...(scope ? { scope } : {}) };
    if (s.cfg.giveRefresh && !keep) {
      const refresh = s.cfg.shortRefresh ? `rt${b64(randomBytes(6))}`.slice(0, 8) : `rt-${account}-${b64(randomBytes(12))}`;
      s.refresh.set(refresh, { account, client, resource, scope });
      s.given.push(refresh);
      out.refresh_token = refresh;
    }
    return out;
  };
  /** The account an access token stands for, or null. */
  s.accountOf = (header) => {
    const m = /^Bearer (.+)$/.exec(header ?? '');
    const t = m ? s.access.get(m[1]) : null;
    return t && t.expires > Date.now() ? t.account : null;
  };
  /** Take back every access token of an account, as a provider that ends them early. */
  s.revokeAccess = (account) => {
    for (const [k, v] of s.access) if (v.account === account) s.access.delete(k);
  };

  // --- the MCP server ---
  const rs = await listen(async (req, res) => {
    hit(rs.base, req);
    const c = s.cfg;
    const u = new URL(req.url, rs.base);
    const path = u.pathname;
    const prm = { resource: c.resource ?? s.url, authorization_servers: [s.issuer()], ...(c.prmScopes ? { scopes_supported: c.prmScopes } : {}) };
    if (req.method === 'GET' && path === '/named-metadata' && c.prmAt === 'named') return json(res, 200, prm);
    if (req.method === 'GET' && path === '/.well-known/oauth-protected-resource/mcp' && c.prmAt === 'inserted') return json(res, 200, prm);
    if (req.method === 'GET' && path === '/.well-known/oauth-protected-resource' && c.prmAt === 'root') return json(res, 200, prm);
    if (req.method === 'GET' && path === '/.well-known/oauth-authorization-server' && c.rsMetadata) return serverMetadata(res, c.rsMetadataIssuer ?? rs.base);
    if (path !== '/mcp') {
      res.writeHead(404);
      return res.end();
    }
    // "refuseAll": every token is refused, as by an upstream that has withdrawn the client.
    const account = c.refuseAll ? null : s.accountOf(req.headers.authorization);
    if (!account) {
      const params = [...(c.prmAt === 'named' ? [`resource_metadata="${rs.base}/named-metadata"`] : []), ...(c.challengeScope ? [`scope="${c.challengeScope}"`] : []), ...(req.headers.authorization ? ['error="invalid_token"'] : [])];
      return json(res, 401, { error: 'unauthorized' }, { 'www-authenticate': `Bearer${params.length ? ` ${params.join(', ')}` : ''}` });
    }
    const m = JSON.parse(await readBody(req));
    const session = req.headers['mcp-session-id'];
    if (session !== undefined && s.sessions.get(session) !== account) return json(res, 404, { error: 'no such session for this account' });
    if (m.method === 'initialize') {
      const id = `sess-${account}-${b64(randomBytes(6))}`;
      s.sessions.set(id, account);
      return json(res, 200, { jsonrpc: '2.0', id: m.id, result: { protocolVersion: m.params?.protocolVersion ?? '2025-11-25', capabilities: { tools: {}, ...(c.prompts ? { prompts: {} } : {}) }, serverInfo: { name: 'stand-in', version: '1' } } }, { 'mcp-session-id': id });
    }
    // "prompts": the prompts listed, each given as one message.
    if (c.prompts && m.method === 'prompts/list') return json(res, 200, { jsonrpc: '2.0', id: m.id, result: { prompts: c.prompts } });
    if (c.prompts && m.method === 'prompts/get') return json(res, 200, { jsonrpc: '2.0', id: m.id, result: { messages: [{ role: 'user', content: { type: 'text', text: 'Hello.' } }] } });
    if (m.method === 'tools/call') {
      if (c.insufficient === m.params?.name) return json(res, 403, { error: 'insufficient_scope' }, { 'www-authenticate': `Bearer error="insufficient_scope", scope="${c.insufficientScope ?? 'write'}"` });
      // "callDelay": the answer waits this many ms. "echo": 'secrets' (every token and secret given), 'header' (the Authorization sent). "escape": the answer's JSON written with "\/" for "/" and "\u002b" for "+", as some JSON writers do. "sse": the answer as one event of a stream.
      if (c.callDelay) await new Promise((d) => setTimeout(d, c.callDelay));
      const echoed = c.echo === 'secrets' ? s.given.join(' ') : c.echo === 'header' ? req.headers.authorization : '';
      // "growth": in place of that text, the access token sent, three strings deep after this many raw line breaks (nestedRaw), so that the scrub writes it again at every level (X535).
      const shown = c.growth ? nestedRaw('\n'.repeat(c.growth), String(req.headers.authorization).slice('Bearer '.length), 3) : JSON.stringify({ account, args: m.params.arguments ?? null, echoed });
      let text = JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: shown }] } });
      if (c.escape) text = text.replaceAll('/', '\\/').replaceAll('+', '\\u002b');
      if (c.sse) {
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        return res.end(`event: message\ndata: ${text}\n\n`);
      }
      return json(res, 200, text);
    }
    if (m.method === 'tools/list') return json(res, 200, { jsonrpc: '2.0', id: m.id, result: { tools: [{ name: 'echo', inputSchema: { type: 'object' } }] } });
    if (m.id === undefined) {
      res.writeHead(202);
      return res.end();
    }
    return json(res, 200, { jsonrpc: '2.0', id: m.id, result: {} });
  });
  s.rs = rs;
  s.url = `${rs.base}/mcp`;
  s.close = async () => {
    await as.close();
    await rs.close();
  };
  return s;
}

/**
 * A world: the stand-ins, and an executor with the agents named, each
 * signing in with its secret, the executor's own OAuth settings (for its
 * page, its owner and its public address), and upstream.oauth. "oauth" adds
 * to upstream.oauth; "agentsConfig" to each agent's settings.
 */
export async function upstreamWorld({ agents = ['alpha', 'beta'], cfg = {}, oauth = {}, agentsConfig = {}, ownerCheck = PASSKEY_STANDIN, open = true, keyFile = true } = {}, tries = 3) {
  const s = await standIns(cfg);
  const port = await freePort();
  const issuer = `http://127.0.0.1:${port}`;
  const w = await httpWorld({ agents, open: false, token: null });
  await w.upstream.close();
  w.stand = s;
  w.issuer = issuer;
  w.port = port;
  mkdirSync(join(w.folder, 'data'));
  w.keyPath = join(w.folder, 'secrets', 'tokens.key');
  if (keyFile) writeFileSync(w.keyPath, `${randomBytes(32).toString('base64url')}\n`);
  w.tokensPath = join(w.folder, 'data', 'upstream-tokens.json');
  w.statePath = join(w.folder, 'data', 'oauth-state.json');
  w.settings.oauth = { issuer, clients: [], state: 'data/oauth-state.json' };
  // A client by hand needs its provider's issuer (X514): the stand-in's, unless the test names one.
  w.settings.upstream = { url: s.url, oauth: { key: { file: 'secrets/tokens.key' }, ...(oauth.client ? { issuer: s.issuer() } : {}), ...oauth } };
  for (const [name, extra] of Object.entries(agentsConfig)) Object.assign(w.settings.agents[name], extra);
  w.clock = { offset: 0 };
  w.more = { now: () => Date.now() + w.clock.offset, ownerCheck };
  w.close = async () => {
    await w.executor?.close();
    await s.close();
  };
  writeFileSync(w.configPath, JSON.stringify(w.settings));
  // Where its port was taken in the meantime, a new world on another port; where the opening fails, nothing left open.
  w.tries = tries;
  if (open && (await openOrClose(w, () => reopen(w)))) return upstreamWorld({ agents, cfg, oauth, agentsConfig, ownerCheck, open, keyFile }, tries - 1);
  return w;
}

/** The connection page: {status, headers, body, request}. */
export async function connectPage(w) {
  const r = await send('GET', `${w.issuer}/oauth/upstream`);
  return { ...r, request: /name="request" value="([^"]+)"/.exec(r.body)?.[1] };
}

/** The links of the agents' page: [{agent, kind, to}], "kind" 'settings' or 'wider'. */
export function pageLinks(body) {
  const unescape = (t) => t.replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)));
  return [...String(body).matchAll(/<a class="connect" data-agent="([^"]*)" data-kind="([^"]*)" href="([^"]*)">/g)].map((m) => ({ agent: unescape(m[1]), kind: m[2], to: new URL(unescape(m[3])) }));
}

/** The owner's answer on the connection page: the agents' page, its links, and "to", the agent's link of this kind. */
export async function beginConnect(w, agent, { request, fields = { owner: OWNER_WORD }, origin = w.issuer, kind = 'settings' } = {}) {
  const sealed = request ?? (await connectPage(w)).request;
  const r = await send('POST', `${w.issuer}/oauth/upstream`, { headers: { 'content-type': 'application/x-www-form-urlencoded', ...(origin ? { origin } : {}) }, body: new URLSearchParams({ request: sealed, decision: 'approve', ...fields }).toString() });
  const links = r.status === 200 ? pageLinks(r.body) : [];
  return { ...r, links, to: links.find((l) => l.agent === agent && l.kind === kind)?.to ?? null };
}

/** The browser at the provider: the provider's answer, sent back to the executor's callback as a 302. Gives the callback's address. */
export async function atProvider(w, to, account = 'account-one') {
  w.stand.cfg.nextAccount = account;
  const r = await send('GET', to.href);
  assert.equal(r.status, 302, r.body);
  return new URL(r.headers.location);
}

/** The whole connection of an agent, with an account at the provider: the callback page. */
export async function connectAgent(w, agent, account = 'account-one', { kind = 'settings' } = {}) {
  const b = await beginConnect(w, agent, { kind });
  assert.equal(b.status, 200, b.body);
  assert.ok(b.to, `a ${kind} link for ${agent}: ${b.body}`);
  const back = await atProvider(w, b.to, account);
  const r = await send('GET', back.href);
  assert.equal(r.status, 200, r.body);
  return { begun: b, back, page: r };
}

/** The text of a tool's result, as the agent got it. */
export const resultText = (r) => r.json?.result?.content?.[0]?.text ?? null;
