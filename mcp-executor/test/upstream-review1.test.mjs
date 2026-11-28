// OAuth towards the upstream (DESIGN.md, section 15): the cases review 1 of
// the build found missing, and a test for each of its findings, X514 to X520.
// Against the stand-ins of upstream-world.mjs, on the local address. Nothing
// leaves this computer.

import './local-library.mjs'; // first: "provared" is this repository's own library
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmdirSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const { auth, beginSession, call, httpWorld, openHttpWorld, request } = await import('./http-world.mjs');
const { CREDENTIAL_REMOVED, checkHttpConfig, readHttpSettings } = await import('../http.mjs');
const { fetchJson } = await import('../oauth.mjs');
const { ACCESS_AFTER, FETCH_LIMIT, FETCH_TIME, KEPT_ACCESS, discoverUpstream, fetchable, openTokens, readTokensKey, scrubbed, scrubbedEvents } = await import('../upstream-oauth.mjs');
const { reopen, send } = await import('./oauth-world.mjs');
const { atProvider, beginConnect, connectAgent, resultText, upstreamWorld } = await import('./upstream-world.mjs');
const { until } = await import('./world.mjs');

const BIN = fileURLToPath(new URL('../bin.mjs', import.meta.url));
const WRAPPER = fileURLToPath(new URL('./signal-wrapper.mjs', import.meta.url));
const events = (w, name) => w.logs.filter((e) => e.event === name);
const held = (w) => openTokens(readTokensKey({ file: w.keyPath }), readFileSync(w.tokensPath, 'utf8'));
const posts = (w) => w.stand.seen.filter((s) => s.url === w.stand.url && s.method === 'POST');

function run(args, cwd) {
  return new Promise((done) => {
    const child = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', BIN, ...args], { cwd, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    const out = [];
    const err = [];
    child.stdout.on('data', (c) => out.push(c));
    child.stderr.on('data', (c) => err.push(c));
    child.on('exit', (code) => done({ code, stdout: Buffer.concat(out).toString('utf8'), stderr: Buffer.concat(err).toString('utf8') }));
  });
}

/** A second authorisation server on the local address, which sends the browser straight back with a code and records what reaches its token endpoint. */
async function otherServer() {
  const got = [];
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    const base = `http://127.0.0.1:${server.address().port}`;
    got.push({ path: u.pathname });
    if (u.pathname === '/.well-known/oauth-authorization-server') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ issuer: base, authorization_endpoint: `${base}/authorize`, token_endpoint: `${base}/token`, response_types_supported: ['code'], code_challenge_methods_supported: ['S256'] }));
    }
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (u.pathname === '/token') got.at(-1).form = Object.fromEntries(new URLSearchParams(Buffer.concat(chunks).toString('utf8')));
      res.writeHead(400, { 'content-type': 'application/json' });
      res.end('{"error":"invalid_grant"}');
    });
  });
  await new Promise((d) => server.listen(0, '127.0.0.1', d));
  return { got, base: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((d) => { server.close(() => d()); server.closeAllConnections(); }) };
}

test('X514: a client by hand needs upstream.oauth.issuer, and is used with that provider alone: one the upstream names in its place is refused before anything is sent to it, and a link shown goes on to the provider it named', async () => {
  const w = await upstreamWorld({ open: false, oauth: { client: { id: 'hand-client', secret: { file: 'secrets/client' }, auth: 'client_secret_post' } } });
  const other = await otherServer();
  try {
    const SECRET = 'hand-made-client-secret-0123456789';
    writeFileSync(join(w.folder, 'secrets', 'client'), `${SECRET}\n`);
    w.stand.clients.set('hand-client', { secret: SECRET, auth: 'client_secret_post' });
    // Without the issuer, the settings are refused, with the reason.
    const without = structuredClone(w.settings);
    delete without.upstream.oauth.issuer;
    assert.ok(readHttpSettings(without, w.folder).problems.some((p) => p.startsWith('upstream.oauth.issuer: must be named where upstream.oauth.client is')));
    await reopen(w);
    // The upstream names another server: refused at the owner's page, and the other server is asked nothing.
    const honest = w.stand.issuer;
    w.stand.issuer = () => other.base;
    const refused = await beginConnect(w, 'alpha');
    assert.equal(refused.status, 502, refused.body);
    assert.match(refused.body, /is not one of the servers/);
    assert.equal(other.got.length, 0);
    // The page shown with the provider the settings name; the upstream then names another. The link goes on to the first, and the code is traded there.
    w.stand.issuer = honest;
    const page = await beginConnect(w, 'alpha');
    assert.equal(page.status, 200, page.body);
    w.stand.issuer = () => other.base;
    assert.equal(page.to.origin, w.stand.as.base);
    const done = await send('GET', (await atProvider(w, page.to)).href);
    assert.equal(done.status, 200, done.body);
    assert.equal(w.stand.tokenRequests.at(-1).form.client_secret, SECRET);
    assert.equal(other.got.length, 0, 'nothing reached the other server');
  } finally {
    await other.close();
    await w.close();
  }
});

test('X515: each connection keeps the client it was made with; registering again leaves the agents of the one before alone; invalid_client drops that registration alone; a client with a secret never signs in with none', async () => {
  const w = await upstreamWorld({ cfg: { dcrSecret: true, dcrSecretEnds: 60 } });
  try {
    await connectAgent(w, 'alpha', 'account-one');
    assert.equal(held(w).agents.alpha.client.id, 'dyn-client-1');
    // The first registration's secret has ended: the next connection registers again, and the ended one is kept no longer.
    w.clock.offset = 120 * 1000;
    w.stand.cfg.dcrSecretEnds = 3600;
    await connectAgent(w, 'beta', 'account-two');
    assert.equal(w.stand.registered, 2);
    assert.deepEqual(held(w).clients.map((c) => c.id), ['dyn-client-2']);
    assert.equal(held(w).agents.alpha.client.id, 'dyn-client-1', 'alpha keeps its own client');
    // The provider no longer takes the first client: alpha's renewal is sent with its own secret, refused, and alpha waits for the owner. The second registration stays.
    w.stand.clients.delete('dyn-client-1');
    w.stand.revokeAccess('account-one');
    await call(w, 'alpha', 'echo', {});
    const alphaRenewal = w.stand.tokenRequests.at(-1);
    assert.equal(alphaRenewal.form.client_id, 'dyn-client-1');
    assert.match(alphaRenewal.authorization ?? '', /^Basic /, 'its secret, by its method: never none');
    assert.ok(events(w, 'upstream-needs-owner').some((e) => e.agent === 'alpha' && e.why === 'invalid_client'));
    assert.deepEqual(held(w).clients.map((c) => c.id), ['dyn-client-2'], 'only the registration refused goes');
    // Beta renews with the second client and its secret, as before.
    w.stand.revokeAccess('account-two');
    assert.equal(JSON.parse(resultText(await call(w, 'beta', 'echo', {}))).account, 'account-two');
    assert.equal(w.stand.tokenRequests.at(-1).form.client_id, 'dyn-client-2');
    assert.match(w.stand.tokenRequests.at(-1).authorization ?? '', /^Basic /);
    // A new connection for alpha uses the registration kept.
    await connectAgent(w, 'alpha', 'account-one');
    assert.equal(w.stand.registered, 2);
  } finally {
    await w.close();
  }
});

test('X481: the scrub reads JSON, so a token written with JSON\'s escapes is taken out of a body, an event of a stream and a header; a text that is not JSON is searched as written', async () => {
  const R = '[R]';
  assert.equal(scrubbed('{"a":"x\\/y","n":1.50}', ['x/y'], R), '{"a":"[R]","n":1.50}', 'the rest of the text as it came');
  assert.equal(scrubbed('{"x\\u002fy":["p x/y q"]}', ['x/y'], R), '{"[R]":["p [R] q"]}');
  assert.equal(scrubbed('{"a":"no secret \\n here"}', ['x/y'], R), '{"a":"no secret \\n here"}');
  assert.equal(scrubbed('not json: x/y and x\\/y', ['x/y'], R), 'not json: [R] and x\\/y', 'searched as written');
  assert.equal(scrubbedEvents('event: message\r\ndata: {"a":"x\\/y"}\n\n', ['x/y'], R), 'event: message\r\ndata: {"a":"[R]"}\n\n');
  assert.equal(scrubbedEvents('id: x/y\ndata:x/y\n\n', ['x/y'], R), `id: ${R}\ndata: ${R}\n\n`);
  // Through the executor: tokens in plain Base64, an upstream that writes "/" as "\/" and "+" as "+", echoing the Authorization it was sent.
  const w = await upstreamWorld({ cfg: { tokenForm: 'base64', escape: true, echo: 'header' } });
  try {
    await connectAgent(w, 'alpha');
    const token = w.stand.given.find((t) => t.startsWith('at-'));
    assert.match(token, /\/\+=$/);
    for (const sse of [false, true]) {
      w.stand.cfg.sse = sse;
      const r = await call(w, 'alpha', 'echo', {});
      assert.equal(r.status, 200, r.body);
      assert.ok(!JSON.stringify(r.json).includes(token), `${sse ? 'a stream' : 'a body'}: the agent, reading the JSON, holds no token`);
      assert.equal(JSON.parse(resultText(r)).echoed, `Bearer ${CREDENTIAL_REMOVED}`);
    }
    // A header that holds the token is scrubbed as a text.
    w.stand.cfg.sse = false;
  } finally {
    await w.close();
  }
  // The fixed credential of upstream.credential is read the same way.
  const fixed = 'fixed/credential+with=signs-0123456789';
  const v = await httpWorld({ open: false });
  writeFileSync(join(v.folder, 'secrets', 'upstream'), `${fixed}\n`);
  const echo = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const m = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: `sent ${req.headers.authorization}` }] } }).replaceAll('/', '\\/'));
    });
  });
  await new Promise((d) => echo.listen(0, '127.0.0.1', d));
  try {
    v.settings.upstream.url = `http://127.0.0.1:${echo.address().port}/mcp`;
    await openHttpWorld(v);
    const r = await call(v, 'alpha', 'echo', {});
    assert.equal(r.status, 200, r.body);
    assert.equal(resultText(r), `sent Bearer ${CREDENTIAL_REMOVED}`);
  } finally {
    await v.close();
    echo.close();
    echo.closeAllConnections();
  }
});

test('X481: an access token is taken out until ACCESS_AFTER past its end; of those with no end, each agent\'s last KEPT_ACCESS; a refresh token while held and ACCESS_AFTER after it is replaced (X522); a short one is warned of', async () => {
  const w = await upstreamWorld({ cfg: { echo: 'secrets' } });
  try {
    await connectAgent(w, 'alpha');
    const first = w.stand.given.find((t) => t.startsWith('at-'));
    // Past its end: renewed; the first still taken out until ACCESS_AFTER after its end.
    w.clock.offset = 3600 * 1000 + 1000;
    let r = await call(w, 'alpha', 'echo', {});
    assert.ok(!r.body.includes(first), 'within ACCESS_AFTER of its end');
    w.clock.offset = 3600 * 1000 + ACCESS_AFTER + 1000;
    r = await call(w, 'alpha', 'echo', {});
    assert.ok(r.body.includes(first), 'more than ACCESS_AFTER past its end, it is no longer looked for');
    // X522: the refresh token held now is taken out; the one it replaced, more than ACCESS_AFTER ago, no longer.
    const refreshes = w.stand.given.filter((x) => x.startsWith('rt-'));
    assert.equal(refreshes.length, 2);
    assert.ok(!r.body.includes(refreshes[1]), 'the refresh token held');
    assert.ok(r.body.includes(refreshes[0]), 'the one replaced more than ACCESS_AFTER ago is no longer looked for');
  } finally {
    await w.close();
  }
  const v = await upstreamWorld({ cfg: { expiresIn: null, shortRefresh: true } });
  try {
    await connectAgent(v, 'alpha');
    assert.ok(v.logs.some((e) => e.event === 'warning' && /a refresh token is shorter than 16 characters/.test(e.message)));
    // KEPT_ACCESS + 1 renewals, each after a refusal: KEPT_ACCESS + 2 tokens with no end.
    for (let i = 0; i <= KEPT_ACCESS; i += 1) {
      v.stand.revokeAccess('account-one');
      assert.equal((await call(v, 'alpha', 'echo', {})).status, 200);
    }
    const tokens = v.stand.given.filter((t) => t.startsWith('at-'));
    assert.equal(tokens.length, KEPT_ACCESS + 2);
    v.stand.cfg.echo = 'secrets';
    const r = await call(v, 'alpha', 'echo', {});
    assert.ok(r.body.includes(tokens[0]) && r.body.includes(tokens[1]), 'the oldest two are no longer looked for');
    for (const t of tokens.slice(2)) assert.ok(!r.body.includes(t));
  } finally {
    await v.close();
  }
});

test('X516: "upstream --forget <agent>" with a file the key does not open does nothing, says why and ends with 1; "--forget" while the executor runs is refused, the file as it was', async () => {
  const w = await upstreamWorld();
  try {
    await connectAgent(w, 'alpha');
    writeFileSync(w.configPath, JSON.stringify(w.settings));
    const before = readFileSync(w.tokensPath);
    const running = await run(['upstream', '--forget', 'alpha', '--config', w.configPath], w.folder);
    assert.notEqual(running.code, 0);
    assert.match(running.stderr, /An executor is running on the state file/);
    assert.ok(readFileSync(w.tokensPath).equals(before));
    await w.executor.close();
    w.executor = null;
    // The key from a variable that is not set where the command runs.
    w.settings.upstream.oauth.key = { env: 'PROVARED_TEST_UNSET_KEY_VARIABLE' };
    writeFileSync(w.configPath, JSON.stringify(w.settings));
    const one = await run(['upstream', '--forget', 'alpha', '--config', w.configPath], w.folder);
    assert.equal(one.code, 1, one.stderr);
    assert.match(one.stderr, /the variable PROVARED_TEST_UNSET_KEY_VARIABLE is not set/);
    assert.match(one.stderr, /nothing was done/);
    assert.ok(readFileSync(w.tokensPath).equals(before), 'the file is left byte for byte');
  } finally {
    await w.close();
  }
});

test('X519: a session is held to the connection when the token is put on; a call or a stream under way ends where the agent is connected again or its tokens go', async () => {
  const w = await upstreamWorld({ cfg: {} });
  try {
    await connectAgent(w, 'alpha', 'account-one');
    const session = await beginSession(w, 'alpha');
    // The headers and part of the body now; the rest once alpha is connected to another account.
    const body = JSON.stringify({ jsonrpc: '2.0', id: 77, method: 'tools/list' });
    const u = new URL(w.url);
    const status = await new Promise((done, failed) => {
      const req = http.request({ host: u.hostname, port: u.port, path: u.pathname, method: 'POST', agent: false, headers: { connection: 'close', 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...auth(w, 'alpha'), 'mcp-session-id': session, 'content-length': Buffer.byteLength(body) } });
      req.on('error', failed);
      req.on('response', (res) => {
        res.resume();
        res.on('end', () => done(res.statusCode));
      });
      req.write(body.slice(0, 10));
      setTimeout(async () => {
        await connectAgent(w, 'alpha', 'account-three');
        req.end(body.slice(10));
      }, 200);
    });
    assert.equal(status, 404);
    assert.ok(!posts(w).some((s) => s.headers['mcp-session-id'] === session && w.stand.accountOf(s.headers.authorization) === 'account-three'), 'the old session never went with the new token');
    assert.ok(events(w, 'session-ended').some((e) => e.why === 'another-connection'));
    // A call under way when alpha is connected again: cut, and the agent told why.
    w.stand.cfg.callDelay = 1500;
    const sent = posts(w).length;
    const pending = call(w, 'alpha', 'echo', {});
    await until(() => posts(w).length > sent, { timeout: 5000 });
    await connectAgent(w, 'alpha', 'account-one');
    const cut = await pending;
    assert.match(JSON.stringify(cut.json), /was made again, or its tokens were taken away/, JSON.stringify(w.logs.slice(-25)));
    assert.ok(events(w, 'upstream-connection-ended').some((e) => e.kind === 'call'));
    // A call under way when alpha's tokens go (a renewal refused with invalid_grant, at another call).
    const before = posts(w).length;
    const slow = call(w, 'alpha', 'echo', {});
    await until(() => posts(w).length > before, { timeout: 5000 });
    w.stand.revokeAccess('account-one');
    Object.assign(w.stand.cfg, { refreshError: 'invalid_grant', refreshStatus: 400 });
    // A list, which the stand-in answers at once, meets the refusal and the failed renewal.
    await request(w, 'alpha', 'tools/list');
    assert.match(JSON.stringify((await slow).json), /was made again, or its tokens were taken away/, JSON.stringify(w.logs.slice(-12)));
  } finally {
    await w.close();
  }
});

test('X494, X500, X517, X520 and an agent called "constructor": what the file could not hold is not taken in; an end too far off is no end; --discover writes no control character; "constructor" is not connected until it is', async () => {
  // A registration whose secret is longer than the file holds: refused at the page, and the next start opens the file.
  const w = await upstreamWorld({ cfg: { dcrSecret: true, dcrSecretLength: 9000 } });
  try {
    const page = await beginConnect(w, 'alpha');
    assert.equal(page.status, 502);
    assert.match(page.body, /longer than the executor keeps/);
    await reopen(w);
    // An end too far off for a date: the connection has no end, and "check" reads it.
    Object.assign(w.stand.cfg, { dcrSecret: false, expiresIn: 1e300 });
    await connectAgent(w, 'alpha');
    assert.equal(held(w).agents.alpha.expires, null);
    await w.executor.close();
    w.executor = null;
    assert.equal((await checkHttpConfig(w.settings, w.folder)).upstreamOAuth.agents.alpha.accessEnds, null);
  } finally {
    await w.close();
  }
  // Control characters in what the provider's metadata says reach the terminal escaped.
  const v = await upstreamWorld({ cfg: { authorizeSuffix: '\u001b[2J' } });
  try {
    const found = await run(['upstream', '--discover', '--url', v.stand.url], v.folder);
    assert.equal(found.code, 0, found.stdout);
    assert.ok(!found.stdout.includes('\u001b'), 'no escape character');
    assert.ok(found.stdout.includes('%1B[2J') || found.stdout.includes('\\u001b[2J'), found.stdout);
  } finally {
    await v.close();
  }
  const x = await upstreamWorld({ agents: ['constructor', 'beta'] });
  try {
    const before = posts(x).length;
    const r = await call(x, 'constructor', 'echo', {});
    assert.match(JSON.stringify(r.json), /the owner must connect it/);
    assert.equal(posts(x).length, before, 'nothing sent, so no "Bearer undefined"');
    await connectAgent(x, 'constructor');
    assert.equal(JSON.parse(resultText(await call(x, 'constructor', 'echo', {}))).account, 'account-one');
  } finally {
    await x.close();
  }
});

test('X476: https only, a local address only under a local issuer; every fetch of discovery within FETCH_LIMIT bytes and FETCH_TIME ms; a body with no declared length cut at the limit; an answer that stalls cut at the time', async () => {
  assert.equal(fetchable('http://example.com/x', true), false);
  assert.equal(fetchable('http://127.0.0.1:9/x', false), false, 'a local address under an https issuer');
  assert.equal(fetchable('http://localhost:9/x', true), true);
  assert.equal(fetchable('https://user@example.com/x', false), false);
  const refused = await discoverUpstream({ url: 'http://127.0.0.1:9/mcp', local: false, fetch: async () => ({ status: 401, headers: {} }) });
  assert.match(refused.problem, /which is not https/);
  // Every fetch discovery makes is bounded.
  const w = await upstreamWorld();
  try {
    const seen = [];
    const found = await discoverUpstream({ url: w.stand.url, local: true, fetch: (url, options) => {
      seen.push(options);
      return fetchJson(url, options);
    } });
    assert.equal(found.problem, null);
    assert.ok(seen.length >= 3);
    for (const o of seen) assert.deepEqual([o.limit, o.time], [FETCH_LIMIT, FETCH_TIME]);
    assert.deepEqual([FETCH_LIMIT, FETCH_TIME], [65536, 10000]);
  } finally {
    await w.close();
  }
  const server = http.createServer((req, res) => {
    if (req.url === '/long') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.write(`"${'x'.repeat(40000)}`);
      res.end(`${'x'.repeat(40000)}"`);
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.write('{');
  });
  await new Promise((d) => server.listen(0, '127.0.0.1', d));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    await assert.rejects(fetchJson(`${base}/long`, { limit: FETCH_LIMIT, time: FETCH_TIME }), (e) => e.kind === 'size');
    await assert.rejects(fetchJson(`${base}/stall`, { limit: FETCH_LIMIT, time: 300 }), /no whole answer within 300 ms/);
  } finally {
    server.close();
    server.closeAllConnections();
  }
});

test('X478: "http" ends with code 1, and says why, where renewed tokens could not be written to the tokens file even at the stop', async () => {
  const w = await upstreamWorld({ cfg: { expiresIn: 30 } });
  const tmp = `${w.tokensPath}.tmp`;
  let child = null;
  try {
    await connectAgent(w, 'alpha');
    await w.executor.close();
    w.executor = null;
    w.settings.listen = { host: '127.0.0.1', port: w.port };
    writeFileSync(w.configPath, JSON.stringify(w.settings));
    w.url = `${w.issuer}/mcp`;
    // Where the tokens file is to be written, a folder of that name stands.
    mkdirSync(tmp);
    child = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', WRAPPER, 'http', '--config', w.configPath], { cwd: w.folder, stdio: ['pipe', 'pipe', 'pipe', 'ipc'], windowsHide: true });
    child.stdin.end();
    const err = [];
    child.stderr.on('data', (c) => err.push(c));
    const exited = new Promise((done) => child.on('exit', (code) => done(code)));
    // The token ends within the minute: the first call renews it, and the write fails.
    await until(async () => {
      try {
        return (await request(w, 'alpha', 'ping')).status === 200;
      } catch {
        return false;
      }
    }, { timeout: 15000, every: 100 });
    assert.ok(w.stand.refreshed >= 1);
    if (process.platform === 'win32') child.send('SIGINT');
    else child.kill('SIGINT');
    assert.equal(await exited, 1, Buffer.concat(err).toString('utf8'));
    assert.match(Buffer.concat(err).toString('utf8'), /could not be written to the tokens file \(upstream\.oauth\.tokens\), even at this stop/);
  } finally {
    if (child && child.exitCode === null) child.kill('SIGKILL');
    if (existsSync(tmp)) rmdirSync(tmp);
    await w.close();
  }
});
