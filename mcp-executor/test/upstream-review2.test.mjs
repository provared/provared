// The scrub of X481, after the re-check of review 1 (DESIGN.md, section 15,
// X521 to X525): a secret found as written and inside strings read as JSON
// reads them, to four levels; an event of server-sent events read as an SSE
// client reads it; a scrub that throws fails closed; the list of secrets
// stays bounded. Against the stand-ins of upstream-world.mjs, on the local
// address. Nothing leaves this computer.

import './local-library.mjs'; // first: "provared" is this repository's own library
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

const { call, httpWorld, openHttpWorld, request } = await import('./http-world.mjs');
const { CREDENTIAL_REMOVED, UNSCRUBBED, sseEvent } = await import('../http.mjs');
const { ACCESS_AFTER, SCRUB_LEVELS, describeFound, openUpstreamOAuth, printable, scrubbed, scrubbedEvents, sealTokens } = await import('../upstream-oauth.mjs');
const { reopen } = await import('./oauth-world.mjs');
const { connectAgent, resultText, upstreamWorld } = await import('./upstream-world.mjs');
const { until } = await import('./world.mjs');

const posts = (w) => w.stand.seen.filter((s) => s.url === w.stand.url && s.method === 'POST');

const R = '[R]';
const T = 'QUJD/REVG+R0hJ/SktM=TU5PUFFSU1Q';
const esc = T.replaceAll('/', '\\/');
const php = (v) => JSON.stringify(v).replaceAll('/', '\\/');

function readJson(req) {
  return new Promise((done) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => done(JSON.parse(Buffer.concat(chunks).toString('utf8'))));
  });
}

/** The upstream stand-in's MCP server, answering with "answer(m, req, res)" in place of its own. */
function answerWith(w, answer) {
  w.stand.rs.server.removeAllListeners('request');
  w.stand.rs.server.on('request', async (req, res) => answer(await readJson(req), req, res));
}

/** The token the stand-in gave last. */
const lastToken = (w) => [...w.stand.access.keys()].at(-1);

/** Whether "text", read as JSON, and each string in it read as JSON again where it is JSON, holds "secret". */
function holds(text, secret) {
  const seen = (v) => {
    if (typeof v === 'string') {
      if (v.includes(secret)) return true;
      try {
        return seen(JSON.parse(v));
      } catch {
        return false;
      }
    }
    if (v && typeof v === 'object') return Object.entries(v).some(([k, x]) => k.includes(secret) || seen(x));
    return false;
  };
  return text.includes(secret) || seen(text);
}

test('X521: the scrub finds a secret as written and inside strings read as JSON, to four levels, in a text that need not be JSON', () => {
  // JSON inside a JSON string, each written with "\/" (the shape of a tool's text content).
  const nested = php({ result: { content: [{ type: 'text', text: php({ headers: { authorization: `Bearer ${T}` } }) }] } });
  assert.ok(nested.includes('\\\\\\/'), 'the token is escaped twice over');
  const out = scrubbed(nested, [T], R);
  assert.equal(JSON.parse(JSON.parse(out).result.content[0].text).headers.authorization, `Bearer ${R}`);
  assert.ok(!holds(out, T));
  // Every character written as \u and four hex digits, in a key.
  const u = `{"${[...T].map((c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join('')}":1}`;
  assert.equal(scrubbed(u, [T], R), `{"${R}":1}`);
  // Four levels of strings inside strings are read; a fifth is not (the limit X521 names).
  assert.equal(SCRUB_LEVELS, 4);
  let deep = `"${esc}"`;
  for (let i = 1; i < SCRUB_LEVELS; i += 1) deep = JSON.stringify(deep);
  assert.ok(!holds(scrubbed(deep, [T], R), T), 'four levels');
  const fifth = JSON.stringify(deep);
  assert.equal(scrubbed(fifth, [T], R), fifth, 'a fifth is left as it came');
  // A number, searched as written: a token of digits echoed as a JSON number.
  assert.equal(scrubbed('{"note":"a\\nb","echo":8371920384756102}', ['8371920384756102'], R), `{"note":"a\\nb","echo":${R}}`);
  // A text that is not JSON: a byte order mark first, a quoted header, a string not closed.
  assert.equal(scrubbed(`\ufeff{"a":"${esc}"}`, [T], R), `\ufeff{"a":"${R}"}`);
  assert.equal(scrubbed(`Authorization: "Bearer ${esc}" (sent)`, [T], R), `Authorization: "Bearer ${R}" (sent)`);
  assert.equal(scrubbed(`{"a":"${esc}`, [T], R), `{"a":"${R}"`);
  // Secrets that overlap: one mark for the stretch.
  assert.equal(scrubbed('xxabcdeyy abc cde', ['abc', 'cde', 'bcd'], R), `xx${R}yy ${R} ${R}`);
  // Nothing found: the very text, escapes as they came.
  const plain = '{"a":"x\\/y \\u00e9","n":1.50}';
  assert.equal(scrubbed(plain, [T], R), plain);
});

test('X521: the scrub calls nothing that calls itself for a long string, and its time does not grow with the number of secrets', () => {
  const long = `{"note":"line one\\nline two","file":"${'A'.repeat(15_000_000)}"}`;
  assert.equal(scrubbed(long, [T], R), long, 'one string of 15,000,000 characters');
  const many = Array.from({ length: 2000 }, (_, i) => `secret-${i}-${'x'.repeat(40)}`);
  const text = `["a\\n"${',"ab"'.repeat(100_000)},"secret-1999-${'x'.repeat(40)}"]`;
  const started = Date.now();
  const out = scrubbed(text, many, R);
  const took = Date.now() - started;
  assert.ok(out.endsWith(`,"${R}"]`));
  // Searched one secret after another, as in the round before, this took about a minute.
  assert.ok(took < 10_000, `${took} ms`);
});

test('X521, X524: an event of server-sent events is read as an SSE client reads it; one with nothing in it is left as it came; sseEvent writes one data line for each line', () => {
  const pretty = JSON.stringify({ jsonrpc: '2.0', method: 'notifications/message', params: { data: 'X' } }, null, 1).replace('"X"', `"Bearer ${esc}"`);
  const event = `id: 4\n${pretty.split('\n').map((l) => `data: ${l}`).join('\n')}\n\n`;
  const out = scrubbedEvents(event, [T], R);
  const data = out.split('\n').filter((l) => l.startsWith('data:')).map((l) => l.slice(6)).join('\n');
  assert.equal(JSON.parse(data).params.data, `Bearer ${R}`);
  assert.ok(out.startsWith('id: 4\n') && out.endsWith('\n\n'));
  // A token split over two data lines is in the joined data.
  assert.equal(scrubbedEvents(`data: ${T.slice(0, 9)}\ndata: ${T.slice(9)}\n\n`, [`${T.slice(0, 9)}\n${T.slice(9)}`], R), `data: ${R}\n\n`);
  const kept = 'event: message\r\ndata: {"a":1}\r\ndata: 2\r\n\r\n: comment\r\n\r\n';
  assert.equal(scrubbedEvents(kept, [T], R), kept);
  assert.equal(sseEvent(['id: 1'], '{\n "a": 1\r\n}'), 'id: 1\ndata: {\ndata:  "a": 1\ndata: }\n\n');
});

test('X523: --discover\'s printable writes format characters, separators and a lone half of a surrogate pair escaped', () => {
  assert.equal(printable('a\u202Eb\u200Bc\u2066d\u2028e\uFEFFf\uD800g\u{E0001}h\u00E9'), 'a\\u202eb\\u200bc\\u2066d\\u2028e\\ufefff\\ud800g\\udb40\\udc01h\u00E9');
  // What --discover prints of a provider's document.
  const out = describeFound({ resource: 'https://mcp.example/mcp', fallback: true, issuer: 'https://as.example', serverAt: 'https://as.example/.well-known/oauth-authorization-server', server: { authorization_endpoint: 'https://as.example/authorize?x=\u202Emoc.elpmaxe', token_endpoint: 'https://as.example/token', code_challenge_methods_supported: ['S256'] } });
  assert.ok(!out.includes('\u202E'));
  assert.ok(out.includes('authorize?x=\\u202emoc.elpmaxe'), out);
});

test('X521: through the executor, an upstream that writes "/" as "\\/" at two levels, an event over several data lines, and an answer that begins with a byte order mark give the agent no token', async () => {
  const w = await upstreamWorld({ cfg: { tokenForm: 'base64' } });
  try {
    await connectAgent(w, 'alpha');
    const token = lastToken(w);
    assert.ok(token.includes('/'));
    let mode = 'nested';
    answerWith(w, (m, req, res) => {
      if (mode === 'nested') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(php({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: php({ headers: { authorization: req.headers.authorization } }) }] } }));
      }
      if (mode === 'stream') {
        const note = JSON.stringify({ jsonrpc: '2.0', method: 'notifications/message', params: { level: 'debug', data: `sent with ${req.headers.authorization}` } }, null, 1).replaceAll('/', '\\/');
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        res.write(`${note.split('\n').map((l) => `data: ${l}`).join('\n')}\n\n`);
        return res.end(`data: ${JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'done' }] } })}\n\n`);
      }
      const body = JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: `you sent ${req.headers.authorization}` }], tools: [] } }).replaceAll('+', '\\u002B');
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
      res.end(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(body)]));
    });
    const a = await call(w, 'alpha', 'echo', {});
    assert.equal(a.status, 200, a.body);
    assert.equal(JSON.parse(resultText(a)).headers.authorization, `Bearer ${CREDENTIAL_REMOVED}`);
    assert.ok(!holds(a.body, token));
    mode = 'stream';
    const b = await call(w, 'alpha', 'echo', {});
    assert.equal(b.status, 200, b.body);
    const note = b.events.find((e) => e?.method === 'notifications/message');
    assert.equal(note.params.data, `sent with Bearer ${CREDENTIAL_REMOVED}`);
    assert.ok(!b.body.includes(token));
    mode = 'mark';
    for (const r of [await call(w, 'alpha', 'echo', {}), await request(w, 'alpha', 'tools/list'), await request(w, 'alpha', 'resources/read', { uri: 'file:///x' })]) {
      assert.equal(r.status, 200, r.body);
      assert.ok(!holds(r.body.replace(/^\ufeff/, ''), token), r.body.slice(0, 200));
    }
  } finally {
    await w.close();
  }
});

test('X521: an answer that holds one string of 12,000,000 characters is scrubbed and handed on, to a call and to a request that passes through; the executor runs on', async () => {
  const w = await upstreamWorld();
  try {
    await connectAgent(w, 'alpha');
    let long = true;
    answerWith(w, (m, req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: `line one\nsent ${req.headers.authorization}` }, { type: 'text', text: long ? 'A'.repeat(12_000_000) : 'short' }] } }));
    });
    const a = await call(w, 'alpha', 'echo', {});
    assert.equal(a.status, 200, a.body.slice(0, 300));
    assert.equal(a.json.result.content[1].text.length, 12_000_000);
    assert.equal(a.json.result.content[0].text, `line one\nsent Bearer ${CREDENTIAL_REMOVED}`);
    const b = await request(w, 'alpha', 'resources/read', { uri: 'file:///x' });
    assert.equal(b.status, 200, b.body.slice(0, 300));
    assert.ok(!b.body.includes(lastToken(w)) && b.body.includes(CREDENTIAL_REMOVED));
    long = false;
    assert.equal((await call(w, 'alpha', 'echo', {})).status, 200, 'the executor runs on');
  } finally {
    await w.close();
  }
});

test('X521: a scrub that throws fails closed: the agent is given the executor\'s own error and nothing of the text, a call is said to have an outcome not known, and the executor runs on', async () => {
  const w = await upstreamWorld({ cfg: { echo: 'header' } });
  try {
    await connectAgent(w, 'alpha');
    const boom = () => {
      throw new RangeError('Maximum call stack size exceeded');
    };
    Object.assign(w.more, { scrubbed: boom, scrubbedEvents: boom });
    await reopen(w);
    const token = lastToken(w);
    const a = await call(w, 'alpha', 'echo', {});
    assert.equal(a.status, 200, 'as the executor\'s other errors to a call');
    assert.ok(!a.body.includes(token));
    assert.ok(a.body.includes(UNSCRUBBED), a.body);
    assert.match(a.body, /outcome is not known/);
    assert.doesNotMatch(a.body, /did not reach the upstream/);
    const b = await request(w, 'alpha', 'resources/read', { uri: 'file:///x' });
    assert.equal(b.status, 502, b.body);
    assert.ok(b.body.includes(UNSCRUBBED));
    w.stand.cfg.sse = true;
    const c = await call(w, 'alpha', 'echo', {});
    assert.ok(!c.body.includes(token));
    assert.match(c.body, /outcome is not known/);
    assert.ok(w.logs.some((e) => e.event === 'scrub-failed'));
    // The executor runs on, with a scrub that works.
    delete w.more.scrubbed;
    delete w.more.scrubbedEvents;
    await reopen(w);
    w.stand.cfg.sse = false;
    assert.equal((await call(w, 'alpha', 'echo', {})).status, 200);
  } finally {
    await w.close();
  }
});

test('X521: the fixed credential of upstream.credential, of digits, echoed as a JSON number, and inside a string inside a string, is taken out', async () => {
  const fixed = '83719203847561029384';
  const v = await httpWorld({ open: false });
  writeFileSync(join(v.folder, 'secrets', 'upstream'), `${fixed}\n`);
  const echo = http.createServer(async (req, res) => {
    const m = await readJson(req);
    const n = String(req.headers.authorization).slice('Bearer '.length);
    res.writeHead(200, { 'content-type': 'application/json' });
    // Its first digit written as \u and four hex digits, in a JSON text inside the text content; and the credential as a number.
    const inner = `{"k":"\\u${n.charCodeAt(0).toString(16).padStart(4, '0')}${n.slice(1)}"}`;
    res.end(`{"jsonrpc":"2.0","id":${JSON.stringify(m.id)},"result":{"content":[{"type":"text","text":${JSON.stringify(inner)}}],"n":${n}}}`);
  });
  await new Promise((d) => echo.listen(0, '127.0.0.1', d));
  try {
    v.settings.upstream.url = `http://127.0.0.1:${echo.address().port}/mcp`;
    await openHttpWorld(v);
    const r = await call(v, 'alpha', 'echo', {});
    assert.equal(r.status, 200, r.body);
    assert.ok(!r.body.includes(fixed), r.body);
    assert.ok(!holds(r.body, fixed));
  } finally {
    await v.close();
    echo.close();
    echo.closeAllConnections();
  }
});

test('X525: a 401 with no refresh token held is answered and logged as a refusal of the credential, as before; a call cut while under way is said to have an outcome not known', async () => {
  const w = await upstreamWorld({ cfg: { giveRefresh: false } });
  try {
    await connectAgent(w, 'alpha');
    w.stand.revokeAccess('account-one');
    const r = await call(w, 'alpha', 'echo', {});
    assert.match(JSON.stringify(r.json), /The upstream refused the executor's credential \(HTTP 401\)/);
    assert.ok(w.logs.some((e) => e.event === 'upstream-refused-credential' && e.status === 401));
    assert.ok(w.logs.some((e) => e.event === 'upstream-needs-owner' && e.why === 'no-refresh-token'));
    assert.ok(!w.logs.some((e) => e.event === 'upstream-connection-ended'), 'the call that asked was not cut');
    // A call under way when alpha is connected again.
    await connectAgent(w, 'alpha');
    w.stand.cfg.callDelay = 1500;
    const sent = posts(w).length;
    const pending = call(w, 'alpha', 'echo', {});
    await until(() => posts(w).length > sent, { timeout: 5000 });
    await connectAgent(w, 'alpha');
    const cut = JSON.stringify((await pending).json);
    assert.match(cut, /so it was cut\. The call had been sent to the upstream, so its outcome is not known\./);
  } finally {
    await w.close();
  }
});

test('X522: after a month of hourly renewals the secrets looked for stay few: a refresh token goes ACCESS_AFTER after it is replaced; a client secret stays while its registration is kept', async () => {
  // The connection as the file holds it, and a provider (a function: nothing is sent) that gives a new refresh token at each renewal.
  const folder = mkdtempSync(join(tmpdir(), 'provared-x522-'));
  const keyText = randomBytes(32).toString('base64url');
  writeFileSync(join(folder, 'key'), `${keyText}\n`);
  let clock = Date.parse('2026-11-28T12:00:00Z');
  const secret = `cs-${randomBytes(24).toString('base64url')}`;
  const client = { id: 'client-1', secret, auth: 'client_secret_post' };
  const first = { access: `at-${randomBytes(24).toString('base64url')}`, refresh: `rt-${randomBytes(24).toString('base64url')}` };
  const agent = { id: 'c'.repeat(22), issuer: 'https://as.example', resource: 'https://mcp.example/mcp', tokenEndpoint: 'https://as.example/token', registration: 'registered', client, scope: 'read', ...first, expires: clock + 3600_000, connected: clock, fallback: false, scopeNeeded: null };
  writeFileSync(join(folder, 'tokens.json'), sealTokens(Buffer.from(keyText, 'base64url'), { agents: { alpha: agent }, clients: [{ issuer: 'https://as.example', ...client, expires: 0, redirect: 'https://guard.example/oauth/upstream/callback' }] }));
  const settings = { name: 'x', agents: new Map([['alpha', {}]]), oauth: { issuer: 'https://guard.example' }, upstream: { url: 'https://mcp.example/mcp', oauth: { issuer: null, scope: null, client: null, tokens: join(folder, 'tokens.json'), key: { file: join(folder, 'key') } } } };
  let renewals = 0;
  const fetch = async () => {
    renewals += 1;
    return { status: 200, document: { token_type: 'Bearer', access_token: `at-${randomBytes(24).toString('base64url')}`, expires_in: 3600, refresh_token: `rt-${randomBytes(24).toString('base64url')}` } };
  };
  const up = openUpstreamOAuth({ settings, now: () => clock, fetch });
  try {
    assert.equal(up.secrets().length, 3);
    for (let hour = 1; hour <= 24 * 30; hour += 1) {
      clock += 3600_000;
      await up.tokenFor('alpha');
      // Within ACCESS_AFTER of the renewal, the token and refresh token it replaced are still looked for.
      if (hour === 24 * 30) {
        const now = up.secrets();
        assert.ok(now.length <= 5, `${now.length} looked for`);
      }
    }
    assert.equal(renewals, 24 * 30);
    clock += ACCESS_AFTER + 1;
    const after = up.secrets();
    // The access token and refresh token held, the access token before them (ACCESS_AFTER past its end only now), and the client secret.
    assert.ok(after.length <= 4, `${after.length} looked for`);
    assert.ok(after.includes(secret), 'the client secret, its registration kept');
    assert.ok(!after.includes(first.refresh) && !after.includes(first.access), 'the first tokens are no longer looked for');
  } finally {
    up.close();
    rmSync(folder, { recursive: true, force: true });
  }
});
