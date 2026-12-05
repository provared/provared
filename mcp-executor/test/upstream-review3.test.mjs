// The scrub and the set of secrets, after the narrow check of the scrub
// (DESIGN.md, section 15, X526 to X532, X534 to X537): unsafe tokens refused; a stand-in
// for each secret found, the mark written once; a whole escape taken with a
// stretch, and a string written again searched as written; what is handed on
// held to 16 MiB; the tokens held now always looked for; the set capped; one search
// for a text of events; a last event ended by a lone CR; an event held as its
// text; a kept event id a copy of its own. Against the
// stand-ins of upstream-world.mjs, on the local address. Nothing leaves this
// computer.

import './local-library.mjs'; // first: "provared" is this repository's own library
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

const { call, httpWorld, openHttpWorld, request } = await import('./http-world.mjs');
const { CREDENTIAL_REMOVED, UNSCRUBBED, sseReader } = await import('../http.mjs');
const { ACCESS_AFTER, KEPT_ACCESS, SCRUB_LEVELS, SCRUB_LIMIT, openUpstreamOAuth, scrubbed, scrubbedEvents, sealTokens, unsafeSecret } = await import('../upstream-oauth.mjs');
const { send } = await import('./oauth-world.mjs');
const { atProvider, beginConnect, connectAgent, nestedRaw, upstreamWorld } = await import('./upstream-world.mjs');

const R = '[R]';

/** The events an SSE client reads in a text: the data of each, joined. */
function clientEvents(text) {
  const out = [];
  let data = null;
  for (const line of text.replace(/^\ufeff/, '').split(/\r\n|\r|\n/)) {
    if (line === '') {
      if (data !== null) out.push(data.join('\n'));
      data = null;
    } else if (line === 'data' || line.startsWith('data:')) (data ??= []).push(line.startsWith('data: ') ? line.slice(6) : line.slice(5));
  }
  return out;
}

/** An executor's connections alone, on a tokens file made here, with a provider that is a function: {up, clock, folder, tokensPath, close}. */
function connections({ expiresIn = 3600, refresh = true, fetch = null, agent = {} } = {}) {
  const folder = mkdtempSync(join(tmpdir(), 'provared-x52x-'));
  const keyText = randomBytes(32).toString('base64url');
  writeFileSync(join(folder, 'key'), `${keyText}\n`);
  const clock = { t: Date.parse('2026-11-28T12:00:00Z') };
  const e = { id: 'c'.repeat(22), issuer: 'https://as.example', resource: 'https://mcp.example/mcp', tokenEndpoint: 'https://as.example/token', registration: 'document', client: { id: 'https://guard.example/oauth/upstream/client', secret: null, auth: 'none' }, scope: 'read', access: `at-${randomBytes(24).toString('base64url')}`, expires: clock.t + expiresIn * 1000, refresh: refresh ? `rt-${randomBytes(24).toString('base64url')}` : null, connected: clock.t, fallback: false, scopeNeeded: null, ...agent };
  const tokensPath = join(folder, 'tokens.json');
  writeFileSync(tokensPath, sealTokens(Buffer.from(keyText, 'base64url'), { agents: { alpha: e }, clients: [] }));
  const settings = { name: 'x', agents: new Map([['alpha', {}]]), oauth: { issuer: 'https://guard.example' }, upstream: { url: 'https://mcp.example/mcp', oauth: { issuer: null, scope: null, client: null, tokens: tokensPath, key: { file: join(folder, 'key') } } } };
  const given = [];
  const provider = fetch ?? (async () => {
    const t = { token_type: 'Bearer', access_token: `at-${randomBytes(24).toString('base64url')}`, expires_in: expiresIn, refresh_token: `rt-${randomBytes(24).toString('base64url')}` };
    given.push(t);
    return { status: 200, document: t };
  });
  const up = openUpstreamOAuth({ settings, now: () => clock.t, fetch: provider });
  return { up, clock, folder, tokensPath, first: e, given, close: () => { up.close(); rmSync(folder, { recursive: true, force: true }); } };
}

test('X526: unsafeSecret refuses a token shorter than 16 characters, or with a quote mark or a backslash', () => {
  assert.equal(unsafeSecret('a'.repeat(15)), 'is shorter than 16 characters');
  assert.equal(unsafeSecret(`${'a'.repeat(16)}"`), 'holds a quote mark or a backslash');
  assert.equal(unsafeSecret(`${'a'.repeat(16)}\\`), 'holds a quote mark or a backslash');
  assert.equal(unsafeSecret('a'.repeat(16)), null);
});

test('X526: a fixed upstream.credential that is short or holds a quote mark stops the start, with the reason (until 0.5.3, a warning)', async () => {
  for (const [token, why] of [['short-token', /shorter than 16 characters/], ['a-long-enough-token-with-a-"-in-it', /quote mark or a backslash/]]) {
    const v = await httpWorld({ open: false });
    writeFileSync(join(v.folder, 'secrets', 'upstream'), `${token}\n`);
    try {
      await assert.rejects(openHttpWorld(v), (e) => /^upstream\.credential: the token /.test(e.message) && why.test(e.message));
    } finally {
      await v.close();
    }
  }
});

test('X526: a provider\'s token answer with a refresh token that is short, or an access token with a quote mark, connects nothing, with the reason on the page and in the log; a registration\'s short client secret is refused at the page', async () => {
  for (const cfg of [{ shortRefresh: true }, { accessSuffix: '"' }]) {
    const w = await upstreamWorld({ cfg });
    try {
      const page = await beginConnect(w, 'alpha');
      const back = await send('GET', (await atProvider(w, page.to, 'account-one')).href);
      assert.equal(back.status, 502, back.body);
      assert.match(back.body, /a token the executor does not take: the (refresh token is shorter than 16 characters|access token holds a quote mark or a backslash)/);
      assert.ok(w.logs.some((e) => e.event === 'upstream-connect-failed' && e.code === 'unsafe-token' && typeof e.why === 'string'));
      assert.ok(!w.logs.some((e) => e.event === 'upstream-connected'));
    } finally {
      await w.close();
    }
  }
  const v = await upstreamWorld({ cfg: { dcrSecret: true, dcrSecretLength: 8 } });
  try {
    const page = await beginConnect(v, 'alpha');
    assert.equal(page.status, 502);
    assert.match(page.body, /client_secret that the executor does not take: it is shorter than 16 characters/);
  } finally {
    await v.close();
  }
});

test('X528: a secret that is part of the mark, four strings deep, does not make the text grow; the mark is written once for each stretch', () => {
  const secret = 'a credential was removed';
  const mark = '[a credential was removed by the Provared executor]';
  let text = JSON.stringify({ k: `x\n${secret} ${secret}` });
  for (let i = 0; i < 3; i += 1) text = JSON.stringify({ k: text });
  const out = scrubbed(text, [secret], mark);
  assert.ok(out.length < text.length + 2 * mark.length, `${text.length} characters in, ${out.length} out`);
  assert.equal(out.split(mark).length - 1, 2, out);
  // One letter, the shape the check found: 41 characters had become 234,091.
  let small = '"e\\n"';
  for (let i = 0; i < 4; i += 1) small = JSON.stringify(small);
  const grown = scrubbed(small, ['e'], mark);
  assert.ok(grown.length < small.length + mark.length * 2, `${grown.length}`);
  assert.equal(scrubbed('e e', ['e'], mark), `${mark} ${mark}`);
});

test('X527: a stretch begun right after an odd run of backslashes, or inside a \\u escape, takes the escape with it, so JSON stays JSON', () => {
  assert.equal(scrubbed('{"":"\\/"}', ['/'], R), `{"":"${R}"}`);
  assert.ok(JSON.parse(scrubbed('{"":"\\/"}', ['/'], R)));
  const secret = '0041bcdefghijklmnop';
  const text = `{"a":"\\u${secret}"}`;
  const out = scrubbed(text, [secret], R);
  assert.equal(out, `{"a":"${R}"}`);
  // An even run is no escape: the backslashes stay.
  assert.equal(scrubbed('{"a":"\\\\/x"}', ['/x'], R), `{"a":"\\\\${R}"}`);
});

/** Every reading of a text, as the scrub pairs strings, to SCRUB_LEVELS levels: the text, then what each string with a backslash in it reads as, and so on. */
function readings(text, level = 0, into = []) {
  into.push(text);
  if (level >= SCRUB_LEVELS) return into;
  for (let i = 0; i < text.length; i++) {
    if (text[i] !== '"') continue;
    let j = i + 1;
    while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
    const inner = text.slice(i + 1, Math.min(j, text.length));
    if (inner.includes('\\')) readings(inner.replace(/\\(u[0-9a-fA-F]{4}|.)/gs, (_, e) => (e.length === 5 ? String.fromCharCode(parseInt(e.slice(1), 16)) : ({ b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' })[e] ?? e)), level + 1, into);
    i = j;
  }
  return into;
}

test('X534: a string written again is searched as written after it, so the letters of an escape it brings do not join what follows them into a secret, one to four strings deep', () => {
  // The shape a random check found, with a secret of 16 characters: the reading is U+0015, "062319998811900" and the secret; written again, "\u0015" ends in the secret's first character.
  const secret = '5062319998811900';
  const out = scrubbed('"\\u0015062\\319998811900506231999881190\\0', [secret], R);
  assert.ok(!readings(out).some((r) => r.includes(secret)), out);
  assert.equal(out, `"${R}${R}"`);
  // Each escape JSON.stringify writes, and each place in a \u escape a secret may begin: the reading is the escaped character, the tail and the token; the token as written is cut by an escape JSON does not know, so that only its reading holds it.
  const tail = 'Qrstuvwxyzabcdeg';
  const broken = (s) => `${s.slice(0, -1)}\\${s.slice(-1)}`;
  const starts = [['\\u0015', '5'], ['\\u0015', 'u0015'], ['\\u0015', '015'], ['\\ud800', 'd800'], ['\\b', 'b'], ['\\f', 'f'], ['\\n', 'n'], ['\\r', 'r'], ['\\t', 't']];
  for (const [escape, start] of starts) {
    const token = `${start}${tail}`;
    let text = `"${escape}\\${tail}${broken(token)}"`;
    for (let depth = 1; depth <= SCRUB_LEVELS; depth += 1) {
      const got = scrubbed(text, [token], R);
      assert.ok(!readings(got).some((r) => r.includes(token)), `${escape}, ${depth} deep: ${got}`);
      // The escape goes whole at the level that wrote it, so each string, to the deepest, stays a JSON string.
      let read = got;
      for (let d = 0; d < depth; d += 1) read = JSON.parse(read);
      assert.equal(read, `${R}${R}`, `${escape}, ${depth} deep`);
      text = JSON.stringify(text);
    }
  }
});

const TOO_LONG = /longer than the most an answer may be/;

test('X535: what the scrub hands on is held to the 16 MiB an answer may be; beyond it the scrub throws, and the executor gives its own error', async () => {
  const token = '/ABCDEFGHIJKLMNOPQRS';
  // Four strings deep, raw control characters: each one written again is \u0001 at the deepest level, 13 characters at the top.
  const small = nestedRaw('\u0001'.repeat(1000), token, 4);
  const out = scrubbed(small, [token], CREDENTIAL_REMOVED);
  assert.ok(out.length > 12 * small.length, `${small.length} in, ${out.length} out`);
  assert.ok(!readings(out).some((r) => r.includes(token)));
  const big = nestedRaw('\u0001'.repeat(2 * 1024 * 1024), token, 4);
  assert.throws(() => scrubbed(big, [token], CREDENTIAL_REMOVED), TOO_LONG);
  // Through the executor: a JSON answer whose text holds line breaks four strings deep in all, well under 16 MiB as it comes, is the executor's own error; a small one goes, scrubbed.
  for (const size of [1000, 3 * 1024 * 1024]) {
    const v = await httpWorld({ open: false });
    writeFileSync(join(v.folder, 'secrets', 'upstream'), `${token}\n`);
    const echo = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const m = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const sent = String(req.headers.authorization).slice('Bearer '.length);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: nestedRaw('\n'.repeat(size), sent, 3) }] } }));
      });
    });
    await new Promise((d) => echo.listen(0, '127.0.0.1', d));
    try {
      v.settings.upstream.url = `http://127.0.0.1:${echo.address().port}/mcp`;
      await openHttpWorld(v);
      const r = await request(v, 'alpha', 'resources/read', { uri: 'file:///x' });
      assert.ok(!readings(r.body).some((t) => t.includes(token)), r.body.slice(0, 200));
      if (size === 1000) {
        assert.equal(r.status, 200, r.body.slice(0, 200));
        assert.ok(r.body.includes(CREDENTIAL_REMOVED));
      } else {
        assert.equal(r.status, 502, r.body.slice(0, 200));
        assert.ok(r.body.includes(UNSCRUBBED));
        assert.ok(v.logs.some((e) => e.event === 'scrub-failed' && TOO_LONG.test(e.error)));
      }
    } finally {
      await v.close();
      echo.close();
      echo.closeAllConnections();
    }
  }
});

test('X535: the count, exactly: 16 MiB goes and one byte more does not; a body is counted in bytes, an event in characters; the marks are counted before they are written', () => {
  const token = '/ABCDEFGHIJKLMNOPQRS';
  const M = CREDENTIAL_REMOVED;
  // The token as written, the mark in its place: exactly SCRUB_LIMIT bytes once scrubbed goes; one byte more does not.
  const exact = scrubbed(`${'x'.repeat(SCRUB_LIMIT - M.length)}${token}`, [token], M);
  assert.equal(Buffer.byteLength(exact), SCRUB_LIMIT);
  assert.ok(!exact.includes(token));
  assert.throws(() => scrubbed(`${'x'.repeat(SCRUB_LIMIT - M.length + 1)}${token}`, [token], M), TOO_LONG);
  // Six million euro signs: 6,000,051 characters once scrubbed, 18,000,051 bytes. A body is counted in bytes, so it does not go; an event is counted in characters, as the executor's reader counts one coming in, so it goes, scrubbed.
  const wide = '\u20ac'.repeat(6000000);
  assert.throws(() => scrubbed(`${wide}${token}`, [token], M), TOO_LONG);
  const event = scrubbedEvents(`data: ${wide}${token}\n\n`, [token], M);
  assert.ok(!event.includes(token));
  assert.equal(event, `data: ${wide}${M}\n\n`);
  // An event with nothing in it to take out goes as it came, whatever its length in bytes.
  const none = `data: ${wide}nothing\n\n`;
  assert.equal(scrubbedEvents(none, [token], M), none);
  // Tokens of 16 characters back to back, each 51 characters once scrubbed: the most that fit go, one more does not.
  const short = 'Z0123456789abcde';
  const most = Math.floor(SCRUB_LIMIT / M.length);
  assert.equal(scrubbed(short.repeat(most), [short], M).length, most * M.length);
  assert.throws(() => scrubbed(short.repeat(most + 1), [short], M), TOO_LONG);
});

test('X535: a text is refused where a text the scrub writes on the way would pass 16 Mi characters, though the text handed on, searched again, would not', () => {
  // The shape a check found: a token of 1,000 characters that begins with "e", a hex digit. The reading holds U+000E and the rest of the token 1,300 times, then 2.6 Mi raw U+0001, then the token.
  // Written again, each U+000E is "\u000e", whose "e" begins the token, and the search after it (X534) would take each out whole: 16,424,135 bytes at the end. Written again it would be 17,664,285 characters, so it is not written.
  let token = 'eyJ';
  let x = 12345;
  const letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  while (token.length < 1000) {
    x = (Math.imul(x, 1103515245) + 12345) >>> 0;
    token += letters[(x >>> 16) % 64];
  }
  const text = nestedRaw(`\u000e${token.slice(1)}`.repeat(1300) + '\u0001'.repeat(Math.floor(2.6 * 1024 * 1024)), token, 1);
  assert.ok(Buffer.byteLength(text) < SCRUB_LIMIT);
  assert.throws(() => scrubbed(text, [token], CREDENTIAL_REMOVED), TOO_LONG);
});

test('X535: an event is counted whole, every line as it will go: the lines that are not data, and the "data: " written before each line of data', () => {
  const token = '/ABCDEFGHIJKLMNOPQRS';
  const M = CREDENTIAL_REMOVED;
  // Two comment lines, each just under 16 MiB once scrubbed (a check's shape, four strings deep): each alone would go; the event does not.
  const one = nestedRaw('\u0001'.repeat(Math.floor((SCRUB_LIMIT - 400) / 13)), token, 4);
  assert.ok(scrubbed(one, [token], M).length < SCRUB_LIMIT);
  assert.throws(() => scrubbedEvents(`: ${one}\n: ${one}\ndata: {"ok":true}\n\n`, [token], M), TOO_LONG);
  // An event written again has "data: " before each line of data: "data" alone, five characters with its line feed, goes as seven. A comment makes the event just under 16 Mi characters as it comes.
  const lines = 'data\n'.repeat(1000);
  const tail = `data: ${token}\n\n`;
  for (const [short, goes] of [[3000, true], [1000, false]]) {
    const comment = `: ${'c'.repeat(SCRUB_LIMIT - short - lines.length - tail.length - 3)}\n`;
    const event = `${comment}${lines}${tail}`;
    assert.equal(event.length, SCRUB_LIMIT - short);
    if (goes) {
      const out = scrubbedEvents(event, [token], M);
      assert.ok(!out.includes(token));
      assert.equal(out.length, SCRUB_LIMIT - short + 2000 + M.length - token.length);
    } else assert.throws(() => scrubbedEvents(event, [token], M), TOO_LONG);
  }
});

test('X535: an event\'s count at its edge: exactly 16 Mi characters as it will go goes, one more does not; the blank line and the data lines that go as they came are counted', () => {
  const token = '/ABCDEFGHIJKLMNOPQRS';
  const M = CREDENTIAL_REMOVED;
  // Written again (the token in the data): the comment's CRLF becomes a line feed, the data is one "data: " line, then the blank line.
  const again = (k) => `: ${'c'.repeat(k)}\r\ndata: ${token}\n\n`;
  const k1 = SCRUB_LIMIT - M.length - 11;
  const out1 = scrubbedEvents(again(k1), [token], M);
  assert.equal(out1, `: ${'c'.repeat(k1)}\ndata: ${M}\n\n`);
  assert.equal(out1.length, SCRUB_LIMIT);
  assert.throws(() => scrubbedEvents(again(k1 + 1), [token], M), TOO_LONG);
  // Not written again (the token in a comment): the data lines, before and after it, go as they came, and count.
  const kept = (k) => `data: a\n: ${token}\ndata: ${'d'.repeat(k)}\n\n`;
  const k2 = SCRUB_LIMIT - M.length - 19;
  const out2 = scrubbedEvents(kept(k2), [token], M);
  assert.equal(out2, `data: a\n: ${M}\ndata: ${'d'.repeat(k2)}\n\n`);
  assert.equal(out2.length, SCRUB_LIMIT);
  assert.throws(() => scrubbedEvents(kept(k2 + 1), [token], M), TOO_LONG);
});

test('X536: an event of millions of short lines costs about what one text of its length does, in the reader and in the scrub', () => {
  // In a process of its own, so that its peak is the cases' own: 8,388,598 comment lines of no length and a notification (16 Mi characters less one), read and scrubbed; then 3,355,000 lines "data" alone and the token, which the scrub refuses (each "data" would go as seven characters).
  const here = (name) => JSON.stringify(new URL(name, import.meta.url).href);
  const script = `
    const { sseReader } = await import(${here('../http.mjs')});
    const { scrubbedEvents } = await import(${here('../upstream-oauth.mjs')});
    const token = '/ABCDEFGHIJKLMNOPQRS';
    const text = ':\\n'.repeat(8388598) + 'data: {"ok":true}\\n\\n';
    const events = [];
    const reader = sseReader({ onEvent: (e) => events.push(e.raw === text && e.data), onTooLong: () => events.push('too long') });
    for (let i = 0; i < text.length; i += 65536) reader.feed(text.slice(i, i + 65536));
    const same = scrubbedEvents(text, [token], '[R]') === text;
    let refused = false;
    try {
      scrubbedEvents('data\\n'.repeat(3355000) + 'data: ' + token + '\\n\\n', [token], '[R]');
    } catch (e) {
      refused = /longer than the most an answer may be/.test(e.message);
    }
    console.log(JSON.stringify({ events, same, refused, peakMiB: Math.round(process.resourceUsage().maxRSS / 1024) }));
  `;
  const r = spawnSync(process.execPath, ['--import', new URL('./local-library.mjs', import.meta.url).href, '--input-type=module', '-e', script], { encoding: 'utf8', windowsHide: true, timeout: 120000 });
  assert.equal(r.status, 0, r.stderr);
  const got = JSON.parse(r.stdout);
  assert.deepEqual(got.events, ['{"ok":true}']);
  assert.equal(got.same, true, 'an event with nothing to take out goes as it came');
  assert.equal(got.refused, true);
  // Measured on Windows: this process at a peak of 184 MiB; the same with the reader and the scrub as they were before X536, 2,585 MiB.
  assert.ok(got.peakMiB < 400, `peak ${got.peakMiB} MiB`);
});

test('X536: an event cut in two pieces of the stream is one event wherever the cut falls, also where a piece ends just before a line break', () => {
  const text = 'id: 7\ndata: a\r\ndata: b\n\n';
  for (let cut = 1; cut < text.length; cut++) {
    const got = [];
    const reader = sseReader({ onEvent: (e) => got.push([e.raw, e.data]), onTooLong: () => got.push('too long') });
    reader.feed(text.slice(0, cut));
    reader.feed(text.slice(cut));
    reader.end();
    assert.deepEqual(got, [[text, 'a\nb']], `cut after ${cut} characters`);
  }
});

test('X537: an event\'s id that the executor keeps is a copy of its own, so it does not keep the event\'s text alive', () => {
  // In a process of its own, with collections forced: 40 tool calls through a running executor, each answered with a notification of 1 Mi characters with an id of its own, then the answer; how much more the process holds after them.
  const here = (name) => JSON.stringify(new URL(name, import.meta.url).href);
  const script = `
    const http = (await import('node:http')).default;
    const { call, httpWorld, openHttpWorld } = await import(${here('./http-world.mjs')});
    const fill = 'x'.repeat(1024 * 1024);
    let sent = 0;
    const upstream = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const m = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        sent += 1;
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        res.write('id: event-' + String(sent).padStart(8, '0') + '-of-a-stream\\ndata: {"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"' + fill + '"}}\\n\\n');
        res.end('data: ' + JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'done' }] } }) + '\\n\\n');
      });
    });
    await new Promise((d) => upstream.listen(0, '127.0.0.1', d));
    const v = await httpWorld({ open: false });
    v.settings.upstream.url = 'http://127.0.0.1:' + upstream.address().port + '/mcp';
    await openHttpWorld(v);
    let ok = 0;
    const one = async () => {
      const r = await call(v, 'alpha', 'echo', {});
      v.logs.length = 0;
      if (r.body.includes('"done"') && r.body.includes('of-a-stream')) ok += 1;
    };
    const heap = () => {
      globalThis.gc();
      globalThis.gc();
      return process.memoryUsage().heapUsed;
    };
    for (let i = 0; i < 2; i++) await one();
    const before = heap();
    for (let i = 0; i < 40; i++) await one();
    const more = heap() - before;
    await v.close();
    upstream.close();
    upstream.closeAllConnections();
    console.log(JSON.stringify({ ok, moreMiB: Math.round(more / 104857.6) / 10 }));
  `;
  const r = spawnSync(process.execPath, ['--expose-gc', '--import', new URL('./local-library.mjs', import.meta.url).href, '--input-type=module', '-e', script], { encoding: 'utf8', windowsHide: true, timeout: 120000 });
  // 120 seconds, as the test above has: the test asserts memory, not time, and on record its child took 23 to 37 seconds (the fourth re-check, L5).
  assert.equal(r.status, 0, r.stderr);
  const got = JSON.parse(r.stdout);
  assert.equal(got.ok, 42, 'each call gave the event and the answer');
  // Measured on Windows: 0.5 MiB more after the 40 calls; with the id kept as it was cut from the event, 40.5 MiB.
  assert.ok(got.moreMiB < 16, `${got.moreMiB} MiB more`);
});

test('X535: through an OAuth connection, a body and an event of a stream that would pass 16 MiB once scrubbed are the executor\'s own error, with nothing of the token', async () => {
  // The access token sent, three strings deep in the tool's text after 2.2 Mi line breaks: about 4.4 MiB as it comes, about 19 MiB once scrubbed.
  const w = await upstreamWorld({ cfg: { growth: 2200000 } });
  try {
    await connectAgent(w, 'alpha');
    const token = w.stand.given.find((t) => t.startsWith('at-'));
    for (const sse of [false, true]) {
      w.stand.cfg.sse = sse;
      w.stand.cfg.growth = 2200000;
      const r = await call(w, 'alpha', 'echo', {});
      assert.ok(!readings(r.body).some((t) => t.includes(token)), `${sse ? 'an event' : 'a body'}: ${r.body.slice(0, 200)}`);
      assert.ok(r.body.includes(UNSCRUBBED), `${sse ? 'an event' : 'a body'}: ${r.status} ${r.body.slice(0, 300)}`);
      // A small one goes, scrubbed.
      w.stand.cfg.growth = 1000;
      const small = await call(w, 'alpha', 'echo', {});
      assert.ok(!readings(small.body).some((t) => t.includes(token)));
      assert.ok(small.body.includes(CREDENTIAL_REMOVED), `${sse ? 'an event' : 'a body'}: ${small.status} ${small.body.slice(0, 300)}`);
    }
    assert.ok(w.logs.some((e) => e.event === 'scrub-failed' && TOO_LONG.test(e.error)));
  } finally {
    await w.close();
  }
});

test('X527: through the executor, a fixed credential echoed after "\\/" leaves JSON; one echoed as a number, which no stretch can be taken out of and leave JSON, makes the answer the executor\'s own error', async () => {
  const fixed = '/QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0';
  for (const as of ['string', 'number']) {
    const v = await httpWorld({ open: false });
    const token = as === 'number' ? '83719203847561029384' : fixed;
    writeFileSync(join(v.folder, 'secrets', 'upstream'), `${token}\n`);
    const echo = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const m = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const sent = String(req.headers.authorization).slice('Bearer '.length);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(as === 'number' ? `{"jsonrpc":"2.0","id":${JSON.stringify(m.id)},"result":{"n":${sent}}}` : JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: `sent with Bearer ${sent}` }] } }).replaceAll('/', '\\/'));
      });
    });
    await new Promise((d) => echo.listen(0, '127.0.0.1', d));
    try {
      v.settings.upstream.url = `http://127.0.0.1:${echo.address().port}/mcp`;
      await openHttpWorld(v);
      const r = await request(v, 'alpha', 'resources/read', { uri: 'file:///x' });
      assert.ok(!r.body.includes(token) && !r.body.includes(token.replaceAll('/', '\\/')), r.body);
      if (as === 'string') {
        assert.equal(r.status, 200, r.body);
        assert.equal(r.json.result.content[0].text, `sent with Bearer ${CREDENTIAL_REMOVED}`);
      } else {
        assert.equal(r.status, 502, r.body);
        assert.ok(r.body.includes(UNSCRUBBED));
        assert.ok(v.logs.some((e) => e.event === 'scrub-failed' && /no longer JSON/.test(e.error)));
      }
    } finally {
      await v.close();
      echo.close();
      echo.closeAllConnections();
    }
  }
});

test('X522: the access token and refresh token held now are looked for whatever their end: with no refresh token, and where the renewal gets no answer', async () => {
  const a = connections({ expiresIn: 60, refresh: false });
  try {
    a.clock.t += 3600_000;
    assert.equal((await a.up.tokenFor('alpha')).token, a.first.access, 'still sent');
    assert.ok(a.up.secrets().includes(a.first.access));
  } finally {
    a.close();
  }
  const b = connections({ expiresIn: 60, fetch: async () => { throw Object.assign(new Error('no answer'), { kind: 'network' }); } });
  try {
    b.clock.t += 3600_000;
    assert.equal((await b.up.tokenFor('alpha')).token, b.first.access, 'still sent');
    const s = b.up.secrets();
    assert.ok(s.includes(b.first.access) && s.includes(b.first.refresh));
  } finally {
    b.close();
  }
});

test('X530, X522, X529: a token is renewed once less than the smaller of 60 seconds and half its life is left; a minute-long token called every second for ten minutes gives few renewals and a bounded set; the same list is given while nothing changes', async () => {
  const c = connections({ expiresIn: 60 });
  try {
    c.clock.t += 29_000;
    await c.up.tokenFor('alpha');
    assert.equal(c.given.length, 0, '31 seconds left of 60: not renewed');
    c.clock.t += 2000;
    await c.up.tokenFor('alpha');
    assert.equal(c.given.length, 1, '29 seconds left: renewed');
    for (let s = 0; s < 600; s += 1) {
      c.clock.t += 1000;
      await c.up.tokenFor('alpha');
    }
    assert.ok(c.given.length <= 22, `${c.given.length} renewals`);
    const one = c.up.secrets();
    assert.ok(one.length <= KEPT_ACCESS + 2 + 22, `${one.length} secrets`);
    assert.equal(c.up.secrets(), one, 'the very list again');
  } finally {
    c.close();
  }
  // Tokens with an end, renewed past half their life every 6 seconds for 10 minutes (100 of them): each agent's last KEPT_ACCESS access tokens, and of the refresh tokens replaced, the last KEPT_ACCESS.
  const d = connections({ expiresIn: 10 });
  try {
    for (let s = 0; s < 100; s += 1) {
      d.clock.t += 6000;
      await d.up.tokenFor('alpha');
    }
    assert.equal(d.given.length, 100);
    const all = d.up.secrets();
    assert.ok(all.length <= 2 * KEPT_ACCESS + 2, `${all.length} secrets`);
    assert.ok(all.includes(d.given.at(-1).access_token) && all.includes(d.given.at(-1).refresh_token));
  } finally {
    d.close();
  }
});

test('X531: a refresh token replaced while the tokens file cannot be written is looked for until the file is written, however long that takes', async () => {
  const c = connections({ expiresIn: 60 });
  try {
    // Where the file is to be written, a folder of that name stands.
    rmSync(c.tokensPath);
    mkdirSync(c.tokensPath);
    c.clock.t += 40_000;
    await c.up.tokenFor('alpha');
    assert.equal(c.given.length, 1);
    c.clock.t += ACCESS_AFTER + 60_000;
    assert.ok(c.up.secrets().includes(c.first.refresh), 'the file may still hold it');
    rmSync(c.tokensPath, { recursive: true });
    c.clock.t += 50_000;
    await c.up.tokenFor('alpha');
    assert.equal(c.given.length, 2, 'renewed, and the file written');
    assert.ok(!c.up.secrets().includes(c.first.refresh), 'the file written, it is no longer looked for');
  } finally {
    c.close();
  }
});

test('X529: one search for a text of events, whatever its lines and the length of the secrets', () => {
  const secrets = Array.from({ length: 34 }, () => randomBytes(6144).toString('base64'));
  const text = `${Array.from({ length: 80_000 }, (_, i) => `: comment ${i}`).join('\n')}\ndata: x\n\n`;
  const started = Date.now();
  const out = scrubbedEvents(text, secrets, R);
  const took = Date.now() - started;
  assert.equal(out, text);
  // The check found 11.7 seconds for this, the key of the set made again for each line.
  assert.ok(took < 4000, `${took} ms`);
});

test('X524, X532: an event written again ends each line with a line feed, so a lone CR does not join two events; a last event ended by a lone CR at the end of the stream is handed on', () => {
  const T = 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo';
  // The check's shape: a first data line ended by a lone CR, the blank line by a lone LF.
  const shape = `data: {"a":\rdata: "${T}"}\n\ndata: {"id":7}\n\n`;
  const handed = [];
  const reader = sseReader({ onEvent: (e) => handed.push(scrubbedEvents(e.raw, [T], R)), onTooLong: () => {} });
  reader.feed(shape);
  reader.end();
  assert.equal(clientEvents(handed.join('')).length, 2, handed.join(''));
  assert.deepEqual(clientEvents(handed.join('')), [`{"a":\n"${R}"}`, '{"id":7}']);
  const mixed = `id: 1\rdata: "${T}"\rid: 2\r\n\ndata: next\n\n`;
  const out = scrubbedEvents(mixed, [T], R);
  assert.deepEqual(clientEvents(out), clientEvents(mixed).map((d) => d.replace(T, R)), out);
  // A lone CR at the very end of the stream.
  const got = [];
  const r = sseReader({ onEvent: (e) => got.push(e.data), onTooLong: () => {} });
  r.feed('data: last\r\r');
  assert.equal(got.length, 0, 'held back while more may come');
  r.end();
  assert.deepEqual(got, ['last']);
});

test('X532: through the executor, a stream whose last event ends with a lone CR gives that event to the agent', async () => {
  const w = await upstreamWorld();
  try {
    await connectAgent(w, 'alpha');
    w.stand.rs.server.removeAllListeners('request');
    w.stand.rs.server.on('request', (req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const m = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        res.end(`data: ${JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'done' }] } })}\r\r`);
      });
    });
    const r = await call(w, 'alpha', 'echo', {});
    assert.equal(r.status, 200, r.body);
    assert.match(r.body, /"text":"done"/);
    assert.doesNotMatch(r.body, /ended the stream before it answered/);
  } finally {
    await w.close();
  }
});
