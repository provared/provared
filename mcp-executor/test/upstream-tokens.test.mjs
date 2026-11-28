// OAuth towards the upstream (DESIGN.md, section 15): the tokens file, its
// key, renewal, a refused token, a refusal for scope, two agents kept apart,
// the scrub, the settings, "check" and the command "upstream". Against the
// stand-ins of upstream-world.mjs, on the local address. Nothing leaves this
// computer.

import './local-library.mjs'; // first: "provared" is this repository's own library
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmdirSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const { call, beginSession, post, request } = await import('./http-world.mjs');
const { CREDENTIAL_REMOVED, checkHttpConfig, readHttpSettings } = await import('../http.mjs');
const { reopen, send } = await import('./oauth-world.mjs');
const { TOKENS_AAD, WRITE_RETRY, openTokens, readTokensKey, sealTokens } = await import('../upstream-oauth.mjs');
const { upstreamWorld, atProvider, beginConnect, connectAgent, resultText } = await import('./upstream-world.mjs');
const { until } = await import('./world.mjs');

const BIN = fileURLToPath(new URL('../bin.mjs', import.meta.url));
const events = (w, name) => w.logs.filter((e) => e.event === name);
const pause = (ms) => new Promise((d) => setTimeout(d, ms));
const held = (w) => openTokens(readTokensKey({ file: w.keyPath }), readFileSync(w.tokensPath, 'utf8'));
const account = async (w, agent) => JSON.parse(resultText(await call(w, agent, 'echo', {})) ?? 'null')?.account ?? null;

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

/** Where the tokens file is to be written, a folder of that name stands, so that no write can be made until it goes. */
function blockTokens(w) {
  const at = `${w.tokensPath}.tmp`;
  mkdirSync(at);
  let there = true;
  return () => {
    if (there) rmdirSync(at);
    there = false;
  };
}

test('the tokens file: AES-256-GCM under the key, a new nonce at each write, the fixed additional data; a wrong key, a changed file, another form and a missing key each stop the start, and the file is left as it is', async () => {
  const w = await upstreamWorld();
  try {
    await connectAgent(w, 'alpha');
    const first = JSON.parse(readFileSync(w.tokensPath, 'utf8'));
    assert.equal(first.v, 1);
    assert.equal(Buffer.from(first.nonce, 'base64url').length, 12);
    assert.equal(TOKENS_AAD, 'provared-mcp-executor upstream-tokens 1');
    const inside = held(w);
    assert.deepEqual(Object.keys(inside).sort(), ['agents', 'clients']);
    assert.equal(inside.agents.alpha.registration, 'registered');
    await connectAgent(w, 'beta', 'account-two');
    assert.notEqual(JSON.parse(readFileSync(w.tokensPath, 'utf8')).nonce, first.nonce, 'a fresh nonce at each write');
    if (process.platform !== 'win32') assert.equal(statSync(w.tokensPath).mode & 0o777, 0o600);
    await w.executor.close();
    w.executor = null;
    const good = readFileSync(w.tokensPath, 'utf8');
    const key = readFileSync(w.keyPath, 'utf8');
    // Each refusal leaves the file byte for byte as it was before the start was tried.
    const stops = async (why) => {
      const before = readFileSync(w.tokensPath);
      await assert.rejects(reopen(w), why);
      assert.ok(readFileSync(w.tokensPath).equals(before), 'the file is left byte for byte as it was');
    };
    // Another key.
    writeFileSync(w.keyPath, `${Buffer.alloc(32, 7).toString('base64url')}\n`);
    await stops(/the key does not open the file/);
    assert.equal(readFileSync(w.tokensPath, 'utf8'), good, 'left as it is');
    writeFileSync(w.keyPath, key);
    // One character of the ciphertext changed.
    const changed = JSON.parse(good);
    changed.data = `${changed.data[0] === 'A' ? 'B' : 'A'}${changed.data.slice(1)}`;
    writeFileSync(w.tokensPath, JSON.stringify(changed));
    await stops(/the key does not open the file/);
    // Another form: plain JSON, or a member more.
    writeFileSync(w.tokensPath, JSON.stringify({ agents: {}, clients: [] }));
    await stops(/not in the form the executor writes/);
    writeFileSync(w.tokensPath, JSON.stringify({ ...JSON.parse(good), more: 1 }));
    await stops(/not in the form the executor writes/);
    // Encrypted right, with an inside of another form.
    writeFileSync(w.tokensPath, sealTokens(readTokensKey({ file: w.keyPath }), { agents: { alpha: { access: 'x' } }, clients: [] }));
    await stops(/not in the form the executor writes/);
    // A text longer than the executor keeps, in a file of the right form otherwise (X494).
    const long = openTokens(readTokensKey({ file: w.keyPath }), good);
    long.agents.alpha.access = 'a'.repeat(8193);
    writeFileSync(w.tokensPath, sealTokens(readTokensKey({ file: w.keyPath }), long));
    await stops(/not in the form the executor writes/);
    writeFileSync(w.tokensPath, good);
    // A key of another length, or not base64url, or none.
    writeFileSync(w.keyPath, 'short\n');
    await stops(/43 characters of base64url/);
    writeFileSync(w.keyPath, `${'+'.repeat(43)}\n`);
    await stops(/43 characters of base64url/);
    writeFileSync(w.keyPath, '');
    await stops(/43 characters of base64url/);
    w.settings.upstream.oauth.key = { file: 'secrets/no-such-key' };
    await stops(/upstream\.oauth\.key: the file could not be read/);
    w.settings.upstream.oauth.key = { env: 'PROVARED_TEST_NO_SUCH_VARIABLE' };
    await stops(/the variable PROVARED_TEST_NO_SUCH_VARIABLE is not set/);
    // The key from a variable of the environment opens it.
    process.env.PROVARED_TEST_UPSTREAM_KEY = key.trim();
    w.settings.upstream.oauth.key = { env: 'PROVARED_TEST_UPSTREAM_KEY' };
    await reopen(w);
    assert.equal(await account(w, 'beta'), 'account-two');
  } finally {
    delete process.env.PROVARED_TEST_UPSTREAM_KEY;
    await w.close();
  }
});

test('renewal: before the access token ends, once for each agent however many calls wait, with the new refresh token written to the file', async () => {
  const w = await upstreamWorld({ cfg: { expiresIn: 30 } });
  try {
    await connectAgent(w, 'alpha');
    // Past half the token's life: the next call renews it (X530).
    w.clock.offset = 20_000;
    const before = held(w).agents.alpha.refresh;
    // The renewal is slow, and gives a token of an hour: a call and two lists at once wait for the one renewal. With a refresh token rotated at each use, a second renewal with the same refresh token would be refused.
    Object.assign(w.stand.cfg, { tokenDelay: 300, expiresIn: 3600 });
    const answers = await Promise.all([call(w, 'alpha', 'echo', {}), request(w, 'alpha', 'tools/list'), request(w, 'alpha', 'tools/list')]);
    assert.equal(JSON.parse(resultText(answers[0])).account, 'account-one');
    for (const r of answers.slice(1)) assert.equal(r.json?.result?.tools?.[0]?.name, 'echo', r.body);
    assert.equal(w.stand.refreshed, 1, 'one renewal for the three');
    const after = held(w).agents.alpha;
    assert.notEqual(after.refresh, before, 'the new refresh token is in the file');
    assert.ok(w.stand.refresh.has(after.refresh));
    assert.equal(events(w, 'upstream-refreshed').length, 1);
    // A token with time left is not renewed.
    w.stand.cfg.tokenDelay = 0;
    await call(w, 'alpha', 'echo', {});
    assert.equal(w.stand.refreshed, 1);
    // A provider that does not rotate: the old refresh token is kept.
    w.stand.cfg.rotate = false;
    w.clock.offset = 3600 * 1000;
    const kept = held(w).agents.alpha.refresh;
    await call(w, 'alpha', 'echo', {});
    assert.equal(held(w).agents.alpha.refresh, kept);
  } finally {
    await w.close();
  }
});

test('a refused token (X479): renewed once and sent once more; a renewal that fails otherwise keeps the tokens; invalid_grant, or no refresh token, waits for the owner', async () => {
  const w = await upstreamWorld();
  try {
    await connectAgent(w, 'alpha');
    w.stand.revokeAccess('account-one');
    const posts = () => w.stand.seen.filter((s) => s.url === w.stand.url && s.method === 'POST').length;
    const before = posts();
    const r = await call(w, 'alpha', 'echo', { once: true });
    assert.equal(JSON.parse(resultText(r)).account, 'account-one');
    assert.equal(w.stand.refreshed, 1);
    assert.equal(posts() - before, 2, 'the call went once refused and once taken');
    // A second 401, to the renewed token: no second renewal and no third sending; the agent is told the credential was refused.
    w.stand.cfg.refuseAll = true;
    const twice = posts();
    const refusedTwice = await call(w, 'alpha', 'echo', {});
    assert.match(JSON.stringify(refusedTwice.json), /The upstream refused the executor's credential \(HTTP 401\)/);
    assert.equal(w.stand.refreshed, 2);
    assert.equal(posts() - twice, 2);
    w.stand.cfg.refuseAll = false;
    // The provider fails (500): the tokens are kept, and the agent is told the upstream refused the credential.
    w.stand.revokeAccess('account-one');
    Object.assign(w.stand.cfg, { refreshError: 'server_error', refreshStatus: 500 });
    const failed = await call(w, 'alpha', 'echo', {});
    assert.match(JSON.stringify(failed.json), /The upstream refused the executor's credential/);
    assert.ok(events(w, 'upstream-refresh-failed').some((e) => e.agent === 'alpha' && e.code === 'server_error'));
    assert.ok(held(w).agents.alpha, 'the tokens are kept');
    // invalid_grant: the agent's tokens go, from memory and from the file, and the owner is needed.
    Object.assign(w.stand.cfg, { refreshError: 'invalid_grant', refreshStatus: 400 });
    await call(w, 'alpha', 'echo', {});
    assert.ok(events(w, 'upstream-needs-owner').some((e) => e.agent === 'alpha'));
    assert.equal(held(w).agents.alpha, undefined);
    assert.match(JSON.stringify((await call(w, 'alpha', 'echo', {})).json), /the owner must connect it/);
    // No refresh token: a 401 waits for the owner at once, with no renewal tried.
    Object.assign(w.stand.cfg, { refreshError: null, giveRefresh: false });
    await connectAgent(w, 'beta', 'account-two');
    const renewals = w.stand.refreshed;
    w.stand.revokeAccess('account-two');
    await call(w, 'beta', 'echo', {});
    assert.equal(w.stand.refreshed, renewals);
    assert.ok(events(w, 'upstream-needs-owner').some((e) => e.agent === 'beta'));
  } finally {
    await w.close();
  }
});

test('a refusal for scope (X480): the agent is told to have the owner connect again, the log says so, and the next connection asks for the scope granted and the one named', async () => {
  const w = await upstreamWorld({ cfg: { asScopes: ['read', 'write'] }, oauth: { scope: 'read' } });
  try {
    await connectAgent(w, 'alpha');
    w.stand.cfg.insufficient = 'echo';
    const r = await call(w, 'alpha', 'echo', {});
    assert.match(JSON.stringify(r.json), /needs a wider scope for this agent/);
    assert.ok(events(w, 'upstream-scope-needed').some((e) => e.agent === 'alpha' && e.kept === true));
    w.stand.cfg.insufficient = null;
    // The next page: two links for alpha, the settings' scope and, chosen apart, the wider one, its extra names shown (X518); one for beta.
    const page = await beginConnect(w, 'alpha');
    assert.deepEqual(page.links.map((l) => `${l.agent} ${l.kind} ${l.to.searchParams.get('scope')}`), ['alpha settings read', 'alpha wider read write', 'beta settings read']);
    assert.match(page.body, /asking for more: write/);
    // The settings' link asks for no more than the settings, and taking it ends the other.
    const plain = await send('GET', (await atProvider(w, page.to)).href);
    assert.equal(plain.status, 200, plain.body);
    assert.equal(w.stand.authorize.at(-1).scope, 'read');
    const wider = await send('GET', (await atProvider(w, page.links[1].to)).href);
    assert.equal(wider.status, 400, 'the other link of the agent ended');
    // The new connection holds nothing more: the wider link comes again only after another refusal.
    assert.deepEqual((await beginConnect(w, 'alpha')).links.map((l) => l.kind), ['settings', 'settings']);
    w.stand.cfg.insufficient = 'echo';
    await call(w, 'alpha', 'echo', {});
    w.stand.cfg.insufficient = null;
    const c = await connectAgent(w, 'alpha', 'account-one', { kind: 'wider' });
    assert.equal(c.begun.to.searchParams.get('scope'), 'read write');
    assert.equal(held(w).agents.alpha.scopeNeeded, null);
    // What a refusal names is kept to 1,024 characters (X518): a longer one is not kept, and the log says so.
    const names = (from) => Array.from({ length: 40 }, (_, i) => `scope-name-${from + i}`).join(' ');
    assert.ok(names(0).length < 1024 && `${names(0)} ${names(40)}`.length > 1024);
    w.stand.cfg.insufficient = 'echo';
    w.stand.cfg.insufficientScope = names(0);
    await call(w, 'alpha', 'echo', {});
    assert.equal(held(w).agents.alpha.scopeNeeded, names(0));
    w.stand.cfg.insufficientScope = names(40);
    await call(w, 'alpha', 'echo', {});
    assert.equal(held(w).agents.alpha.scopeNeeded, names(0), 'not taken past 1,024 characters');
    assert.ok(events(w, 'upstream-scope-needed').some((e) => e.kept === false));
    delete w.stand.cfg.insufficientScope;
    w.stand.cfg.insufficient = null;
    // An agent's own scope comes before the settings'.
    w.settings.agents.beta.upstreamScope = 'beta-only';
    await reopen(w);
    const d = await connectAgent(w, 'beta', 'account-two');
    assert.equal(d.begun.to.searchParams.get('scope'), 'beta-only');
  } finally {
    await w.close();
  }
});

test('two agents, two accounts: each call carries its own agent\'s token, and no upstream session passes from one agent to the other, or from one connection to the next', async () => {
  const w = await upstreamWorld();
  try {
    await connectAgent(w, 'alpha', 'account-one');
    await connectAgent(w, 'beta', 'account-two');
    assert.equal(await account(w, 'alpha'), 'account-one');
    assert.equal(await account(w, 'beta'), 'account-two');
    const session = await beginSession(w, 'alpha');
    assert.match(session, /^sess-account-one-/);
    const meta = { 'mcp-session-id': session };
    const init = { jsonrpc: '2.0', id: 'x', method: 'tools/list' };
    assert.equal((await post(w, 'alpha', init, { headers: meta })).status, 200);
    assert.equal((await post(w, 'beta', init, { headers: meta })).status, 404, 'another agent\'s session');
    // A new connection for alpha, with another account: the session begun under the one before is not used.
    await connectAgent(w, 'alpha', 'account-three');
    assert.equal((await post(w, 'alpha', init, { headers: meta })).status, 404);
    assert.equal(await account(w, 'alpha'), 'account-three');
    assert.equal(await account(w, 'beta'), 'account-two');
  } finally {
    await w.close();
  }
});

test('every token and secret is taken out of what goes to every agent, an access token of another agent too', async () => {
  const w = await upstreamWorld({ cfg: { dcrSecret: true } });
  try {
    await connectAgent(w, 'alpha', 'account-one');
    await connectAgent(w, 'beta', 'account-two');
    w.stand.cfg.echo = 'secrets';
    for (const agent of ['alpha', 'beta']) {
      const r = await call(w, agent, 'echo', {});
      assert.equal(r.status, 200);
      for (const t of w.stand.given) assert.ok(!r.body.includes(t), `${agent}: ${t.slice(0, 6)}… is taken out`);
      assert.ok(r.body.includes(CREDENTIAL_REMOVED));
    }
    w.stand.cfg.echo = 'header';
    const r = await call(w, 'alpha', 'echo', {});
    assert.match(JSON.parse(resultText(r)).echoed, new RegExp(`^Bearer ${CREDENTIAL_REMOVED.replace(/[[\]]/g, '\\$&')}$`));
    for (const e of w.logs) for (const t of w.stand.given) assert.ok(!JSON.stringify(e).includes(t), 'no token in the log');
  } finally {
    await w.close();
  }
});

test('a write of the tokens file that fails at a renewal: the new tokens are used all the same, the write is tried again each second, and the close says where it never was', async () => {
  const w = await upstreamWorld({ cfg: { expiresIn: 30 } });
  try {
    await connectAgent(w, 'alpha');
    // Past half the token's life: the next call renews it (X530).
    w.clock.offset = 20_000;
    const unblock = blockTokens(w);
    assert.equal(await account(w, 'alpha'), 'account-one');
    assert.equal(w.stand.refreshed, 1);
    assert.ok(events(w, 'upstream-tokens-not-written').some((e) => e.agent === 'alpha'));
    const inFile = held(w).agents.alpha.refresh;
    assert.ok(!w.stand.refresh.has(inFile), 'the file still holds the spent refresh token');
    // Used all the same: the next call, past half the new token's life, renews with the new refresh token, which the provider takes.
    w.clock.offset = 40_000;
    assert.equal(await account(w, 'alpha'), 'account-one');
    assert.equal(w.stand.refreshed, 2);
    unblock();
    await until(() => events(w, 'upstream-tokens-written').length > 0, { timeout: WRITE_RETRY * 4 + 2000 });
    assert.ok(w.stand.refresh.has(held(w).agents.alpha.refresh), 'the file has caught up');
    assert.equal((await w.executor.close()).tokensNotWritten, false);
    w.executor = null;
    await reopen(w);
    blockTokens(w);
    await call(w, 'alpha', 'echo', {});
    assert.equal((await w.executor.close()).tokensNotWritten, true);
    w.executor = null;
  } finally {
    await w.close();
  }
});

test('the settings: upstream.oauth needs the executor\'s own oauth and a key, and is not beside a credential; members not known are set aside; upstreamScope only with it', async () => {
  const w = await upstreamWorld({ open: false });
  try {
    const problems = (change) => {
      const config = structuredClone(w.settings);
      change(config);
      return readHttpSettings(config, w.folder);
    };
    assert.deepEqual(problems(() => {}).problems, []);
    assert.ok(problems((c) => (c.upstream.credential = { file: 'secrets/upstream' })).problems.some((p) => p.startsWith('upstream.oauth: is given beside upstream.credential')));
    assert.ok(problems((c) => delete c.oauth).problems.some((p) => p.startsWith('upstream.oauth: needs the executor\'s own "oauth" settings')));
    assert.ok(problems((c) => delete c.upstream.oauth.key).problems.some((p) => p.startsWith('upstream.oauth.key: must be named')));
    assert.ok(problems((c) => (c.upstream.oauth.key = 'the-key-itself')).problems.some((p) => p.startsWith('upstream.oauth.key: must be')));
    assert.ok(problems((c) => (c.upstream.oauth.client = { id: 'x', auth: 'client_secret_basic' })).problems.some((p) => p.startsWith('upstream.oauth.client.secret: must be named')));
    assert.ok(problems((c) => (c.upstream.oauth.client = { id: 'x', secret: { file: 's' }, auth: 'none' })).problems.some((p) => p.startsWith('upstream.oauth.client.auth')));
    assert.ok(problems((c) => (c.upstream.oauth.scope = 'two  spaces')).problems.some((p) => p.startsWith('upstream.oauth.scope')));
    assert.ok(problems((c) => (c.upstream.oauth.issuer = 'ftp://as.example')).problems.some((p) => p.startsWith('upstream.oauth.issuer')));
    const withMore = problems((c) => (c.upstream.oauth.colour = 'red'));
    assert.ok(withMore.warnings.includes('upstream.oauth.colour: not a setting; set aside.'));
    const keyInside = problems((c) => (c.upstream.oauth.key = { file: 'data/key' }));
    assert.ok(keyInside.warnings.some((x) => x.startsWith('upstream.oauth.key: the key file is in the folder of the tokens file')));
    const scoped = problems((c) => (c.agents.alpha.upstreamScope = 'read'));
    assert.equal(scoped.settings.agents.get('alpha').upstreamScope, 'read');
    const noOAuth = problems((c) => {
      delete c.upstream.oauth;
      c.agents.alpha.upstreamScope = 'read';
    });
    assert.ok(noOAuth.warnings.includes('agents.alpha.upstreamScope: a setting only with upstream.oauth; set aside.'));
    assert.equal(problems(() => {}).settings.upstream.oauth.tokens, join(w.folder, 'data', 'upstream-tokens.json'), 'beside the state file by default');
  } finally {
    await w.close();
  }
});

test('"check" names each agent\'s connection; "upstream --new-key", "--forget" and "--discover", on the stand-ins', async () => {
  const w = await upstreamWorld({ cfg: { prmAt: 'none', rsMetadata: true } });
  try {
    await connectAgent(w, 'alpha');
    await w.executor.close();
    w.executor = null;
    const report = await checkHttpConfig(w.settings, w.folder);
    assert.deepEqual(report.problems, []);
    const a = report.upstreamOAuth.agents.alpha;
    assert.equal(a.connected, true);
    assert.equal(a.registration, 'registered');
    assert.equal(a.refreshToken, true);
    assert.match(a.resourceMetadata, /origin was used/);
    assert.deepEqual(report.upstreamOAuth.agents.beta, { connected: false });

    // --new-key: a new file, 43 characters and a line break; an existing file is refused.
    const keyAt = join(w.folder, 'secrets', 'new.key');
    const made = await run(['upstream', '--new-key', keyAt], w.folder);
    assert.equal(made.code, 0, made.stderr);
    assert.match(readFileSync(keyAt, 'utf8'), /^[A-Za-z0-9_-]{43}\n$/);
    assert.doesNotThrow(() => readTokensKey({ file: keyAt }));
    const again = await run(['upstream', '--new-key', keyAt], w.folder);
    assert.equal(again.code, 2);
    assert.match(again.stderr, /exists/);

    // --discover, from the settings: nothing registered, the steps and the plan printed.
    const registered = w.stand.registered;
    const found = await run(['upstream', '--discover', '--config', w.configPath], w.folder);
    assert.equal(found.code, 0, found.stderr + found.stdout);
    assert.match(found.stdout, /No resource metadata was found/);
    assert.match(found.stdout, /registration: dynamic registration, kept from before/);
    assert.equal(w.stand.registered, registered);
    // With --url and --issuer, without settings; and a refusal, with code 1.
    const byUrl = await run(['upstream', '--discover', '--url', w.stand.url, '--issuer', w.stand.issuer()], w.folder);
    assert.equal(byUrl.code, 0, byUrl.stdout);
    assert.ok(byUrl.stdout.includes(`issuer: "${w.stand.issuer()}"`), byUrl.stdout);
    w.stand.cfg.pkce = ['plain'];
    const refused = await run(['upstream', '--discover', '--url', w.stand.url], w.folder);
    assert.equal(refused.code, 1);
    assert.match(refused.stdout, /Refused: .*PKCE/);

    // --forget alpha: its tokens go, the registration stays.
    writeFileSync(w.configPath, JSON.stringify(w.settings));
    const forgot = await run(['upstream', '--forget', 'alpha', '--config', w.configPath], w.folder);
    assert.equal(forgot.code, 0, forgot.stderr);
    const left = held(w);
    assert.equal(left.agents.alpha, undefined);
    assert.equal(Object.keys(left.clients).length, 1);
    // With a key that does not open the file: with an agent named, nothing is done, code 1, the reason said (X516); with none, the file goes whole.
    writeFileSync(w.keyPath, `${Buffer.alloc(32, 9).toString('base64url')}\n`);
    const before = readFileSync(w.tokensPath);
    const one = await run(['upstream', '--forget', 'beta', '--config', w.configPath], w.folder);
    assert.equal(one.code, 1, one.stdout);
    assert.match(one.stderr, /the key does not open the file/);
    assert.match(one.stderr, /nothing was done/);
    assert.ok(readFileSync(w.tokensPath).equals(before), 'left byte for byte');
    const whole = await run(['upstream', '--forget', '--config', w.configPath], w.folder);
    assert.equal(whole.code, 0, whole.stderr);
    assert.match(whole.stdout, /taken away whole/);
    assert.equal(existsSync(w.tokensPath), false);
  } finally {
    await w.close();
  }
});
