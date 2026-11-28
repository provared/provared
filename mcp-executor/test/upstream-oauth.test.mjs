// OAuth towards the upstream (DESIGN.md, section 15): the connection page,
// discovery, the three ways of registering, the request to the provider and
// its answer. Against a stand-in MCP server and a stand-in authorisation
// server on the local address (upstream-world.mjs). Nothing leaves this
// computer.

import './local-library.mjs'; // first: "provared" is this repository's own library
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';

const { call } = await import('./http-world.mjs');
const { reopen, send } = await import('./oauth-world.mjs');
const { CONNECT_LIFE } = await import('../upstream-oauth.mjs');
const { OWNER_WORD, upstreamWorld, connectPage, beginConnect, atProvider, connectAgent, resultText } = await import('./upstream-world.mjs');

const events = (w, name) => w.logs.filter((e) => e.event === name);

test('the whole flow, with dynamic registration: the page, the owner, the provider, the callback, a call with the agent\'s own token; an agent not connected reaches nothing', async () => {
  const w = await upstreamWorld({ cfg: { asScopes: ['read', 'offline_access'], prmScopes: ['read'] } });
  try {
    const listening = events(w, 'upstream-oauth')[0];
    assert.equal(listening.page, `${w.issuer}/oauth/upstream`);
    assert.deepEqual(listening.notConnected, ['alpha', 'beta']);
    const asked = w.stand.seen.length;
    const page = await connectPage(w);
    assert.equal(page.status, 200, page.body);
    // Before the owner's check: no request to anyone, and the form goes to the executor alone (X485).
    assert.equal(w.stand.seen.length, asked, 'the page asks nothing of the upstream or its provider');
    assert.match(page.headers['content-security-policy'], /default-src 'none'.*form-action 'self'; frame-ancestors 'none'/);
    assert.equal(page.headers['x-frame-options'], 'DENY');
    assert.equal(page.headers['referrer-policy'], 'same-origin');
    assert.match(page.body, /<form method="post" action="\/oauth\/upstream">/);
    assert.match(page.body, /value="approve">Continue</);

    const b = await beginConnect(w, 'alpha', { request: page.request });
    assert.equal(b.status, 200, b.body);
    assert.match(b.headers['content-security-policy'], /form-action 'self'; /);
    assert.equal(b.headers['cache-control'], 'no-store');
    // A link for each agent, the provider's issuer and the scope named on the page.
    assert.deepEqual(b.links.map((l) => `${l.agent} ${l.kind}`), ['alpha settings', 'beta settings']);
    assert.ok(b.body.includes(`whose issuer is ${w.stand.issuer()}`), b.body);
    assert.match(b.body, /Not connected\./);
    assert.match(b.body, /scope asked for: read offline_access/);
    assert.notEqual(b.links[0].to.searchParams.get('state'), b.links[1].to.searchParams.get('state'));
    assert.notEqual(b.links[0].to.searchParams.get('code_challenge'), b.links[1].to.searchParams.get('code_challenge'));
    assert.equal(`${b.to.origin}${b.to.pathname}`, `${w.stand.as.base}/authorize`);
    const p = Object.fromEntries(b.to.searchParams);
    assert.equal(p.response_type, 'code');
    assert.equal(p.client_id, 'dyn-client-1');
    assert.equal(p.redirect_uri, `${w.issuer}/oauth/upstream/callback`);
    assert.equal(p.code_challenge_method, 'S256');
    assert.match(p.code_challenge, /^[A-Za-z0-9_-]{43}$/);
    assert.match(p.state, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(p.resource, w.stand.url);
    // The resource's scopes_supported, with offline_access because the server offers it (X474).
    assert.equal(p.scope, 'read offline_access');
    // Dynamic registration: one POST with the members of X473 and application_type "web".
    assert.equal(w.stand.registered, 1);
    assert.deepEqual(w.stand.registration, { client_name: w.settings.name, redirect_uris: [`${w.issuer}/oauth/upstream/callback`], grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], token_endpoint_auth_method: 'none', application_type: 'web' });

    const back = await atProvider(w, b.to, 'account-one');
    const done = await send('GET', back.href);
    assert.equal(done.status, 200, done.body);
    assert.match(done.body, /Agent alpha is connected to the upstream/);
    assert.match(done.body, /Scope: read offline_access/);
    assert.match(done.body, /a refresh token is held/);
    const tokenRequest = w.stand.tokenRequests.at(-1).form;
    assert.equal(tokenRequest.grant_type, 'authorization_code');
    assert.equal(tokenRequest.resource, w.stand.url);
    assert.equal(tokenRequest.redirect_uri, `${w.issuer}/oauth/upstream/callback`);
    assert.equal(tokenRequest.client_id, 'dyn-client-1');
    assert.ok(events(w, 'upstream-connected').some((e) => e.agent === 'alpha' && e.registration === 'registered' && e.scope === 'read offline_access'));

    const r = await call(w, 'alpha', 'echo', { n: 1 });
    assert.equal(r.status, 200, r.body);
    assert.equal(JSON.parse(resultText(r)).account, 'account-one');
    // The tokens file is encrypted: no token in it, in the form of X477.
    const file = readFileSync(w.tokensPath, 'utf8');
    assert.deepEqual(Object.keys(JSON.parse(file)).sort(), ['data', 'nonce', 'v']);
    for (const t of w.stand.given) assert.ok(!file.includes(t), 'no token in the file as text');

    // An agent with no connection: no call to the upstream, a 502-like refusal that names the page, and the log says so.
    const seen = w.stand.seen.length;
    const other = await call(w, 'beta', 'echo', {});
    assert.match(JSON.stringify(other.json), /the owner must connect it, at http:\/\/127\.0\.0\.1:\d+\/oauth\/upstream/);
    assert.equal(w.stand.seen.length, seen, 'nothing was sent to the upstream');
    assert.ok(events(w, 'upstream-not-connected').some((e) => e.agent === 'beta'));

    // The second agent uses the same registration: the client is the executor (X468, X473).
    await connectAgent(w, 'beta', 'account-two');
    assert.equal(w.stand.registered, 1);
    assert.equal(JSON.parse(resultText(await call(w, 'beta', 'echo', {}))).account, 'account-two');
    // Kept across a start.
    await reopen(w);
    assert.equal(JSON.parse(resultText(await call(w, 'alpha', 'echo', {}))).account, 'account-one');
    assert.deepEqual(events(w, 'upstream-oauth')[0].connected, ['alpha', 'beta']);
  } finally {
    await w.close();
  }
});

test('registered by hand: client_secret_basic, client_secret_post and none, each sent its own way, and nothing registered', async () => {
  for (const method of ['client_secret_basic', 'client_secret_post', 'none']) {
    const secret = method === 'none' ? null : 'hand-made-client-secret-0123456789';
    const w = await upstreamWorld({ open: false, cfg: { authMethods: ['client_secret_post'] }, oauth: { client: { id: 'hand-client', ...(secret ? { secret: { file: 'secrets/client' }, auth: method } : {}) } } });
    try {
      if (secret) writeFileSync(join(w.folder, 'secrets', 'client'), `${secret}\n`);
      w.stand.clients.set('hand-client', { secret, auth: method });
      await reopen(w);
      await connectAgent(w, 'alpha');
      assert.equal(w.stand.registered, 0, method);
      const t = w.stand.tokenRequests.at(-1);
      assert.equal(t.form.client_id, 'hand-client');
      if (method === 'client_secret_basic') {
        assert.equal(t.authorization, `Basic ${Buffer.from(`hand-client:${secret}`).toString('base64')}`);
        assert.equal(t.form.client_secret, undefined);
      } else if (method === 'client_secret_post') {
        assert.equal(t.form.client_secret, secret);
        assert.equal(t.authorization, null);
      } else {
        assert.equal(t.form.client_secret, undefined);
        assert.equal(t.authorization, null);
      }
      assert.ok(events(w, 'upstream-connected').some((e) => e.registration === 'settings'));
      assert.equal(JSON.parse(resultText(await call(w, 'alpha', 'echo', {}))).account, 'account-one', method);
    } finally {
      await w.close();
    }
  }
});

test('a Client ID Metadata Document, served by the executor, where the server says it takes one; nothing registered', async () => {
  const w = await upstreamWorld({ cfg: { cimd: true } });
  try {
    const doc = await send('GET', `${w.issuer}/oauth/upstream/client`);
    assert.equal(doc.status, 200);
    assert.equal(doc.headers['cache-control'], 'max-age=3600');
    assert.deepEqual(JSON.parse(doc.body), { client_id: `${w.issuer}/oauth/upstream/client`, client_name: w.settings.name, redirect_uris: [`${w.issuer}/oauth/upstream/callback`], grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], token_endpoint_auth_method: 'none' });
    const c = await connectAgent(w, 'alpha');
    assert.equal(c.begun.to.searchParams.get('client_id'), `${w.issuer}/oauth/upstream/client`);
    assert.equal(w.stand.registered, 0);
    assert.ok(events(w, 'upstream-connected').some((e) => e.registration === 'document'));
  } finally {
    await w.close();
  }
});

test('dynamic registration: kept and used again, across a start; registered again after the token endpoint answers invalid_client', async () => {
  const w = await upstreamWorld({ cfg: { dcrSecret: true } });
  try {
    await connectAgent(w, 'alpha');
    assert.equal(w.stand.registered, 1);
    // The secret the registration gave is sent by its method (client_secret_basic).
    assert.match(w.stand.tokenRequests.at(-1).authorization, /^Basic /);
    await reopen(w);
    await connectAgent(w, 'beta', 'account-two');
    assert.equal(w.stand.registered, 1, 'the registration kept in the file is used again');
    // The provider forgets the client: the code is refused with invalid_client, and the next connection registers again.
    w.stand.clients.clear();
    const b = await beginConnect(w, 'alpha');
    const back = await atProvider(w, b.to);
    const failed = await send('GET', back.href);
    assert.equal(failed.status, 502);
    assert.match(failed.body, /invalid_client/);
    assert.match(failed.body, /registers itself again/);
    await connectAgent(w, 'alpha');
    assert.equal(w.stand.registered, 2);
    assert.equal(JSON.parse(resultText(await call(w, 'alpha', 'echo', {}))).account, 'account-one');
  } finally {
    await w.close();
  }
});

test('where the provider offers no way to register and the settings name no client, the page says to register by hand, with the callback address and the setting', async () => {
  const w = await upstreamWorld({ cfg: { dcr: false } });
  try {
    const b = await beginConnect(w, 'alpha');
    assert.equal(b.status, 502);
    assert.match(b.body, /registered by hand at the provider/);
    assert.ok(b.body.includes(`${w.issuer}/oauth/upstream/callback`));
    assert.match(b.body, /upstream\.oauth\.client/);
  } finally {
    await w.close();
  }
});

test('the resource\'s metadata: named by the 401, at the path-inserted address, at the root only; and none at all, with the server\'s metadata at the upstream\'s origin', async () => {
  for (const prmAt of ['named', 'inserted', 'root']) {
    const w = await upstreamWorld({ cfg: { prmAt } });
    try {
      await connectAgent(w, 'alpha');
      assert.equal(JSON.parse(resultText(await call(w, 'alpha', 'echo', {}))).account, 'account-one', prmAt);
      if (prmAt === 'root') assert.equal(w.stand.hits.get(`${w.stand.rs.base}/.well-known/oauth-protected-resource/mcp`), 1, 'the path-inserted address is tried first, once, after the owner\'s check');
    } finally {
      await w.close();
    }
  }
  const w = await upstreamWorld({ cfg: { prmAt: 'none', rsMetadata: true } });
  try {
    const c = await connectAgent(w, 'alpha');
    assert.equal(c.begun.to.searchParams.get('resource'), w.stand.url, 'the resource sent is the upstream\'s address');
    assert.ok(events(w, 'upstream-page-shown').some((e) => e.resourceMetadata === 'origin'));
    assert.equal(JSON.parse(resultText(await call(w, 'alpha', 'echo', {}))).account, 'account-one');
  } finally {
    await w.close();
  }
});

test('the issuer: settable where the upstream\'s host names another; one whose metadata names another issuer is refused, and the next address is not tried', async () => {
  // The MCP server's host publishes server metadata whose issuer is another address: refused.
  const w = await upstreamWorld({ cfg: { prmAt: 'none', rsMetadata: true, rsMetadataIssuer: 'https://login.example' } });
  try {
    const page = await beginConnect(w, 'alpha');
    assert.equal(page.status, 502);
    assert.match(page.body, /names the issuer &#34;https:\/\/login\.example&#34;/);
    assert.equal(w.stand.hits.get(`${w.stand.rs.base}/.well-known/openid-configuration`), undefined, 'the next address is not tried');
    // With the provider's real issuer named in the settings, its own metadata is used.
    w.settings.upstream.oauth.issuer = w.stand.issuer();
    await reopen(w);
    await connectAgent(w, 'alpha');
    assert.equal(JSON.parse(resultText(await call(w, 'alpha', 'echo', {}))).account, 'account-one');
  } finally {
    await w.close();
  }
  // Where the resource's metadata names servers, the issuer set must be one of them.
  const v = await upstreamWorld({ oauth: { issuer: 'https://not-listed.example' } });
  try {
    const page = await beginConnect(v, 'alpha');
    assert.equal(page.status, 502);
    assert.match(page.body, /is not one of the servers/);
  } finally {
    await v.close();
  }
  // An issuer with a path: the metadata at RFC 8414's path-inserted address, at OpenID Connect's, or after the path; a wrong issuer at the first stops the search.
  for (const metadataAt of ['oauth', 'oidc', 'oidc-suffix']) {
    const x = await upstreamWorld({ cfg: { issuerPath: '/tenant/one', metadataAt } });
    try {
      await connectAgent(x, 'alpha');
      assert.equal(x.stand.hits.get(`${x.stand.as.base}${x.stand.metadataPaths()[0]}`), 1, metadataAt);
    } finally {
      await x.close();
    }
  }
  const y = await upstreamWorld({ cfg: { issuerPath: '/mcp', metadataAt: 'all', metaIssuer: `http://127.0.0.1:1/mcp` } });
  try {
    const page = await beginConnect(y, 'alpha');
    assert.equal(page.status, 502);
    assert.equal(y.stand.hits.get(`${y.stand.as.base}/.well-known/oauth-authorization-server/mcp`), 1);
    assert.equal(y.stand.hits.get(`${y.stand.as.base}/.well-known/openid-configuration/mcp`), undefined, 'the next address is not tried in its place');
  } finally {
    await y.close();
  }
});

test('PKCE: absent, or without S256, is refused; S256 beside plain is taken', async () => {
  for (const pkce of [null, ['plain']]) {
    const w = await upstreamWorld({ cfg: { pkce } });
    try {
      const page = await beginConnect(w, 'alpha');
      assert.equal(page.status, 502);
      assert.match(page.body, /does not offer PKCE with S256/);
    } finally {
      await w.close();
    }
  }
  const w = await upstreamWorld({ cfg: { pkce: ['plain', 'S256'] } });
  try {
    const c = await connectAgent(w, 'alpha');
    assert.equal(c.begun.to.searchParams.get('code_challenge_method'), 'S256');
  } finally {
    await w.close();
  }
});

test('the resource: sent as the metadata writes it, on the request and both token requests; a closing slash is the same resource; another path is not', async () => {
  const w = await upstreamWorld({ cfg: { resource: null, expiresIn: 30 } });
  try {
    w.stand.cfg.resource = `${w.stand.url}/`;
    const c = await connectAgent(w, 'alpha');
    assert.equal(c.begun.to.searchParams.get('resource'), `${w.stand.url}/`);
    // Past half the access token's life: the call renews it first, with the same resource (X530).
    w.clock.offset = 20_000;
    assert.equal((await call(w, 'alpha', 'echo', {})).status, 200);
    const sent = w.stand.tokenRequests.map((t) => [t.form.grant_type, t.form.resource]);
    assert.deepEqual(sent, [['authorization_code', `${w.stand.url}/`], ['refresh_token', `${w.stand.url}/`]]);
    assert.equal(w.stand.tokenRequests[1].form.scope, undefined, 'no scope on a renewal');
    w.stand.cfg.resource = `${w.stand.rs.base}/other`;
    await reopen(w);
    const page = await beginConnect(w, 'alpha');
    assert.equal(page.status, 502);
    assert.match(page.body, /which is not the upstream&#39;s address/);
  } finally {
    await w.close();
  }
});

test('state: an unknown, a spent and an expired one are refused, and nothing is sent to the provider; a parameter given twice is refused', async () => {
  const w = await upstreamWorld();
  try {
    const cb = `${w.issuer}/oauth/upstream/callback`;
    const before = w.stand.tokenRequests.length;
    const unknown = await send('GET', `${cb}?code=x&state=not-one&iss=${encodeURIComponent(w.stand.issuer())}`);
    assert.equal(unknown.status, 400);
    assert.match(unknown.body, /not one the executor waits for/);
    const c = await connectAgent(w, 'alpha');
    const again = await send('GET', c.back.href);
    assert.equal(again.status, 400, 'spent');
    const b = await beginConnect(w, 'beta');
    const back = await atProvider(w, b.to);
    w.clock.offset = CONNECT_LIFE + 1000;
    const late = await send('GET', back.href);
    assert.equal(late.status, 400, 'expired');
    w.clock.offset = 0;
    assert.equal(w.stand.tokenRequests.length, before + 1, 'only the good answer was traded');
    const b2 = await beginConnect(w, 'beta');
    const back2 = await atProvider(w, b2.to);
    const twice = await send('GET', `${back2.href}&code=another`);
    assert.equal(twice.status, 400);
    assert.match(twice.body, /names code more than once/);
    // A new page ends the links of the one before; each of its own links waits, one for each agent.
    const first = await atProvider(w, (await beginConnect(w, 'beta')).to);
    const later = await beginConnect(w, 'beta');
    const forAlpha = await atProvider(w, later.links.find((l) => l.agent === 'alpha').to);
    const second = await atProvider(w, later.to);
    assert.equal((await send('GET', first.href)).status, 400, 'ended by the later page');
    assert.equal((await send('GET', second.href)).status, 200);
    assert.equal((await send('GET', forAlpha.href)).status, 200);
    // The callback takes GET alone: a HEAD spends nothing (X520).
    const third = await atProvider(w, (await beginConnect(w, 'beta')).to);
    assert.equal((await send('HEAD', third.href)).status, 405);
    assert.equal((await send('GET', third.href)).status, 200, 'the state is still waiting after the HEAD');
  } finally {
    await w.close();
  }
});

test('iss (RFC 9207): absent where the server says it sends it, or another issuer, is refused, on success and on an error answer; absent where the server does not say so is taken; an error is shown as text', async () => {
  const w = await upstreamWorld();
  try {
    for (const [sendIss, issAdvertised, error, status] of [[false, true, null, 400], ['other', false, null, 400], ['other', true, 'access_denied', 400], [false, true, 'access_denied', 400]]) {
      Object.assign(w.stand.cfg, { sendIss, issAdvertised, authorizeError: error });
      const b = await beginConnect(w, 'alpha');
      const back = await atProvider(w, b.to);
      const r = await send('GET', back.href);
      assert.equal(r.status, status);
      assert.match(r.body, sendIss === false ? /does not, so it is refused/ : /names another issuer/);
      assert.doesNotMatch(r.body, /access_denied/, 'the error is not shown where iss fails');
    }
    Object.assign(w.stand.cfg, { sendIss: false, issAdvertised: false, authorizeError: '<b>access_denied</b>' });
    const b = await beginConnect(w, 'alpha');
    const r = await send('GET', (await atProvider(w, b.to)).href);
    assert.equal(r.status, 400);
    assert.match(r.body, /&#60;b&#62;access_denied&#60;\/b&#62;/, 'the provider\'s error, as plain text');
    Object.assign(w.stand.cfg, { authorizeError: null });
    await connectAgent(w, 'alpha');
    assert.equal(JSON.parse(resultText(await call(w, 'alpha', 'echo', {}))).account, 'account-one');
  } finally {
    await w.close();
  }
});

test('documents: a redirection is never followed; one too large or not JSON is refused', async () => {
  for (const [cfg, words] of [[{ metaMode: 'big' }, /longer than 65536 bytes/], [{ metaMode: 'not-json' }, /not JSON/]]) {
    const w = await upstreamWorld({ cfg });
    try {
      const page = await beginConnect(w, 'alpha');
      assert.equal(page.status, 502);
      assert.match(page.body, words);
    } finally {
      await w.close();
    }
  }
  const w = await upstreamWorld({ cfg: { prmAt: 'named' } });
  try {
    // The resource's metadata address answers with a redirection to an address that would serve a good document.
    const at = `${w.stand.rs.base}/named-metadata`;
    w.stand.rs.server.removeAllListeners('request');
    w.stand.rs.server.on('request', (req, res) => {
      w.stand.seen.push({ url: `${w.stand.rs.base}${req.url}` });
      if (req.url === '/mcp') {
        res.writeHead(401, { 'www-authenticate': `Bearer resource_metadata="${at}"` });
        return res.end();
      }
      res.writeHead(302, { location: `${w.stand.rs.base}/elsewhere` });
      res.end();
    });
    const page = await beginConnect(w, 'alpha');
    assert.equal(page.status, 502);
    assert.match(page.body, /the answer was 302/);
    assert.ok(!w.stand.seen.some((s) => s.url.endsWith('/elsewhere')), 'not followed');
  } finally {
    await w.close();
  }
});

test('the connection page takes the owner\'s passkey alone: a check that says recovery, setup or plain true does not pass; the answer must come from the executor\'s own page', async () => {
  for (const said of [true, 'recovery', 'setup']) {
    const w = await upstreamWorld({ ownerCheck: { form: () => '', check: async () => said } });
    try {
      const b = await beginConnect(w, 'alpha');
      assert.equal(b.status, 403, String(said));
      assert.match(b.body, /takes the owner&#39;s passkey, and nothing else/);
      assert.equal(w.stand.registered, 0, 'nothing happened at the provider');
    } finally {
      await w.close();
    }
  }
  const w = await upstreamWorld();
  try {
    assert.equal((await beginConnect(w, 'alpha', { fields: { owner: 'wrong' } })).status, 403);
    assert.equal((await beginConnect(w, 'alpha', { origin: 'https://elsewhere.example' })).status, 403);
    assert.equal((await beginConnect(w, 'alpha', { origin: null })).status, 403);
    assert.equal(w.stand.seen.length, 0, 'no refused answer asked anything of the upstream or its provider');
    const page = await connectPage(w);
    assert.equal((await beginConnect(w, 'alpha', { request: page.request })).status, 200);
    assert.equal((await beginConnect(w, 'alpha', { request: page.request })).status, 400, 'a page is used once');
    // A client's request at the authorisation page is not one of this page's, and this page's is not one of that page's.
    const asClient = await send('POST', `${w.issuer}/oauth/authorize`, { headers: { 'content-type': 'application/x-www-form-urlencoded', origin: w.issuer }, body: new URLSearchParams({ request: (await connectPage(w)).request, agent: 'alpha', decision: 'approve', owner: OWNER_WORD }).toString() });
    assert.equal(asClient.status, 400);
  } finally {
    await w.close();
  }
});

test('with the executor\'s own check: no owner yet, the page says to set up the owner first; with one, the passkey connects, and a recovery code typed is not read, so not spent', async () => {
  const { softPasskey, sender, prove } = await import('./owner-world.mjs');
  const { setUp } = await import('../owner-steps.mjs');
  const { readHttpSettings } = await import('../http.mjs');
  const { makeOwnerSetup } = await import('../oauth.mjs');
  const w = await upstreamWorld({ ownerCheck: undefined, open: false });
  try {
    delete w.more.ownerCheck;
    await reopen(w);
    const none = await connectPage(w);
    assert.equal(none.status, 409);
    assert.match(none.body, /Set up the owner first/);
    await w.executor.close();
    w.executor = null;
    const made = makeOwnerSetup(readHttpSettings(w.settings, w.folder).settings);
    w.code = new URL(made.link).hash.slice(1);
    await reopen(w);
    const passkey = await softPasskey(w);
    const { recoveryCode } = await setUp({ passkey, code: w.code, send: sender(w) });
    const page = await connectPage(w);
    assert.equal(page.status, 200);
    assert.doesNotMatch(page.body, /owner_recovery/, 'no box for the recovery code');
    assert.match(page.body, /<script type="module" src="\/oauth\/owner\/page.js"><\/script>/);
    // The recovery code alone does not pass, and is not spent.
    const byCode = await beginConnect(w, 'alpha', { request: page.request, fields: { owner_recovery: recoveryCode } });
    assert.equal(byCode.status, 403);
    assert.notEqual(JSON.parse(readFileSync(w.statePath, 'utf8')).owner.recoverySpent, true);
    // The passkey: the page's own steps, the challenge sealed into this page's request.
    const fields = await prove(w, passkey)((await connectPage(w)).request);
    const b = await beginConnect(w, 'alpha', { request: fields.request, fields });
    assert.equal(b.status, 200, b.body);
    const r = await send('GET', (await atProvider(w, b.to)).href);
    assert.equal(r.status, 200, r.body);
  } finally {
    await w.close();
  }
});
