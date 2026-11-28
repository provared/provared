// The test worlds themselves (fix round 4): a world whose port another program took between freePort and the
// executor's listen is made again on another port, and a world whose opening fails is closed, so that what it
// opened cannot keep the test file from ending.

import './local-library.mjs'; // first: "provared" is this repository's own library
import assert from 'node:assert/strict';
import net from 'node:net';
import { test } from 'node:test';

const { oauthWorld, openOrClose } = await import('./oauth-world.mjs');

const taken = () => Object.assign(new Error('listen EADDRINUSE: address already in use'), { code: 'EADDRINUSE' });

test('openOrClose: a port taken is closed and tried again while tries are left; any other failure is closed and thrown', async () => {
  let closed = 0;
  const w = { tries: 2, close: async () => (closed += 1) };
  assert.equal(await openOrClose(w, async () => {}), false, 'opened: nothing more');
  assert.equal(closed, 0);
  assert.equal(await openOrClose(w, async () => { throw taken(); }), true, 'a port taken: another world');
  assert.equal(closed, 1, 'and this one closed');
  await assert.rejects(openOrClose({ ...w, tries: 1 }, async () => { throw taken(); }), /EADDRINUSE/, 'no try left: the failure');
  assert.equal(closed, 2);
  await assert.rejects(openOrClose(w, async () => { throw new Error('another failure'); }), /another failure/);
  assert.equal(closed, 3, 'closed whatever the failure');
});

test('oauthWorld: where the port it chose is taken before the executor listens, the world is made on another port', async () => {
  // Every port freePort gives is taken at once by this listener, the first time only, as another program might.
  const holder = net.createServer();
  const original = net.Server.prototype.close;
  let once = true;
  net.Server.prototype.close = function close(cb) {
    const port = this.address()?.port;
    const out = original.call(this, cb);
    if (once && port && this !== holder) {
      once = false;
      holder.listen(port, '127.0.0.1');
    }
    return out;
  };
  let w;
  try {
    w = await oauthWorld();
    assert.ok(holder.listening, 'the first port was taken');
    assert.notEqual(w.port, holder.address().port, 'the world is on another port');
    const r = await fetch(`${w.issuer}/.well-known/oauth-authorization-server`);
    assert.equal(r.status, 200, 'and its executor answers there');
  } finally {
    net.Server.prototype.close = original;
    await w?.close();
    await new Promise((done) => (holder.listening ? holder.close(done) : done()));
  }
});
