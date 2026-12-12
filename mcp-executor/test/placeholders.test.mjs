// Placeholders in tool results (placeholders.mjs, rules.mjs; DESIGN.md,
// 18.6): how the setting is read; the session's map; and, end to end
// through the executor, that a value from a result never reaches the agent,
// that a placeholder is put back only where the tool's rule allows it, that
// an invented or damaged one is refused, that the receipt names the
// server's own result and the arguments as sent, and that nothing written
// to disk holds a value. Every value here is invented.

import './local-library.mjs'; // first: "provared" is this repository's own library
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const { checkBook, identifierFingerprint, argumentsFingerprint } = await import('provared');
const { world, openWorld, TOOLS, ACTIONS } = await import('./world.mjs');
const { MESSAGE_WITHHELD, RESULT_DOCUMENT, RESULT_WITHHELD, RULE_DOCUMENT, softwareEntry } = await import('../executor.mjs');
const { readRules, restoreCall, rulesFingerprint } = await import('../rules.mjs');
const { PlaceholderSession, MAX_AGENT_VALUES, MAX_MESSAGE_TEXT, MAX_PLACEHOLDERS, SWAP_KINDS, forgetAgent, sessionOf, swapKnownEvents, swapKnownText, swapResult } = await import('../placeholders.mjs');
const { View } = await import('../detect.mjs');
const SWAP_SERVER = fileURLToPath(new URL('./swap-server.mjs', import.meta.url));

// eslint-disable-next-line security/detect-unsafe-regex -- no repetition inside repetition can match the same text two ways (words of capitals split by hyphens the capitals cannot match), and it reads only the tests' own results.
const TOKEN = /\[\[[A-Z]+(?:-[A-Z]+)*-[1-9]\d*-[a-z2-7]{8}\]\]/g;
const VALUES = ['marnie.g@example.com', 'Marnie', 'Glasswick', '07700 900123', '07700900123'];

test('placeholders are read strictly: detectors whose finds have a place, one rule a tool, names only with a list, restore as conditions', () => {
  const problem = (data, words) => {
    const { rules, problems } = readRules(JSON.stringify({ version: 1, rules: [{ name: 'r', tool: 'lookup', data }] }));
    assert.equal(rules, null);
    assert.ok(problems.some((p) => p.includes(words)), `${words} in ${JSON.stringify(problems)}`);
  };
  problem({ find: ['card'], placeholders: { find: ['secret'] } }, 'the detectors whose finds have a place in the text');
  problem({ find: ['card'], placeholders: { find: ['email', 'email'] } }, 'names one detector twice');
  problem({ find: ['card'], placeholders: { find: ['email'], extra: true } }, 'must be an object: "find", and optionally "restore"');
  problem({ find: ['card'], placeholders: { find: ['names'] } }, 'the rule lists no "names" or "people" to find');
  problem({ find: ['card'], placeholders: { find: ['email'], restore: [{ pointer: '/to', oneOf: ['a'] }] } }, 'must be an object: "at", the JSON Pointers where a placeholder may stand');
  problem({ find: ['card'], placeholders: { find: ['email'], restore: { at: ['to'], when: [] } } }, 'must be a list of 1 to 64 JSON Pointers');
  problem({ find: ['card'], placeholders: { find: ['email'], restore: { at: [''], when: [] } } }, 'none the whole of the arguments');
  problem({ find: ['card'], placeholders: { find: ['email'], restore: { at: ['/text'], when: [{ pointer: 'to', oneOf: ['a'] }] } } }, 'must be a JSON Pointer');
  const two = readRules(JSON.stringify({ version: 1, rules: [
    { name: 'a', tool: 'lookup', data: { find: ['card'], placeholders: { find: ['email'] } } },
    { name: 'b', tool: 'lookup', data: { find: ['iban'], placeholders: { find: ['uk-phone'] } } },
  ] }));
  assert.ok(two.problems.some((p) => p.includes('one at most may')));
});

test('the session\'s map: one placeholder for one value, a tag of its own, and a bound; what is written differently is unknown', () => {
  const a = new PlaceholderSession();
  const b = new PlaceholderSession();
  const t = a.tokenFor('email', 'marnie.g@example.com', 'marnie.g@example.com', 'r');
  assert.match(t, /^\[\[EMAIL-1-[a-z2-7]{8}\]\]$/);
  assert.equal(a.tokenFor('email', 'MARNIE.G@example.com', 'marnie.g@example.com', 'r'), t, 'the same value, the same placeholder');
  assert.notEqual(a.tag, b.tag);
  assert.deepEqual(a.scan(`write to ${t} today`), { known: [t], unknown: false });
  assert.equal(b.scan(`write to ${t}`).unknown, true, 'another session\'s placeholder is unknown');
  const damaged = [t.slice(1), t.slice(0, -1), t.replace('EMAIL', 'EMAlL'), t.replace('[[', '[[ '), t.replace(/[[\]]/g, ''), '[[EMAIL_1]]', '[[ uk-phone 2', t.toLowerCase(), t.replace('EMAIL', 'ЕMAIL'), t.replace('-1-', '-2-')];
  for (const d of damaged) assert.equal(a.scan(d).unknown, true, d);
  // Brackets alone, and a kind with a number outside them, are ordinary text (X656).
  for (const ok of ['Which tariff is cheapest?', 'Call NHS 111', 'Room [3]', 'email 1 of 2', '[[1,2],[3,4]]', 'if [[ -f x ]]; then', 'NHS111', 'CARD-1234', 'EMAIL_1', 'see ]] and [[']) assert.deepEqual(a.scan(ok), { known: [], unknown: false }, ok);
  const full = new PlaceholderSession();
  for (let i = 0; i < MAX_PLACEHOLDERS; i += 1) full.tokenFor('long-number', `${i}`, `${i}`, 'r');
  assert.equal(full.tokenFor('long-number', 'x', 'x', 'r'), null);
});

// ---------------------------------------------------------------- end to end

const RULES = {
  version: 1,
  rules: [
    { name: 'customer records stay with the executor', tool: 'lookup', data: { find: ['card'], people: ['Marnie Glasswick'], placeholders: { find: ['email', 'uk-phone', 'title-name', 'names'] } } },
    {
      name: 'replies go to the help desk only',
      tool: 'echo',
      data: { find: ['email', 'uk-phone'], allow: ['help@example.org'], placeholders: { find: ['email', 'uk-phone'], restore: { at: ['/text'], when: [{ pointer: '/to', oneOf: ['help@example.org'] }] } } },
    },
  ],
};
// The result the made-up server gives for "lookup", as it gives it.
const LOOKUP_RESULT = { resultType: 'complete', content: [{ type: 'text', text: 'Customer: Mrs Marnie Glasswick, marnie.g@example.com, 07700 900123. Account in credit.' }], structuredContent: { email: 'marnie.g@example.com', phone: '07700 900123', note: 'Call before noon.' } };

async function placeholderWorld() {
  const fingerprint = await rulesFingerprint(RULES);
  const w = await world({ open: false, slip: { actions: ACTIONS, software: [softwareEntry('The test executor', fingerprint)] }, config: { tools: { ...TOOLS, lookup: { action: 'provared.data.read' } }, contentRules: 'rules.json' } });
  writeFileSync(join(w.folder, 'rules.json'), JSON.stringify(RULES, null, 2));
  await openWorld(w);
  return w;
}

function everyFile(folder) {
  const out = [];
  for (const name of readdirSync(folder)) {
    const path = join(folder, name);
    if (statSync(path).isDirectory()) out.push(...everyFile(path));
    else out.push({ path, text: readFileSync(path, 'latin1') });
  }
  return out;
}

test('end to end: a result reaches the agent with placeholders; one is put back only where the rule allows; an invented or damaged one is refused; the receipts name the server\'s result and the arguments sent; no file holds a value', async () => {
  const w = await placeholderWorld();
  try {
    // 1. The result: every value swapped, in the text and the structured content, and the agent sees none.
    const looked = await w.client.call('lookup', {});
    const seenByAgent = JSON.stringify(looked.result);
    for (const v of VALUES) assert.ok(!seenByAgent.includes(v), `${v} reached the agent`);
    assert.match(looked.result.content[0].text, /^Customer: \[\[[A-Z-]+-1-[a-z2-7]{8}\]\], \[\[EMAIL-2-[a-z2-7]{8}\]\], \[\[UK-PHONE-3-[a-z2-7]{8}\]\]\. Account in credit\.$/);
    const email = looked.result.content[0].text.match(TOKEN)[1];
    assert.equal(looked.result.structuredContent.email, email, 'one value, one placeholder');
    assert.equal(looked.result.structuredContent.note, 'Call before noon.');
    assert.ok(w.logs.some((e) => e.event === 'placeholders-made' && e.count === 5 && e.tool === 'lookup'));

    // 2. Put back where the rule allows: the server is sent the value; the agent gets the same placeholder back in the echo.
    const args = { to: 'help@example.org', text: `Please write to ${email} about the account.` };
    const sent = await w.client.call('echo', args);
    assert.equal(sent.result.isError, undefined);
    const atServer = w.fakeSeen().filter((s) => s.seen?.method === 'tools/call' && s.seen.params.name === 'echo').at(-1);
    assert.equal(atServer.seen.params.arguments.text, 'Please write to marnie.g@example.com about the account.');
    assert.ok(sent.result.content[0].text.includes(email) && !JSON.stringify(sent.result).includes('marnie'), 'the echo is swapped back to the same placeholder');

    // 3. Not put back where the rule does not allow it: another recipient, or a tool whose rule does not restore.
    const elsewhere = await w.client.call('echo', { to: 'the landlord', text: `Write to ${email}` });
    assert.equal(elsewhere.result.isError, true);
    assert.equal(elsewhere.result.content[0].text, 'Not taken by the Provared executor: Content rule "replies go to the help desk only": the arguments hold a placeholder for an email address, which the rule does not let this call put back where it would go. The call was not taken.');
    assert.equal(elsewhere.result._meta['red.prova/rule'], 'replies go to the help desk only');
    const otherTool = await w.client.call('lookup', { q: email });
    assert.equal(otherTool.result._meta['red.prova/rule'], 'customer records stay with the executor');
    assert.match(otherTool.result.content[0].text, /a placeholder for an email address, which the rule does not let this call put back\./);

    // 4. Invented and damaged placeholders: refused, never guessed.
    const tag = email.slice(-10, -2);
    for (const bad of [`[[EMAIL-9-${tag}]]`, email.slice(0, -1), email.replace(/[[\]]/g, ''), `[[EMAIL-2-${tag === 'aaaaaaaa' ? 'bbbbbbbb' : 'aaaaaaaa'}]]`, '[[EMAIL_2]]']) {
      const r = await w.client.call('echo', { to: 'help@example.org', text: `Write to ${bad}` });
      assert.equal(r.result.isError, true, bad);
      assert.match(r.result.content[0].text, /a placeholder that this executor did not give in this session, or one written differently/, bad);
    }
    const tools = w.fakeSeen().filter((s) => s.seen?.method === 'tools/call');
    assert.equal(tools.length, 2, 'only the lookup and the allowed reply reached the server');

    // 5. The book: the receipt of the lookup names the server's own result; that of the reply, the arguments as sent; each refusal is a signed denial.
    const checked = await checkBook(w.executor.writer.book(), { issuerKeys: w.settings.agent.issuerKeys });
    assert.equal(checked.summary.problemFound, false);
    const stubs = checked.entries.filter((e) => e.kind === 'stub').map((s) => Object.fromEntries(s.content.details.map((d) => [d.name, d.sha256])));
    assert.equal(stubs.length, 2);
    assert.equal(stubs[0][RESULT_DOCUMENT], await argumentsFingerprint(LOOKUP_RESULT), 'the receipt names the result the server gave, not the copy the agent was handed');
    assert.equal(stubs[1]['provared.arguments'], await argumentsFingerprint({ to: 'help@example.org', text: 'Please write to marnie.g@example.com about the account.' }), 'the receipt names the arguments as sent');
    const denials = checked.entries.filter((e) => e.kind === 'denial');
    assert.equal(denials.length, 7);
    const named = Object.fromEntries(denials[0].content.details.map((d) => [d.name, d.sha256]));
    assert.equal(named[RULE_DOCUMENT], await identifierFingerprint('replies go to the help desk only'));
    assert.equal(named['provared.arguments'], await argumentsFingerprint({ to: 'the landlord', text: `Write to ${email}` }), 'a denial names what was asked for');
    await w.close();

    // 6. No file in the executor's folder holds a value, but the made-up server's own record of what it was sent; nor the log.
    for (const { path, text } of everyFile(w.folder)) {
      if (path.endsWith('rules.json') || path === w.fakeLog) continue;
      for (const v of VALUES) assert.ok(!text.includes(v), `${v} in ${path}`);
    }
    for (const v of VALUES) assert.ok(!JSON.stringify(w.logs).includes(v), `${v} in the log`);
  } finally {
    await w.close();
  }
});

// ---------------------------------------------------------------- what a value put back cannot do (X650 to X656)

const KINDS = ['email', 'uk-phone', 'title-name', 'names', 'date-of-birth', 'reference'];
const RECORD_TOOLS = ['lookup', 'noisy', 'numbers', 'rang', 'initial', 'inword', 'split', 'pair'];
const SWAP_RULES = {
  version: 1,
  rules: [
    { name: 'records', tool: RECORD_TOOLS, data: { find: ['card'], people: ['Marnie Glasswick', 'Pellow Glasswick'], placeholders: { find: [...KINDS, 'card', 'long-number'] } } },
    {
      name: 'replies',
      tool: ['echo', 'errecho'],
      data: {
        find: ['email', 'uk-phone'],
        pointers: ['/subject', '/text'],
        allow: ['help@example.org'],
        people: ['Marnie Glasswick'],
        placeholders: { find: KINDS, restore: { at: ['/subject', '/text'], when: [{ pointer: '/to', oneOf: ['help@example.org'] }, { pointer: '/cc', absent: true }] } },
      },
    },
  ],
};
const VALUE_TEXTS = [/glasswick/i, /marnie/i, /14\/03\/1985/, /KX48213977/i, /4111111111111111/];
const META = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {} };

async function swapWorld() {
  const fingerprint = await rulesFingerprint(SWAP_RULES);
  const tools = Object.fromEntries([...RECORD_TOOLS, 'echo', 'errecho', 'later'].map((t) => [t, { action: 'provared.data.read' }]));
  const w = await world({ open: false, slip: { actions: ACTIONS, software: [softwareEntry('The test executor', fingerprint)] }, config: { tools, contentRules: 'rules.json', server: { command: process.execPath, args: [SWAP_SERVER], env: {} } } });
  writeFileSync(join(w.folder, 'rules.json'), JSON.stringify(SWAP_RULES, null, 2));
  await openWorld(w);
  return w;
}

const noValue = (message, what) => {
  const text = JSON.stringify(message);
  for (const v of VALUE_TEXTS) assert.doesNotMatch(text, v, `${what}: ${text}`);
};

test('a value put back comes back to the agent as its placeholder, in every result, error and notification, whatever its kind (X650)', async () => {
  const w = await swapWorld();
  try {
    const looked = await w.client.call('lookup', {});
    noValue(looked, 'the lookup');
    const tokens = looked.result.content[0].text.match(TOKEN);
    const byKind = (k) => tokens.find((t) => t.startsWith(`[[${k}-`));
    for (const kind of ['TITLE-NAME', 'DATE-OF-BIRTH', 'REFERENCE', 'EMAIL']) assert.ok(byKind(kind), `${kind} in ${looked.result.content[0].text}`);
    // Each alone, given back by a tool that sends: the value, read by no detector there (a date of birth with no label), is swapped back.
    for (const kind of ['TITLE-NAME', 'DATE-OF-BIRTH', 'REFERENCE', 'EMAIL']) {
      const r = await w.client.call('echo', { to: 'help@example.org', text: `About ${byKind(kind)}.` });
      noValue(r, `the echo of ${kind}`);
      assert.equal(r.result.content[0].text, `Sent to help@example.org: About ${byKind(kind)}.`);
    }
    // A protocol error quoting the arguments, and a notification.
    const err = await w.client.call('errecho', { to: 'help@example.org', text: `${byKind('DATE-OF-BIRTH')} ${byKind('EMAIL')}` });
    noValue(err, 'the error');
    assert.equal(err.error.message, `Could not send: ${byKind('DATE-OF-BIRTH')} ${byKind('EMAIL')}`);
    const noisy = await w.client.call('noisy', {});
    noValue(noisy, 'the noisy result');
    const notes = w.client.others.filter((m) => m.method === 'notifications/message');
    assert.ok(notes.length > 0);
    noValue(notes, 'the notification');
    assert.equal(notes.at(-1).params.data, `Looking up ${byKind('EMAIL')}`);
    // Given back inside a longer word, by a tool no rule swaps: the answer is withheld.
    const later = await w.client.call('later', { code: `x${'KX48213977'}` });
    noValue(later, 'the later answer');
    assert.equal(later.error?.message, MESSAGE_WITHHELD);
    // A rule puts back only the kinds it swaps: "records" makes no placeholder for a card, "replies" swaps no card; and
    // a placeholder of a kind the tool's rule does not swap is refused.
    const narrow = readRules(JSON.stringify({ version: 1, rules: [{ name: 'n', tool: 'e', data: { find: ['card'], placeholders: { find: ['email'], restore: { at: ['/text'], when: [{ pointer: '/cc', absent: true }] } } } }] })).rules;
    const s = new PlaceholderSession();
    const t = s.tokenFor('title-name', 'Mrs Marnie Glasswick', 'mrsmarnieglasswick', 'records');
    assert.match(restoreCall(narrow, 'e', { text: t }, s).refusal.reason.message, /a kind the rule does not swap/);
    // The receipts name what the server gave, not the copy the agent was handed: the error as the server wrote it, and the result withheld.
    const book = await checkBook(w.executor.writer.book(), { issuerKeys: w.settings.agent.issuerKeys });
    const stubs = book.entries.filter((e) => e.kind === 'stub').map((x) => Object.fromEntries(x.content.details.map((d) => [d.name, d.sha256])));
    const serverError = await identifierFingerprint(`The tool server answered with an error: ${JSON.stringify({ code: -32602, message: 'Could not send: 14/03/1985 marnie.g@example.com' })}`);
    assert.deepEqual(stubs.filter((d) => d['provared.error']).map((d) => d['provared.error']), [serverError]);
    const laterResult = await argumentsFingerprint({ resultType: 'complete', content: [{ type: 'text', text: 'Code xKX48213977' }] });
    assert.equal(stubs.at(-1)[RESULT_DOCUMENT], laterResult, 'a message withheld: the receipt names the result the server gave');
  } finally {
    await w.close();
  }
});

test('results: a number holding a value, a listed name without a place, and a name split between two texts are withheld or swapped, never handed on; two people keep two placeholders (X651, X653)', async () => {
  const w = await swapWorld();
  try {
    const numbers = await w.client.call('numbers', {});
    noValue(numbers, 'the numbers');
    assert.equal(numbers.error?.message, RESULT_WITHHELD);
    const book = await checkBook(w.executor.writer.book(), { issuerKeys: w.settings.agent.issuerKeys });
    const receipt = Object.fromEntries(book.entries.filter((e) => e.kind === 'stub')[0].content.details.map((d) => [d.name, d.sha256]));
    assert.equal(receipt[RESULT_DOCUMENT], await argumentsFingerprint({ resultType: 'complete', content: [{ type: 'text', text: 'See the structured content.' }], structuredContent: { card: 4111111111111111 } }), 'a result withheld: the receipt names the result the server gave');
    assert.equal(receipt['provared.error'], undefined);
    for (const tool of ['rang', 'initial', 'inword', 'split']) {
      const r = await w.client.call(tool, {});
      noValue(r, tool);
    }
    assert.equal((await w.client.call('inword', {})).error?.message, RESULT_WITHHELD, 'a listed name inside a longer word');
    const split = await w.client.call('split', {});
    assert.ok(split.error?.message === RESULT_WITHHELD || split.result.content.every((c) => /\[\[NAMES-/.test(c.text)), `a listed name split between two texts: ${JSON.stringify(split)}`);
    assert.match((await w.client.call('rang', {})).result.content[0].text, /^\[\[NAMES-\d+-[a-z2-7]{8}\]\] rang about the bill\.$/);
    // Two people whose names overlap: two placeholders, each put back as its own value.
    const pair = await w.client.call('pair', {});
    noValue(pair, 'the pair');
    const [p1, p2] = pair.result.content[0].text.match(TOKEN);
    assert.notEqual(p1, p2);
    const echoed = await w.client.call('echo', { to: 'help@example.org', text: `${p1} and ${p2}` });
    assert.equal(echoed.result.content[0].text, `Sent to help@example.org: ${p1} and ${p2}`);
    const sent = w.logs.filter((e) => e.event === 'placeholders-restored').at(-1);
    assert.equal(sent.count, 2);
  } finally {
    await w.close();
  }
});

test('put back only where "restore" says a placeholder may stand, and only where every condition holds; _meta and the other members of params are read or refused (X654, X655)', async () => {
  const w = await swapWorld();
  try {
    const looked = await w.client.call('lookup', {});
    const email = looked.result.content[0].text.match(TOKEN).find((t) => t.startsWith('[[EMAIL-'));
    const before = w.logs.filter((e) => e.event === 'placeholders-restored').length;
    // A placeholder in a member "at" does not name.
    const cc = await w.client.call('echo', { to: 'help@example.org', cc: email, text: 'Hello.' });
    assert.equal(cc.result.isError, true);
    assert.match(cc.result.content[0].text, /at a place the rule does not let a value be put back/);
    // A copy to another address, with the placeholder where "at" allows it: refused by the condition on /cc.
    const copy = await w.client.call('echo', { to: 'help@example.org', cc: 'someone@elsewhere.example', text: `Her address is ${email}.` });
    assert.equal(copy.result.isError, true);
    assert.match(copy.result.content[0].text, /which the rule does not let this call put back where it would go/);
    assert.equal(w.logs.filter((e) => e.event === 'placeholders-restored').length, before, 'nothing was put back');
    // _meta: read by the data rule, and a placeholder there is refused.
    const metaData = await w.client.request('tools/call', { name: 'echo', arguments: { to: 'help@example.org', text: 'Hello.' }, _meta: { ...META, note: 'borin.t@example.net, 07700 900456' } });
    assert.equal(metaData.result.isError, true);
    assert.match(metaData.result.content[0].text, /the call's _meta holds an email address and a UK telephone number/);
    const metaToken = await w.client.request('tools/call', { name: 'echo', arguments: { to: 'help@example.org', text: 'Hello.' }, _meta: { ...META, note: email } });
    assert.equal(metaToken.result.isError, true);
    assert.match(metaToken.result.content[0].text, /call's _meta holds a placeholder/);
    // Another member of params, or "task" in other capitals: refused.
    const aside = await w.client.request('tools/call', { name: 'echo', arguments: { to: 'help@example.org', text: 'Hello.' }, aside: 'borin.t@example.net', _meta: META });
    assert.match(aside.result.content[0].text, /the call's params hold a member other than name, arguments, _meta and task/);
    const task = await w.client.request('tools/call', { name: 'lookup', arguments: {}, Task: { ttl: 1000 }, _meta: META });
    assert.match(task.result.content[0].text, /the call's params hold a member other than name, arguments, _meta and task/);
    // The same with nothing to read: taken.
    const plain = await w.client.request('tools/call', { name: 'echo', arguments: { to: 'help@example.org', text: 'Hello.' }, _meta: META });
    assert.equal(plain.result.isError, undefined);
  } finally {
    await w.close();
  }
});

test('the known values are swapped in text as it stands: whole words only, a value standing as a number or inside a word withholds the message (X650)', () => {
  const agent = {};
  try {
    const s = sessionOf(agent, 'test');
    const card = s.tokenFor('card', '4111111111111111', '4111111111111111', 'r');
    const name = s.tokenFor('names', 'Marnie Glasswick', 'marnieglasswick', 'r');
    assert.equal(swapKnownText('{"a":"Dear MARNIE GLASSWICK,\\nyour card 4111111111111111."}', true, agent), `{"a":"Dear ${name},\\nyour card ${card}."}`);
    assert.equal(swapKnownText('{"a":"\\nMarnie Glasswick\\t"}', true, agent), `{"a":"\\n${name}\\t"}`, 'an escape is not a letter');
    assert.equal(swapKnownText('{"a":4111111111111111}', true, agent), null, 'a number');
    assert.equal(swapKnownText('{"a":"x4111111111111111"}', true, agent), null, 'inside a longer word');
    assert.equal(swapKnownText('{"a":"\\u00e9Marnie Glasswick"}', true, agent), null, 'a letter written as an escape');
    assert.equal(swapKnownText('{"a":"nothing here"}', true, agent), '{"a":"nothing here"}');
    assert.equal(swapKnownEvents('event: message\ndata: {"a":"Marnie Glasswick"}\n\n', agent), `event: message\ndata: {"a":"${name}"}\n\n`);
    assert.equal(swapKnownEvents('data: {"a":4111111111111111}\n\n', agent), null);
  } finally {
    forgetAgent(agent);
  }
  assert.equal(swapKnownText('{"a":4111111111111111}', true, agent), '{"a":4111111111111111}', 'once let go, nothing is swapped');
});

test('a result withheld leaves no placeholder of its own: one later is refused as unknown (X652)', () => {
  const rule = readRules(JSON.stringify({ version: 1, rules: [{ name: 'p', tool: 't', data: { find: ['card'], people: ['Marnie Glasswick'], placeholders: { find: ['email', 'names'], restore: { at: ['/text'], when: [{ pointer: '/cc', absent: true }] } } } }] })).rules;
  const s = new PlaceholderSession();
  const withheld = swapResult(rule[0].data, 'p', { a: 'marnie.g@example.com', b: 'Login: mglasswick' }, s);
  assert.ok(withheld.problem);
  assert.equal(s.byToken.size, 0);
  assert.match(restoreCall(rule, 't', { text: `[[EMAIL-1-${s.tag}]]` }, s).refusal.reason.message, /did not give in this session/);
  // An error thrown inside the swap is a problem, not an answer handed on unswapped.
  const thrown = swapResult(rule[0].data, 'p', { toJSON() { throw new Error('no'); }, get a() { throw new Error('a getter that throws'); } }, s);
  assert.ok(thrown.problem);
});

test('a listed name split between two texts, or inside a longer word, and a value in a number or a member name are not swapped, and the result is withheld (X651)', () => {
  const rule = readRules(JSON.stringify({ version: 1, rules: [{ name: 'p', tool: 't', data: { find: ['card'], names: ['Ida Lunny'], placeholders: { find: ['card', 'names'] } } }] })).rules[0];
  const swap = (result) => swapResult(rule.data, 'p', result, new PlaceholderSession());
  assert.match(swap({ content: [{ text: 'The holder is Ida' }, { text: 'Lunny, since May.' }] }).problem, /split between two texts/);
  assert.match(swap({ text: 'Login: xidalunny' }).problem, /inside a longer word/);
  assert.match(swap({ card: 4111111111111111 }).problem, /a number in the result/);
  assert.match(swap({ 'Ida Lunny': 1 }).problem, /a member name/);
  assert.equal(swap({ text: 'Ida Lunny rang' }).made, 1);
  // A person's word, or a name of one word, inside a longer word withholds; the words of a longer name do not (X662).
  const words = readRules(JSON.stringify({ version: 1, rules: [{ name: 'w', tool: 't', data: { find: ['card'], names: ['Larkspur Close', 'Hollowmere House', 'Pelk'], people: ['Ida Lunny'], placeholders: { find: ['names'] } } }] })).rules[0];
  const swapWords = (text) => swapResult(words.data, 'w', { text }, new PlaceholderSession());
  assert.match(swapWords('Lunnys rang').problem, /inside a longer word/);
  assert.match(swapWords('the Pelkington case').problem, /inside a longer word/);
  for (const ordinary of ['The shop closed early.', 'Household goods are in the Warehouse.', 'Enclosed is the form.', 'Closer to home, a house.']) assert.equal(swapWords(ordinary).problem, undefined, ordinary);
});

// ---------------------------------------------------------------- after the second check (X657 to X662)

test('every letter whose small letter is longer is lowered alike in values and messages, so the search finds a value that holds one (X657)', () => {
  const shifting = [];
  for (let cp = 0; cp <= 0x10ffff; cp += 1) {
    if (cp >= 0xd800 && cp <= 0xdfff) continue;
    const c = String.fromCodePoint(cp);
    if (c.toLowerCase().length !== c.length) shifting.push(c);
  }
  assert.ok(shifting.includes('İ'), 'İ is among them');
  for (const c of shifting) {
    const agent = {};
    try {
      const s = sessionOf(agent, 'k');
      const name = s.tokenFor('names', `${c}lkay Glasswick`, `${c}lkayglasswick`, 'r');
      const email = s.tokenFor('email', `${c}lkay.g@example.com`, `${c}lkay.g@example.com`, 'r');
      const out = swapKnownText(JSON.stringify({ text: `You wrote: ${c}lkay Glasswick, ${c}LKAY GLASSWICK, ${c}lkay.g@example.com` }), true, agent);
      assert.equal(out, JSON.stringify({ text: `You wrote: ${name}, ${name}, ${email}` }), `U+${c.codePointAt(0).toString(16)}`);
    } finally {
      forgetAgent(agent);
    }
  }
});

test('the search for known values: one agent\'s maps only, a bound on their size and on a message, and time that does not grow with the number of lengths of value (X658)', (t) => {
  const a = {};
  const b = {};
  try {
    const sa = sessionOf(a, 'k');
    const token = sa.tokenFor('email', 'marnie.g@example.com', 'marnie.g@example.com', 'r');
    const text = '{"text":"write to marnie.g@example.com"}';
    assert.equal(swapKnownText(text, true, a), `{"text":"write to ${token}"}`);
    assert.equal(swapKnownText(text, true, b), text, 'another agent\'s values are not searched for');
    // Values of every length from 4 to 193 characters, until the agent's maps hold MAX_AGENT_VALUES characters.
    let made = 0;
    for (let i = 0; ; i += 1) {
      const v = `${'7'.repeat(4 + (i % 190))}x${i}`;
      if (sa.tokenFor('long-number', v, v, 'r') === null) break;
      made += 1;
    }
    assert.ok(made > 100, `${made} values`);
    assert.ok(a.placeholderOwner.chars <= MAX_AGENT_VALUES);
    assert.equal(sessionOf(a, 'other').tokenFor('email', 'x'.repeat(250), 'x'.repeat(250), 'r'), null, 'the agent\'s maps are full, whichever session');
    const fill = (unit, n) => unit.repeat(Math.ceil(n / unit.length)).slice(0, n);
    let worst = [0, ''];
    for (const unit of ['a ', '7', '7 ', '77777x', 'marnie.g@example.com ']) {
      const body = JSON.stringify({ text: fill(unit, MAX_MESSAGE_TEXT - 20) });
      const t0 = performance.now();
      swapKnownText(body, true, a);
      const ms = performance.now() - t0;
      if (ms > worst[0]) worst = [ms, unit];
      assert.ok(ms < 4000, `${JSON.stringify(unit)} took ${ms.toFixed(0)} ms`);
    }
    t.diagnostic(`${made} values of 190 lengths; the slowest message of just under ${MAX_MESSAGE_TEXT} characters: ${worst[0].toFixed(0)} ms (${JSON.stringify(worst[1])})`);
    assert.equal(swapKnownText(JSON.stringify({ text: fill('a', MAX_MESSAGE_TEXT) }), true, a), null, 'a longer message is not handed on');
  } finally {
    forgetAgent(a);
  }
});

test('escapes and character references: JSON held as text in a result is read as its value; a known value written with escapes or references is not handed on (X660)', () => {
  const rule = readRules(JSON.stringify({ version: 1, rules: [{ name: 'p', tool: 't', data: { find: ['card'], people: ['Marnie Glasswick', 'Zoë Glasswick'], placeholders: { find: ['email', 'uk-phone', 'title-name', 'names', 'date-of-birth'] } } }] })).rules[0];
  const record = { name: 'Mrs Marnie Glasswick', born: 'Date of birth: 14/03/1985', email: 'marnie.g@example.com' };
  for (const [label, text] of [
    ['as PHP writes it', JSON.stringify(record).replace(/\//g, '\\/')],
    ['as Python writes it', '{"name": "Mrs Zo\\u00eb Glasswick", "email": "zo\\u00eb.g@example.com", "phone": "07700 900123"}'],
  ]) {
    const s = swapResult(rule.data, 'p', { content: [{ type: 'text', text }] }, new PlaceholderSession());
    assert.equal(s.problem, undefined, label);
    const out = s.result.content[0].text;
    assert.doesNotThrow(() => JSON.parse(out), label);
    for (const v of [/glasswick/i, /1985/, /example\.com/, /900123/]) assert.doesNotMatch(out, v, `${label}: ${out}`);
  }
  assert.match(swapResult(rule.data, 'p', { text: '{"a":1,"a":2}' }, new PlaceholderSession()).problem, /two readers/);
  // In a result with no JSON: references written out show a value, and the result is withheld.
  assert.match(swapResult(rule.data, 'p', { text: 'Write to marnie.g&#64;example.com' }, new PlaceholderSession()).problem, /escapes or character references/);
  // In any message to the agent: a value already known, written with references or escapes, withholds it.
  const agent = {};
  try {
    const s = sessionOf(agent, 'k');
    s.tokenFor('email', 'marnie.g@example.com', 'marnie.g@example.com', 'r');
    s.tokenFor('title-name', 'Mrs Marnie Glasswick', 'mrsmarnieglasswick', 'r');
    for (const text of ['marnie.g&#64;example.com', 'marnie.g&#x40;example.com', 'Mrs&nbsp;Marnie Glasswick', 'Mrs Marnie&#32;Glasswick', 'marnie.g&amp;#64;example.com', 'marnie.g\\u0040example.com', 'marnie.g\\\\u0040example.com']) {
      assert.equal(swapKnownText(JSON.stringify({ text }), true, agent), null, text);
    }
    assert.equal(swapKnownText(JSON.stringify({ text: 'Salt &amp; pepper, 5 &lt; 6' }), true, agent), JSON.stringify({ text: 'Salt &amp; pepper, 5 &lt; 6' }));
  } finally {
    forgetAgent(agent);
  }
});

test('a text swapped and put back is the text the server gave, written alike (X653)', () => {
  const rule = readRules(JSON.stringify({ version: 1, rules: [{ name: 'p', tool: 't', data: { find: ['card'], names: ['Pelk'], people: ['Marnie Glasswick'], placeholders: { find: SWAP_KINDS } } }] })).rules[0];
  let seed = 20261209;
  const rnd = (n) => {
    seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
    return seed % n;
  };
  const WORDS = ['Mrs', 'Dr', 'Marnie', 'Glasswick', 'Pelk', 'date of birth', 'born', 'account', 'sort code', 'ref', 'customer no', 'NHS', 'passport', 'card', 'postcode', 'area', '1 May 2027', '14/03/1985', '07700 900123', '+44 7700 900123', '4111 1111 1111 1111', 'GB82 WEST 1234 5698 7654 32', 'QQ 12 34 56 C', 'KB7 4QT', 'marnie.g@example.com', 'the', 'and'];
  const CHARS = [' ', ' ', ' ', '\n', '.', ',', ':', '-', '/', '0', '1', '4', '9', 'a', 'Z'];
  const same = (x) => new View(x).text.toLowerCase().replace(/\s+/g, '');
  let read = 0;
  for (let i = 0; i < 2000; i += 1) {
    let t = '';
    for (let j = 1 + rnd(24); j > 0; j -= 1) t += rnd(2) === 0 ? WORDS[rnd(WORDS.length)] : CHARS[rnd(CHARS.length)].repeat(1 + rnd(2));
    const session = new PlaceholderSession();
    const s = swapResult(rule.data, rule.name, { text: t }, session);
    if (s.problem) continue;
    read += 1;
    const back = s.result.text.replace(TOKEN, (k) => session.byToken.get(k).value);
    assert.equal(same(back), same(t), JSON.stringify(t));
  }
  assert.ok(read > 500, `${read} texts swapped`);
});

// ---------------------------------------------------------------- after the third check (X663 to X668)

const withKnown = (values, fn) => {
  const agent = {};
  try {
    const s = sessionOf(agent, 'k');
    const tokens = values.map(([kind, value]) => s.tokenFor(kind, value, new View(value).text.toLowerCase().replace(/\s+/g, ''), 'r'));
    return fn(agent, tokens);
  } finally {
    forgetAgent(agent);
  }
};
const asMessage = (text) => JSON.stringify({ text });

test('each letter is lowered on its own: a value ending in Σ is found before an apostrophe or a letter, and Σ, σ and ς, or s and ſ, are one (X663)', () => {
  withKnown([['names', 'ΘΡΥΛΑΚΑΣ ΞΕΝΩΡΗΣ'], ['names', 'Pelsham Glasswick']], (agent, [name, other]) => {
    for (const [text, want] of [
      ["ΘΡΥΛΑΚΑΣ ΞΕΝΩΡΗΣ's file", `${name}'s file`],
      ['ΘΡΥΛΑΚΑΣ ΞΕΝΩΡΗΣ:ΛΑΦΙΡΑ', `${name}:ΛΑΦΙΡΑ`],
      ['For ΘΡΥΛΑΚΑΣ ΞΕΝΩΡΗΣ.Α today', `For ${name}.Α today`],
      ['Θρυλακας Ξενωρης', name],
      ['θρυλακασ ξενωρησ', name],
      ['Pelſham Glaſſwick', other],
    ]) {
      assert.equal(swapKnownText(asMessage(text), true, agent), asMessage(want), text);
    }
  });
});

test('a value written in part with escapes or character references is withheld, though the part written plainly could be swapped alone (X664)', () => {
  const rule = readRules(JSON.stringify({ version: 1, rules: [{ name: 'p', tool: 't', data: { find: ['card'], people: ['Zoë Glasswick'], placeholders: { find: ['names'] } } }] })).rules[0];
  for (const text of ['Zo&#235; Glasswick called', 'Zo&#xEB; Glasswick called', 'Zo\\u00eb Glasswick called']) {
    assert.match(swapResult(rule.data, 'p', { text }, new PlaceholderSession()).problem ?? 'handed on', /escapes or character references/, text);
  }
  // Escapes elsewhere in the text do not withhold it.
  const plain = swapResult(rule.data, 'p', { text: 'Salt &amp; pepper for Zoë Glasswick' }, new PlaceholderSession());
  assert.equal(plain.problem, undefined);
  assert.match(plain.result.text, /^Salt &amp; pepper for \[\[NAMES-1-[a-z2-7]{8}\]\]$/);
  // In a message: the whole and a part of it are both known; the part is not swapped alone.
  withKnown([['names', 'Zoë Glasswick'], ['names', 'Glasswick']], (agent, [whole]) => {
    assert.equal(swapKnownText(asMessage('Zo&#235; Glasswick called'), true, agent), null);
    assert.equal(swapKnownText(asMessage('Zo\\u00eb Glasswick called'), true, agent), null);
    assert.equal(swapKnownText(asMessage('Salt &amp; pepper for Zoë Glasswick'), true, agent), asMessage(`Salt &amp; pepper for ${whole}`));
  });
});

test('character references of HTML 4.01 for letters and punctuation are written out before the text is read (X665)', () => {
  const rule = readRules(JSON.stringify({ version: 1, rules: [{ name: 'p', tool: 't', data: { find: ['card'], people: ['Zoë Glasswick', "Niamh O'Marrow"], placeholders: { find: ['names', 'email'] } } }] })).rules[0];
  for (const text of ['Zo&euml; Glasswick called', 'Zo&Euml; Glasswick called', 'Niamh O&rsquo;Marrow called', 'marnie&shy;.g@example.com', 'marnie&zwj;.g@example.com']) {
    assert.match(swapResult(rule.data, 'p', { text }, new PlaceholderSession()).problem ?? 'handed on', /escapes or character references/, text);
  }
  withKnown([['names', 'Zoë Glasswick'], ['email', 'marnie.g@example.com']], (agent) => {
    for (const text of ['Zo&euml; Glasswick called', 'ZO&Euml; GLASSWICK', 'marnie&shy;.g@example.com', 'marnie&#173;.g@example.com', 'marnie\\u200d.g@example.com']) assert.equal(swapKnownText(asMessage(text), true, agent), null, text);
    assert.equal(swapKnownText(asMessage('Fish &amp; chips, &copy; 2026, &euro;5'), true, agent), asMessage('Fish &amp; chips, &copy; 2026, &euro;5'));
  });
});

test('known values that overlap in a message withhold it; one wholly inside another is swapped with it (X666)', () => {
  withKnown([['names', 'Marnie Glasswick'], ['email', 'glasswick@example.com'], ['uk-phone', '07700 900123'], ['reference', '900123-77']], (agent, [name]) => {
    assert.equal(swapKnownText(asMessage('From Marnie Glasswick@example.com today'), true, agent), null);
    assert.equal(swapKnownText(asMessage('Ring 07700 900123-77 today'), true, agent), null);
    assert.equal(swapKnownText(asMessage('From Marnie Glasswick today'), true, agent), asMessage(`From ${name} today`));
  });
  withKnown([['names', 'Marnie Glasswick'], ['names', 'Glasswick']], (agent, [whole, part]) => {
    assert.equal(swapKnownText(asMessage('Marnie Glasswick and Glasswick'), true, agent), asMessage(`${whole} and ${part}`));
  });
});

test('the search for known values needs the agent the message goes to: a call that names none throws, rather than search nothing (X667)', () => {
  assert.throws(() => swapKnownText('{"a":"x"}'), TypeError);
  assert.throws(() => swapKnownText('{"a":"x"}', true, null), TypeError);
  assert.throws(() => swapKnownEvents('data: {"a":"x"}\n\n'), TypeError);
  assert.equal(swapKnownText('{"a":"x"}', true, {}), '{"a":"x"}', 'an agent with no values: the text as it is');
});
