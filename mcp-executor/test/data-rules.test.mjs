// The data rules (rules.mjs, "data"; DESIGN.md section 18): how a data rule
// is read, what it reads in a call, and a refusal end to end through the
// executor: the call is not sent, a denial is written, and the value found
// is in no file the executor writes. Every value here is invented.

import './local-library.mjs'; // first: "provared" is this repository's own library
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';

const { checkBook, identifierFingerprint, argumentsFingerprint } = await import('provared');
const { world, openWorld, TOOLS, ACTIONS } = await import('./world.mjs');
const { RULES_DOCUMENT, RULE_DOCUMENT, softwareEntry } = await import('../executor.mjs');
const { readRules, rulesFingerprint, testCall, unreadParams, MAX_DATA_TEXT, MAX_DATA_RULES_PER_TOOL } = await import('../rules.mjs');

const rulesOf = (rule) => ({ version: 1, rules: [{ name: 'no personal data', tool: 'echo', ...rule }] });
const read = (file) => readRules(JSON.stringify(file));
const judge = (file, args) => {
  const { rules, problems } = read(file);
  assert.deepEqual(problems, []);
  return testCall(rules, 'echo', args, JSON.stringify(args));
};

test('a call\'s _meta is read with its arguments, but for the names the protocol keeps; a member of params that is not read is refused (X655)', () => {
  const { rules } = read(rulesOf({ data: { find: ['email', 'uk-phone', 'web-address', 'long-number', 'uk-sort-code-account'], pointers: ['/text'] } }));
  const withMeta = (meta) => testCall(rules, 'echo', { text: 'Hello.' }, '{"text":"Hello."}', null, { _meta: meta });
  assert.match(withMeta({ note: 'borin.t@example.net' }).reason.message, /the call's _meta holds an email address/);
  assert.match(withMeta({ deep: [{ x: '07700 900456' }] }).reason.message, /the call's _meta holds a UK telephone number/);
  assert.match(withMeta({ 'borin.t@example.net': 1 }).reason.message, /the call's _meta holds an email address/, 'a member name is read');
  assert.equal(testCall(rules, 'echo', { text: 'borin.t@example.net' }, '{"text":"borin.t@example.net"}', null, { _meta: { note: 'x' } }).reason.message.includes("_meta"), false);
  assert.match(testCall(rules, 'echo', { text: 'borin.t@example.net' }, '{"text":"borin.t@example.net"}', null, { _meta: { note: 'borin.t@example.net' } }).reason.message, /the arguments at "\/text" and the call's _meta hold/);
  assert.equal(withMeta({ 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {}, traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01', progressToken: 17 }), null, 'the protocol\'s own names, and a traceparent as W3C writes one');
  assert.match(withMeta({ traceparent: 'call 07700 900456' }).reason.message, /_meta holds/, 'a traceparent of another form is read');
  assert.match(withMeta({ 'io.modelcontextprotocol/note': 'borin.t@example.net' }).reason.message, /_meta holds/, 'the values of the protocol\'s names are read');
  assert.equal(testCall(rules, 'echo', { text: 'Hello.' }, '{"text":"Hello."}', null, { _meta: { n: '{"a":1,"a":2}' } }).reason.code, 'content-unreadable');
  // The words of the protocol's own names are read, but for "modelcontextprotocol" and "mcp" (X661).
  assert.match(withMeta({ 'mcp/4111111111111111': 1 }).reason.message, /_meta holds/);
  assert.match(withMeta({ '07700900456.mcp/x': 1 }).reason.message, /_meta holds/);
  // A traceparent written as W3C writes one: an id in decimal digits alone is read as a number (X661).
  assert.match(withMeta({ traceparent: '00-00000000000000004111111111111111-00f067aa0ba902b7-01' }).reason.message, /_meta holds/);
  assert.match(withMeta({ traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-4111111111111111-01' }).reason.message, /_meta holds/);
  // The call's task: every value and member name is read (X661).
  const withTask = (task) => testCall(rules, 'echo', { text: 'Hello.' }, '{"text":"Hello."}', null, { task });
  assert.equal(withTask({ ttl: 60000 }), null);
  assert.match(withTask({ note: 'borin.t@example.net' }).reason.message, /the call's task holds an email address/);
  assert.match(withTask({ 'borin.t@example.net': {} }).reason.message, /the call's task holds/);
  assert.match(testCall(rules, 'echo', { text: 'Hello.' }, '{"text":"Hello."}', null, { _meta: { a: '07700 900456' }, task: { b: 'borin.t@example.net' } }).reason.message, /the call's _meta and the call's task hold/);
  // Params: only name, arguments, _meta and task, spelt so, where a data rule names the tool.
  assert.equal(unreadParams(rules, 'echo', { name: 'echo', arguments: {}, _meta: {}, task: {} }), null);
  assert.match(unreadParams(rules, 'echo', { name: 'echo', arguments: {}, Task: {} }).reason.message, /a member other than name, arguments, _meta and task/);
  assert.equal(unreadParams(rules, 'echo', { name: 'echo', aside: 'x' }).reason.code, 'content-unreadable');
  assert.equal(unreadParams(rules, 'other', { name: 'other', aside: 'x' }), null, 'a tool no data rule names');
});

test('a data rule is read strictly: known detectors, pointers, lists of the right size, names only with "names", no "content" or "test"', () => {
  const problem = (rule, words) => {
    const { rules, problems } = read(rulesOf(rule));
    assert.equal(rules, null);
    assert.ok(problems.some((p) => p.includes(words)), `${words} in ${JSON.stringify(problems)}`);
  };
  problem({ data: { find: ['email', 'emails'] } }, 'must be a list of 1 or more of');
  problem({ data: { find: [] } }, 'must be a list of 1 or more of');
  problem({ data: { find: ['email', 'email'] } }, 'names one detector twice');
  problem({ data: { find: ['email'], extra: 1 } }, 'rules[0].data.extra: is not part of a data rule');
  problem({ data: { find: ['email'], pointers: ['body'] } }, 'must be a list of 1 to 64 JSON Pointers');
  problem({ data: { find: ['email'], pointers: ['/a', '/a'] } }, 'names one pointer twice');
  problem({ data: { find: ['email'], allow: ['x'.repeat(321)] } }, 'allowed values, each text of 1 to 320 characters');
  problem({ data: { find: ['names'] } }, 'the rule lists no "names" or "people" to find');
  problem({ data: { find: ['email'], names: ['Marnie'] } }, 'and neither "find" nor "placeholders" names "names"');
  problem({ data: { find: ['names'], names: ['!!'] } }, 'holds a name with no letter or digit');
  problem({ data: { find: ['names'], names: Array.from({ length: 200 }, (_, i) => `N${i}`), people: Array.from({ length: 57 }, (_, i) => `P${i}`) } }, 'more than 256 names');
  problem({ data: { find: ['email'] }, test: { pointer: '/a', equals: 1 } }, 'holds "data" with "content" or "test"');
  problem({ data: 'email' }, 'must be an object');
  problem({ data: { find: ['values'] } }, 'the rule lists no "values" to find');
  problem({ data: { find: ['email'], values: ['Hollow Oak'] } }, 'and "find" does not name "values"');
  problem({ data: { find: ['values'], values: ['A-1 b'] } }, 'fewer than 4 letters and digits');
  problem({ data: { find: ['values'], values: Array.from({ length: 257 }, (_, i) => `value ${i}`) } }, 'a list of 1 to 256 values');
  const short = read(rulesOf({ data: { find: ['values'], values: ['Hollow Oak', 'Q-7'] } }));
  assert.ok(!JSON.stringify(short.problems).includes('Q-7') && !JSON.stringify(short.problems).includes('Hollow'), 'a problem never quotes a value');
  const many = { version: 1, rules: Array.from({ length: MAX_DATA_RULES_PER_TOOL + 1 }, (_, i) => ({ name: `r${i}`, tool: 'echo', data: { find: ['email'] } })) };
  assert.ok(read(many).problems.some((p) => p.includes(`more than the ${MAX_DATA_RULES_PER_TOOL} the executor takes for one tool`)));
  const good = read(rulesOf({ when: { pointer: '/to', matches: '*' }, data: { find: ['email', 'names'], pointers: ['/body'], allow: ['help@example.org'], names: ['Glasswick'], people: ['Marnie Glasswick'] } }));
  assert.deepEqual(good.problems, []);
});

test('a data rule refuses a call whose arguments hold a kind it finds, names the kinds and never the value', () => {
  const file = rulesOf({ data: { find: ['email', 'uk-phone', 'card'] } });
  const refused = judge(file, { text: 'Please send it to marnie.g@example.com or ring 07700 900123' });
  assert.equal(refused.reason.code, 'content-rule');
  assert.equal(refused.rule, 'no personal data');
  assert.equal(refused.reason.message, 'Content rule "no personal data": the arguments hold an email address and a UK telephone number, which the rule does not let this call send. The call was not taken.');
  assert.ok(!refused.reason.message.includes('marnie') && !refused.reason.message.includes('900123'));
  assert.equal(judge(file, { text: 'Which fixed tariffs are open to new customers?' }), null);
  assert.equal(testCall(read(file).rules, 'other_tool', { text: 'marnie.g@example.com' }), null, 'a tool the rule does not name is not read');
});

test('what a data rule reads: every text, member name and number, JSON held as text, or only what its pointers point at', () => {
  const file = rulesOf({ data: { find: ['email', 'card'] } });
  assert.ok(judge(file, { a: [{ b: { c: 'x marnie.g@example.com' } }] }), 'deep in the arguments');
  assert.ok(judge(file, { 'marnie.g@example.com': true }), 'a member name');
  assert.ok(judge(file, { n: 4111111111111111 }), 'a number');
  assert.ok(judge(file, { payload: JSON.stringify({ to: 'marnie.g@example.com' }) }), 'JSON held as text');
  assert.ok(judge(file, { payload: JSON.stringify({ to: 'marnie\\u0040example.com' }).replace('\\\\u0040', '\\u0040') }), 'an escape inside JSON held as text');
  const pointed = rulesOf({ data: { find: ['email'], pointers: ['/body', '/cc'] } });
  assert.equal(judge(pointed, { to: 'marnie.g@example.com', body: 'Hello' }), null, 'outside the pointers');
  const at = judge(pointed, { to: 'x', body: 'Hello marnie.g@example.com' });
  assert.match(at.reason.message, /the arguments at "\/body" hold an email address/);
  assert.equal(judge(pointed, { to: 'x' }), null, 'nothing at a pointer is nothing to find');
});

test('the allow list: an allowed value passes however it is written; anything else is still refused', () => {
  const file = rulesOf({ data: { find: ['email', 'uk-phone', 'web-address'], allow: ['help@example.org', '0117 496 0000'] } });
  assert.equal(judge(file, { to: 'help@example.org', text: 'Call 0117 496 0000' }), null);
  assert.equal(judge(file, { to: 'HELP@EXAMPLE.ORG', text: 'Call +44 117 4960000' }), null);
  assert.ok(judge(file, { to: 'help@example.org.evil.example' }), 'a longer address is another value');
  assert.ok(judge(file, { to: 'help@example.org', cc: 'marnie.g@example.com' }));
});

test('JSON held as text is read as strictly as the arguments: a member named twice, a number beyond 2^53, a fifth layer are unreadable; escapes in a text that is not one JSON value are read written out (X649)', () => {
  const file = rulesOf({ data: { find: ['email', 'card'] } });
  const code = (args) => judge(file, args)?.reason.code ?? null;
  assert.equal(code({ body: '{"note":"marnie.g\\u0040example.com","note":"hello"}' }), 'content-unreadable', 'a member named twice');
  assert.equal(code({ body: '{"Note":"x","note":"y"}' }), 'content-unreadable', 'two names that differ only in capitals');
  assert.equal(code({ body: '{"n":12345678901234567890}' }), 'content-unreadable', 'a number beyond 2^53');
  const layers = (n) => {
    let t = '{"to":"marnie.g\\u0040example.com"}';
    for (let i = 1; i < n; i += 1) t = JSON.stringify({ inner: t });
    return t;
  };
  assert.equal(code({ body: layers(4) }), 'content-rule', 'four layers are read');
  assert.equal(code({ body: layers(5) }), 'content-unreadable', 'a fifth layer is not read, and refused');
  assert.equal(code({ body: '{"a":1}\n{"to":"marnie.g\\u0040example.com"}' }), 'content-rule', 'two lines of JSON');
  assert.equal(code({ body: 'data: {"to":"marnie.g\\u0040example.com"}' }), 'content-rule', 'JSON after a prefix');
  assert.equal(code({ body: 'data: {"card":"\\u0034111 1111 1111 1111"}' }), 'content-rule', 'digits written as escapes');
  assert.equal(code({ body: `${'['.repeat(30000)}${']'.repeat(30000)}` }), 'content-unreadable', 'nested past what can be walked');
  assert.equal(code({ body: '{"note":"hello"}' }), null);
});

test('values: the operator\'s own values are found however written, also split between two texts, and the message never quotes one', () => {
  const file = rulesOf({ data: { find: ['values'], values: ['1284.17', 'Hollow Oak'] } });
  const refused = judge(file, { text: 'Would a fix beat paying £1,284.17 a year?' });
  assert.equal(refused.reason.message, 'Content rule "no personal data": the arguments hold a listed value, which the rule does not let this call send. The call was not taken.');
  assert.ok(judge(file, { lines: ['we live at Hollow', 'Oak'] }), 'split between two texts');
  assert.ok(judge(file, { n: 1284.17 }), 'a number');
  assert.equal(judge(file, { text: 'Would a fix beat paying £1,248.17 a year?' }), null);
});

test('a data rule refuses as unreadable what it cannot read exactly: too much text, a number two readers hold differently, a member in other capitals on the way to a pointer', () => {
  const file = rulesOf({ data: { find: ['email'], pointers: ['/body'] } });
  const long = judge(file, { body: 'a'.repeat(MAX_DATA_TEXT + 1) });
  assert.equal(long.reason.code, 'content-unreadable');
  assert.match(long.reason.message, /more than 65,536 characters/);
  assert.equal(judge(file, { body: 'a'.repeat(MAX_DATA_TEXT) }), null, 'up to the limit is read');
  const { rules } = read(file);
  assert.equal(testCall(rules, 'echo', { body: 'x', n: 2 ** 60 }, '{"body":"x","n":1152921504606846976}').reason.code, 'content-unreadable');
  assert.equal(judge(file, { Body: 'marnie.g@example.com' }).reason.code, 'content-unreadable');
  assert.equal(judge(file, { body: 'x', BODY: 'y' }).reason.code, 'content-unreadable', 'two names that differ only in capitals');
});

test('a data rule applies only where its "when" holds, and after it the next rule is tested', () => {
  const file = {
    version: 1,
    rules: [
      { name: 'no personal data to outside addresses', tool: 'echo', when: { pointer: '/to', matches: '*@outside.example' }, data: { find: ['uk-phone'] } },
      { name: 'the subject is short', tool: 'echo', test: { pointer: '/subject', equals: 'Hello' } },
    ],
  };
  assert.equal(judge(file, { to: 'a@inside.example', subject: 'Hello', text: '07700 900123' }), null);
  assert.equal(judge(file, { to: 'a@outside.example', subject: 'Hello', text: '07700 900123' }).rule, 'no personal data to outside addresses');
  assert.equal(judge(file, { to: 'a@outside.example', subject: 'Hi', text: 'nothing' }).rule, 'the subject is short');
});

// ---------------------------------------------------------------- end to end

const SECRET_VALUES = ['marnie.g@example.com', '07700 900123', '07700900123', 'Glasswick'];

async function dataWorld(rules) {
  const fingerprint = await rulesFingerprint(rules);
  const w = await world({ open: false, slip: { actions: ACTIONS, software: [softwareEntry('The test executor', fingerprint)] }, config: { tools: TOOLS, contentRules: 'rules.json' } });
  writeFileSync(join(w.folder, 'rules.json'), JSON.stringify(rules, null, 2));
  w.rulesFingerprint = fingerprint;
  await openWorld(w);
  return w;
}

/** Every file in a folder and its sub-folders, as text. */
function everyFile(folder) {
  const out = [];
  for (const name of readdirSync(folder)) {
    const path = join(folder, name);
    if (statSync(path).isDirectory()) out.push(...everyFile(path));
    else out.push({ path, text: readFileSync(path, 'latin1') });
  }
  return out;
}

test('end to end: a call with personal data is refused before it is sent, a signed denial names the rule, and the value is in no file the executor writes', async () => {
  const rules = rulesOf({ data: { find: ['email', 'uk-phone', 'names'], names: ['Glasswick'] } });
  const w = await dataWorld(rules);
  try {
    const sent = await w.client.call('echo', { text: 'Which tariffs are open to new customers?' });
    assert.equal(sent.result.isError, undefined, 'an ordinary call goes through');
    const args = { text: 'Tell Glasswick at marnie.g@example.com or 07700 900123' };
    const refused = await w.client.call('echo', args);
    assert.equal(refused.result.isError, true);
    assert.equal(refused.result._meta['red.prova/refused'], 'content-rule');
    assert.equal(refused.result._meta['red.prova/rule'], 'no personal data');
    assert.equal(refused.result.content[0].text, 'Not taken by the Provared executor: Content rule "no personal data": the arguments hold an email address, a UK telephone number and a listed name, which the rule does not let this call send. The call was not taken.');
    const seen = w.fakeSeen().filter((s) => s.seen?.method === 'tools/call');
    assert.equal(seen.length, 1, 'the refused call never reached the server');
    const checked = await checkBook(w.executor.writer.book(), { issuerKeys: w.settings.agent.issuerKeys });
    assert.equal(checked.summary.problemFound, false);
    const denials = checked.entries.filter((e) => e.kind === 'denial');
    assert.equal(denials.length, 1);
    assert.equal(refused.result._meta['red.prova/denial'], denials[0].fingerprint);
    const dd = Object.fromEntries(denials[0].content.details.map((d) => [d.name, d.sha256]));
    assert.equal(denials[0].content.source, 'rule');
    assert.equal(dd[RULES_DOCUMENT], w.rulesFingerprint);
    assert.equal(dd[RULE_DOCUMENT], await identifierFingerprint('no personal data'));
    assert.equal(dd['provared.arguments'], await argumentsFingerprint(args), 'the denial names what was asked for, by fingerprint only');
    assert.ok(w.logs.some((e) => e.event === 'refused' && e.code === 'content-rule' && e.rule === 'no personal data'));
    await w.close();
    // The value found is in no file in the folder: not the book, the copy or the executor's other files, nor the stand-in
    // server's record of what it was sent (the rules file lists the name it keeps out); and not in the log.
    for (const { path, text } of everyFile(w.folder)) {
      for (const v of SECRET_VALUES) assert.ok(!text.includes(v) || (path.endsWith('rules.json') && v === 'Glasswick'), `${v} in ${path}`);
    }
    for (const v of SECRET_VALUES.slice(0, 3)) assert.ok(!JSON.stringify(w.logs).includes(v), `${v} in the log`);
  } finally {
    await w.close();
  }
});

// ---------------------------------------------------------------- after the third check (X663 to X668)

test('a listed name is found whether its last letter is written Σ, σ or ς: each letter is lowered on its own (X663)', () => {
  const { rules } = read(rulesOf({ data: { find: ['names'], names: ['Καλαφορος', 'ΦΙΛΑΚΡΟΣ'] } }));
  const verdict = (text) => testCall(rules, 'echo', { text }, JSON.stringify({ text }))?.reason.message ?? 'passed';
  for (const text of ['Sent to ΚΑΛΑΦΟΡΟΣ today', "ΚΑΛΑΦΟΡΟΣ's office", 'Καλαφορος', 'Καλαφοροσ', 'From Φιλακρος.', 'From Φιλακροσ.', "ΦΙΛΑΚΡΟΣ's"]) {
    assert.match(verdict(text), /holds? a listed name/, text);
  }
  assert.equal(verdict('Sent to Καλαφορ today'), 'passed', 'part of the name is not the name');
});

test('the protocol\'s own _meta names: the label before and the whole of what follows the slash are read as one text each (X668)', () => {
  const { rules } = read(rulesOf({ data: { find: ['card', 'uk-phone', 'date-of-birth'] } }));
  const withMeta = (meta) => testCall(rules, 'echo', { text: 'Hello.' }, '{"text":"Hello."}', null, { _meta: meta });
  assert.match(withMeta({ 'mcp/4111.1111.1111.1111': 1 }).reason.message, /the call's _meta holds a payment card number/);
  assert.match(withMeta({ 'x.mcp/07700.900.456': 1 }).reason.message, /the call's _meta holds a UK telephone number/);
  assert.match(withMeta({ 'io.modelcontextprotocol/born.14.03.1985': 1 }).reason.message, /the call's _meta holds a date of birth/);
  assert.equal(withMeta({ 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'dev.mcp/client.name': 'x', 'io.modelcontextprotocol/clientCapabilities': {} }), null);
});
