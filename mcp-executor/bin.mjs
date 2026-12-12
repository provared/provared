#!/usr/bin/env node
// provared-mcp-executor: the command.
//
//   provared-mcp-executor demo                             a demonstration with no passkey and no settings, in a
//                                                          new temporary folder: one call let through, one
//                                                          refused, and the book checked (demo.mjs)
//   provared-mcp-executor demo --stdio                     the same set-up, then the executor over stdio in
//                                                          front of the made-up server, as "stdio" runs, until
//                                                          its input closes: for an MCP client or inspector
//   provared-mcp-executor init    [--http]                 copy the example settings and rules into this folder,
//                                                          as executor.json (or executor-http.json) and
//                                                          content-rules.json; nothing is overwritten
//   provared-mcp-executor init    --http --demo            write settings for the HTTP executor in front of the
//                                                          demonstration's made-up server, run as a local
//                                                          program, with the OAuth sign-in; nothing is overwritten
//   provared-mcp-executor stdio  --config executor.json   run as the tool server the agent's client starts:
//                                                          start the real server, check and receipt each call
//   provared-mcp-executor http    --config executor-http.json
//                                                          run as a Streamable HTTP MCP server in front of an
//                                                          upstream HTTP MCP server, or of a local program
//                                                          started for each session, for several agents, each
//                                                          signing in with a secret of its own or through OAuth
//   provared-mcp-executor secret                           make a new secret for an agent, and print it with
//                                                          its hash (the hash goes into the settings)
//   provared-mcp-executor check   --config executor.json   say what each rule maps to, and what is wrong
//   provared-mcp-executor keys    --config executor.json [--out <file>] [--public-keys <file>]
//                                                          make the key files, if there are none, and print
//                                                          what goes into the permission: agent.keys, the
//                                                          executor's entry for "with", and the agent.software
//                                                          entry for the rules on content, where there are any
//                                                          (or write it to a new file, with --out), and the
//                                                          fingerprint of each agent's key set, which the
//                                                          signing window asks for. It needs no
//                                                          passkey's thumbprint and no secret hash yet, and
//                                                          writes nothing until all it needs has been read.
//                                                          Over HTTP, --public-keys writes the executor's two
//                                                          public keys to a new file, for the commands below
//   provared-mcp-executor compare --config executor.json [--book <file>] [--agent <name>]
//                                                          hold the executor's copy against a book (over HTTP,
//                                                          the named agent's copy and book)
//   provared-mcp-executor seal    --config <settings> [--agent <name>] [--offline]
//                                                          seal a book now, with the recorder's three keys
//                                                          or, where the settings name one, by the central
//                                                          sealer that holds them
//   provared-mcp-executor acknowledge --config <settings> [--agent <name>] [--set-aside <call,…>] [--offline]
//                                                          acknowledge the calls sent under a permission no
//                                                          longer in force that have no receipt, and set
//                                                          aside those named
//   provared-mcp-executor status  --config <settings> [--offline]
//                                                          the last seal, whether each book passes its check,
//                                                          and the calls waiting to be acknowledged
//   provared-mcp-executor owner   --config <settings> [--reset]
//                                                          with "oauth" in the settings, on a stopped executor:
//                                                          print a one-time link that sets up the owner's
//                                                          passkey, once, within 15 minutes; refused where an
//                                                          owner exists, unless --reset, which also ends every
//                                                          connection (DESIGN.md, section 14.1)
//   provared-mcp-executor upstream --discover (--config <settings> | --url <address> [--issuer <issuer>])
//                                                          find the upstream's authorisation server and say
//                                                          what the executor would do; nothing registered
//   provared-mcp-executor upstream --forget [<agent>] --config <settings>
//                                                          on a stopped executor: take an agent's tokens of
//                                                          the upstream, or every agent's, out of the file
//   provared-mcp-executor upstream --new-key <file>       a new key for the tokens file, in a new file
//                                                          (DESIGN.md, section 15)
//
// Over HTTP, "seal", "acknowledge" and "status" ask the running executor,
// with the administrator's secret from the environment
// (PROVARED_MCP_EXECUTOR_ADMIN_SECRET); with --offline they work on the
// files of an executor that is not running, and need no secret; without it
// they take --public-keys <file>. Over stdio
// there is no address to ask: "seal" and "acknowledge" take --offline
// only, and "status" reads the files. A command with --offline takes the
// lock on the files (lock.mjs), so it is refused while an executor runs on
// them. Before the secret is sent, the executor must show that it is the
// executor (identity.mjs, askRunning). The command checks that against the
// executor's public keys: those in "executor.keys", or those in the file
// --public-keys names, which holds no private key.
//
// "check", "keys" and "compare" read either kind of settings: the stdio
// executor's (with "server" and "agent") or the HTTP executor's (with
// "agents", and "upstream" or "server"). "stdio" writes nothing to its standard output
// but MCP messages; what it has to say goes to its standard error, one JSON
// object to a line, as does "http". "demo --stdio" first says one plain
// line there: that it is a demonstration, when its permission ends, and
// where the book is.
//
// Node.js's notice that its ML-DSA-87 signing is experimental is set aside
// (quiet.mjs, imported first); every other warning is printed.

import './quiet.mjs';
import { randomBytes } from 'node:crypto';
import { constants, copyFileSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import nodeHttp from 'node:http';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { keySetFingerprint } from 'provared';
import { loadCopyKey } from './copy.mjs';
import { compareCopyWithBook } from './compare.mjs';
import { checkConfig, loadRules, loadSigningKeys, openExecutor, readSettings, softwareEntry, statusFromFiles } from './executor.mjs';
import { jsonReaderFault } from './jsonrpc.mjs';
import { makeKeyFile, readIfThere } from './files.mjs';
import { PUBLIC_KEYS_ABOUT, checkIdentity, plainAddress, readPublicKeys } from './identity.mjs';
import { lockState } from './lock.mjs';
import { loadPins } from './pins.mjs';
import { makeRecorderKeyFile, plainText, readRecorderKeyFile } from './sealing.mjs';

// http.mjs and oauth.mjs are loaded here, and not in the lines above: loading them holds the library's passkey checks against what the executor uses (owner.mjs, X281). Where the library lacks them, no command runs, as before; what is new is that the command then prints the executor's own message, and nothing round it, and ends with 1 (see the last lines). Any other error in loading them is thrown on as it is.
let libraryProblem = null;
let loaded = [{}, {}];
try {
  loaded = [await import('./http.mjs'), await import('./oauth.mjs')];
} catch (e) {
  if (e?.code !== 'ERR_PROVARED_LIBRARY') throw e;
  libraryProblem = e.message;
}
const { ADMIN_PATH, checkHttpConfig, httpStatusFromFiles, newSecret, openHttpExecutor, readHttpSettings, secretHash } = loaded[0];
const { makeOwnerSetup } = loaded[1];

const HERE = dirname(fileURLToPath(import.meta.url));
const VERSION = JSON.parse(readFileSync(join(HERE, 'package.json'), 'utf8')).version;
/** The variable of the environment that holds the administrator's secret, for the commands that ask a running HTTP executor. */
const ADMIN_SECRET_ENV = 'PROVARED_MCP_EXECUTOR_ADMIN_SECRET';
/** How often a command asks a running executor that answers "busy" to its challenge, and how long it waits before it asks again: milliseconds. */
const HELLO_TRIES = 5;
const HELLO_PAUSE_MS = 500;

const USAGE = `provared-mcp-executor ${VERSION}: an executor for MCP tool servers. It holds the server's credentials, checks each tool call against a permission a person signed, sends on the calls the permission allows, and writes a signed, countersigned receipt for each. Evidence, not a verdict.

  provared-mcp-executor demo    [--stdio]    try it with no passkey and no settings
  provared-mcp-executor init    [--http]     copy the example settings into this folder
  provared-mcp-executor init    --http --demo   settings for the demonstration's made-up server behind the HTTP executor
  provared-mcp-executor stdio   --config executor.json
  provared-mcp-executor http    --config executor-http.json
  provared-mcp-executor secret
  provared-mcp-executor check   --config <settings>
  provared-mcp-executor keys    --config <settings> [--out <file>] [--public-keys <file>]
  provared-mcp-executor compare --config <settings> [--book <file>] [--agent <name>] [--sealer <fingerprint>]
  provared-mcp-executor seal    --config <settings> [--agent <name>] [--offline | --public-keys <file>]
  provared-mcp-executor acknowledge --config <settings> [--agent <name>] [--set-aside <call,…>] [--offline | --public-keys <file>]
  provared-mcp-executor status  --config <settings> [--offline | --public-keys <file>]
  provared-mcp-executor owner   --config <settings> [--reset]
  provared-mcp-executor upstream --discover (--config <settings> | --url <address> [--issuer <issuer>])
  provared-mcp-executor upstream --forget [<agent>] --config <settings>
  provared-mcp-executor upstream --new-key <file>
  provared-mcp-executor tools   --config <settings> [--agent <name>] [--approve <tool> ... | --approve-all]
                                [--approve-instructions] [--approve-server-info] [--approve-prompt <name> ...]
                                [--approve-resource <uri> ...] [--approve-template <uri template> ...]
  provared-mcp-executor tools   --config <settings> --seen [--agent <name>] [--approve <tool> --fingerprint <fingerprint>]
  provared-mcp-executor --version

Over HTTP, "seal", "acknowledge" and "status" ask the running executor, with the administrator's secret in
${ADMIN_SECRET_ENV}; with --offline they work on the files of an executor that is not running, and need
no secret. Over stdio there is no address to ask: "seal" and "acknowledge" take --offline only, and "status"
reads the files. A command with --offline is refused while an executor runs on the same files. The secret is
sent only once the executor has shown, with its own keys, that it is the executor. The command checks that
against the executor's public keys: those in "executor.keys", or, where it may not read that file, those in
the file --public-keys names, which "keys --public-keys <file>" writes and which holds no private key.

Where the settings name a central sealer ("recorder.sealer"), a seal is asked of it; "status" asks it how
many lines of each book it holds; and a command that opens the files to write (--offline) needs its answer
first, as a start does.

"owner" is for settings with "oauth", and works on the files of an executor that is not running: it prints a
link that sets up the owner's passkey, once, within 15 minutes. Where an owner exists it is refused, unless
--reset, which removes the owner and ends every connection, with its tokens.

"upstream" is for settings with "upstream.oauth", on a stopped executor. --discover finds the upstream's
authorisation server and prints what it found and what the executor would do; it registers nothing and opens
no browser. --forget takes one agent's tokens, or every agent's, out of the tokens file, keeping the
registrations; with no key, or one that does not open the file, it takes the file away whole where no agent
is named, and does nothing where one is. --new-key
writes a new key for the tokens file to a new file.

"tools" is for settings with "pins". It lists the tool server's tools as the executor reaches them (with
--agent, through that agent's connection; required with "upstream.oauth", and then refused while the
executor runs) and compares each tool that has a rule with the pins file: same, changed, new or missing.
--approve writes the listed definition of the tool it names into the pins file (it may be given more than
once); --approve-all, of every tool that is new or changed. With --seen it reaches no tool server: it shows the
definitions the executor last listed to its agents that were not the approved ones (the seen file beside the
pins file), and --approve writes the one seen, with --fingerprint, which refuses it unless it has that
fingerprint (--fingerprint=<fingerprint> is taken too); --agent is needed where agents were listed different
ones. It also compares the instructions and the server's title and description (serverInfo) in the tool
server's answer to initialize, and each prompt, resource and resource template it lists, with the pins
file; --approve-instructions, --approve-server-info, --approve-prompt, --approve-resource and
--approve-template write them, and --approve-all writes every one that is new or changed as well. A list
the server does not answer (method not found) is taken as listing nothing. --seen shows tools only. A
running executor uses what is written from its next list or call, with no restart.

Exit codes: 0 done, or all is well; 1 not done, or something to look at (status: a book that fails its check,
a call waiting, an agent stopped; compare: a disagreement; acknowledge: a call still waits; http, at its stop:
a connection's end that could not be written to the state file); 2 the command
could not run; 3 (compare) the calls set aside are the only disagreement.`;

/** What the commands that work on the files say first, on the standard error. */
const OFFLINE_NOTICE = 'the files are opened here, for this command alone; it is refused if an executor is running on them.';

/** What to do with what "keys" prints, said in one line on the standard error. */
const KEYS_NEXT = 'What to do with this: it goes into the permission the person signs with a passkey: "agent" as the permission\'s agent (over HTTP, one for each agent), the "with" entry in its "with", and "requires" as it is. Then put the passkey\'s thumbprint in issuerKeys and run "check" (README, "Set it up").';

/** The example files "init" copies into the current folder: [file in the package, name in the folder]. */
const EXAMPLES = {
  stdio: [['executor.example.json', 'executor.json'], ['content-rules.example.json', 'content-rules.json']],
  http: [['executor-http.example.json', 'executor-http.json'], ['content-rules.example.json', 'content-rules.json']],
};

/** Whether a folder is there or can be made: the nearest part of its path that exists is a folder. */
function canMakeFolder(folder) {
  let at = folder;
  while (!existsSync(at)) {
    const up = dirname(at);
    if (up === at) return false;
    at = up;
  }
  try {
    return statSync(at).isDirectory();
  } catch {
    return false;
  }
}

/** Whether two paths name the same file (letter case aside on Windows). */
function samePath(a, b) {
  const [x, y] = [resolve(a), resolve(b)];
  return process.platform === 'win32' ? x.toLowerCase() === y.toLowerCase() : x === y;
}

/**
 * What "Sealed: ..." adds where the seal carries a time-stamp, with the
 * fingerprint of the certificate that signed it (X344); and, for a central
 * sealer's seal that carries none, that it carries none (X348).
 */
const stampWords = (sealed) => {
  if (sealed?.stamped === false) return ', with no time-stamp';
  if (sealed?.stamped !== true) return '';
  const by = typeof sealed.stampedBy === 'string' && /^[A-Za-z0-9_-]{43}$/.test(sealed.stampedBy) ? ` signed by the certificate ${sealed.stampedBy}` : '';
  return `, with a time-stamp${by}`;
};

/** Whether the settings are the HTTP executor's (several agents, one upstream) rather than the stdio executor's. */
const isHttp = (config) => config !== null && typeof config === 'object' && !Array.isArray(config) && Object.hasOwn(config, 'agents');

function option(args, name) {
  const at = args.indexOf(name);
  if (at === -1) return undefined;
  if (args.indexOf(name, at + 1) !== -1) throw new Error(`${name} is given twice.`);
  const value = args[at + 1];
  if (value === undefined || value.startsWith('--')) throw new Error(`${name} needs a value.`);
  return value;
}

/**
 * The value of "tools --fingerprint", or null (X587). A fingerprint is 43
 * characters of base64url, and one in 4,096 begins with "--": such a value
 * is taken as the fingerprint, not as an option. "--fingerprint=<value>"
 * is taken too (the caller splits it).
 */
function fingerprintOption(args) {
  const at = args.indexOf('--fingerprint');
  if (at === -1) return null;
  if (args.indexOf('--fingerprint', at + 1) !== -1) throw new Error('--fingerprint is given twice.');
  const value = args[at + 1];
  if (value === undefined || value === '' || (value.startsWith('--') && !/^[A-Za-z0-9_-]{43}$/.test(value))) throw new Error('--fingerprint needs a value: the fingerprint "tools --seen" prints after "seen".');
  return value;
}

function readConfig(args) {
  const path = option(args, '--config');
  if (!path) throw new Error('Name the settings file: --config executor.json');
  const full = isAbsolute(path) ? path : resolve(path);
  let config;
  try {
    config = JSON.parse(readFileSync(full, 'utf8').replace(/^﻿/, ''));
  } catch (e) {
    throw new Error(`The settings file ${full} could not be read as JSON (${e.code ?? e.message}).`);
  }
  return { config, root: dirname(full) };
}

/** The agent a command is for: over HTTP, the one --agent names; over stdio, the only one (null), and --agent is not taken. */
function agentOf(config, args, what) {
  const name = option(args, '--agent');
  if (!isHttp(config)) {
    if (name !== undefined) throw new Error('These settings are the stdio executor\'s, which has one agent: --agent is not taken.');
    return null;
  }
  const names = config.agents !== null && typeof config.agents === 'object' ? Object.keys(config.agents) : [];
  if (!name) throw new Error(`Name the agent ${what}: --agent <name> (one of ${names.join(', ')}).`);
  if (!names.includes(name)) throw new Error(`The settings name no agent "${name}" (they name ${names.join(', ')}).`);
  return name;
}

/** Refuse any option a command does not know, so that a mistyped option is not taken for none. "flags" take no value; "valued" take one. */
function onlyOptions(command, args, flags, valued) {
  for (let i = 1; i < args.length; i++) {
    if (valued.includes(args[i])) i += 1;
    else if (!flags.includes(args[i])) throw new Error(`${command} takes no "${args[i]}"; only ${[...valued.map((v) => `${v} <value>`), ...flags].join(', ')}. Nothing was done.`);
  }
}

/** The exit code of "status": 0 where every book shown passes its check (or is not there yet), no call waits to be acknowledged and no agent has stopped; 1 otherwise. */
function statusCode(value) {
  const agents = value?.agent ? [value.agent] : Object.values(value?.agents ?? {});
  return agents.every((a) => a && !a.problem && a.sound !== false && !a.stopped && (a.receiptsMissing ?? []).length === 0) ? 0 : 1;
}

/**
 * The file of the executor's public keys that --public-keys names, for a
 * command that asks a running executor; null where it names none. Refused
 * where the command asks no running executor ("asks" false), so that the
 * option is not taken for something it does not do.
 */
function publicKeysOption(args, asks) {
  const path = option(args, '--public-keys');
  if (path === undefined) return null;
  if (!asks) throw new Error('--public-keys names the file of public keys that a running HTTP executor is checked against. This command asks no running executor: it works on the files. Nothing was done.');
  return isAbsolute(path) ? path : resolve(path);
}

/** Open the executor on its files, for a command run with --offline: no server is started, nothing listens, no credential is read. */
function openOffline(config, root) {
  return isHttp(config) ? openHttpExecutor(config, { root, offline: true }) : openExecutor(config, { root, offline: true });
}

/**
 * Ask the running HTTP executor at one of its own addresses, with the
 * administrator's secret from the environment. Gives {status, value}.
 *
 * The secret is sent only to the executor of these settings. Whatever
 * listens at the settings' address is first sent a fresh challenge, with no
 * secret (POST /provared/hello), and must answer with the executor's two
 * signatures over it and over the address and port this command connected
 * to, which are checked against the executor's public keys
 * (identity.mjs). The secret then goes on that same connection and no
 * other.
 *
 * The public keys are those in "publicKeys", the file --public-keys
 * names, or else those in the executor's key file ("executor.keys"), of
 * which the public parts alone are read: the command loads no private key
 * (X166).
 *
 * The answer is waited for as long as a call may take ("timeout") and half
 * a minute more: a seal waits its turn behind a call in progress.
 */
async function askRunning(config, root, method, path, body, hint, publicKeys = null) {
  const secret = process.env[ADMIN_SECRET_ENV];
  if (!secret) throw new Error(`Put the administrator's secret in the environment: ${ADMIN_SECRET_ENV}.`);
  if (publicKeys === null && (typeof config.executor?.keys !== 'string' || config.executor.keys === '')) throw new Error('The settings name no key file of the executor ("executor.keys"), and no file of its public keys is named (--public-keys), so the command cannot tell whether it is the executor that answers. The administrator\'s secret was not sent.');
  const keysAt = publicKeys ?? (isAbsolute(config.executor.keys) ? config.executor.keys : resolve(root, config.executor.keys));
  const keysNamed = publicKeys === null ? 'the executor\'s key file ("executor.keys")' : 'the file --public-keys names';
  let keys;
  try {
    keys = await readPublicKeys(keysAt);
  } catch (e) {
    throw new Error(`${e.message} The command checks the executor against the public keys in ${keysNamed}${publicKeys === null ? '; where it may not read that file, "keys --public-keys <file>" writes the public keys alone to a file, and --public-keys <file> names it here' : ''}. The administrator's secret was not sent.`);
  }
  const listen = config.listen ?? {};
  // An executor that listens on every address is asked at the local one.
  const host = listen.host === undefined || listen.host === '0.0.0.0' ? '127.0.0.1' : listen.host === '::' ? '::1' : listen.host;
  const port = listen.port ?? 8796;
  const wait = (Number.isInteger(config.timeout) ? config.timeout : 300000) + 30000;
  // One connection for both requests.
  const agent = new nodeHttp.Agent({ keepAlive: true, maxSockets: 1 });
  const send = (how, where, headers, value, provedOn) =>
    new Promise((done, failed) => {
      const data = value === undefined ? undefined : Buffer.from(JSON.stringify(value));
      const req = nodeHttp.request({ host, port, method: how, path: where, agent, headers: { ...headers, ...(data ? { 'content-type': 'application/json', 'content-length': data.length } : {}) } }, (res) => {
        // The connection the answer came on, and where it leads: read now, before the answer's end hands the connection back.
        const socket = res.socket;
        const address = socket.remoteAddress;
        const remotePort = socket.remotePort;
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('error', failed);
        res.on('end', () => {
          let answer;
          try {
            answer = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          } catch {
            answer = undefined;
          }
          done({ status: res.statusCode, value: answer, socket, address, port: remotePort });
        });
      });
      req.setTimeout(wait, () => req.destroy(new Error(`What listens at ${host}:${port} gave no answer within ${wait} ms.`)));
      req.on('error', (e) => failed(e.code === 'ECONNREFUSED' ? new Error(`The executor is not running at ${host}:${port}. ${hint}`) : e));
      req.on('socket', (socket) => {
        // Nothing of the request, its headers included, is written before this: the secret goes only on the connection the executor proved itself on.
        if (provedOn && socket !== provedOn) return req.destroy(new Error(`The connection on which the executor at ${host}:${port} showed that it is the executor was closed before the administrator's secret could be sent on it. The secret was not sent. Try again.`));
        req.end(data);
      });
    });
  try {
    const challenge = randomBytes(32).toString('base64url');
    let hello;
    for (let asked = 1; ; asked += 1) {
      hello = await send('POST', `${ADMIN_PATH}/hello`, {}, { challenge });
      // "busy" is no sign of another listener: the executor signs for few questions at once, and says to ask again.
      if (hello.status !== 503 || hello.value?.code !== 'busy') break;
      if (asked === HELLO_TRIES) throw new Error(`What answers at ${host}:${port} says that it is busy: each of the ${HELLO_TRIES} times this command asked, it answered that it is signing for as many such questions as it takes at once (503, "busy"). The administrator's secret was not sent. Run the command again.`);
      await new Promise((done) => setTimeout(done, HELLO_PAUSE_MS));
    }
    const notProved = (why) => new Error(`What answers at ${host}:${port} did not show that it is the executor of these settings: ${why} The administrator's secret was not sent.`);
    if (hello.status === 404 && hello.value?.code === 'not-found' && /no administrator's secret/.test(hello.value.message ?? '')) throw notProved('it says that its settings name no administrator\'s secret ("admin"), so its own addresses answer nothing.');
    if (hello.status !== 200 || hello.value === undefined) throw notProved(`it answered ${hello.status} where the executor signs the challenge it is sent.`);
    if (!(await checkIdentity(keys, challenge, plainAddress(hello.address), hello.port, hello.value.signatures))) throw notProved(`its signatures do not check under the public keys in ${keysNamed}, over this command's challenge and the address it connected to.`);
    const answer = await send(method, path, { authorization: `Bearer ${secret}` }, body, hello.socket);
    if (answer.value === undefined) throw new Error('The executor gave an answer that is not JSON.');
    return { status: answer.status, value: answer.value };
  } finally {
    agent.destroy();
  }
}

/**
 * "init --http --demo": settings for the HTTP executor in front of the
 * demonstration's made-up server (demo/server.mjs, the tools "echo" and
 * "add"), run as a local program, with the OAuth sign-in and one agent kept
 * for a connection. So the executor can be tried from a client that signs
 * in through OAuth with no tool server of anyone's. Three files are written
 * in the current folder, none over a file already there: the settings, the
 * demonstration's rules on content, and the made-up credential the made-up
 * server asks for. The permission is still a person's to sign, with a
 * passkey: nothing here is signed by a stand-in.
 */
function initHttpDemo() {
  const settingsAt = resolve('executor-http.json');
  const rulesAt = resolve('content-rules.json');
  const tokenAt = resolve('demo-token');
  const there = [settingsAt, rulesAt, tokenAt].filter((path) => existsSync(path));
  if (there.length) throw new Error(`Nothing was written: ${there.join(' and ')} already ${there.length > 1 ? 'exist' : 'exists'}. Move ${there.length > 1 ? 'them' : 'it'}, or run init in another folder.`);
  const agent = 'connection-1';
  const settings = {
    name: 'Provared MCP executor, demonstration',
    service: 'executor',
    listen: { host: '127.0.0.1', port: 8796 },
    path: '/mcp',
    // The made-up server, started by this Node.js, in this folder, where its made-up credential is.
    server: { command: process.execPath, args: [join(HERE, 'demo', 'server.mjs')], env: { DEMO_TOKEN: { file: 'demo-token' } } },
    oauth: { issuer: '<public https address of the reverse proxy, such as https://guard.example.com>', clients: ["<address of the client's metadata document>"], state: 'oauth-state.json' },
    agents: { [agent]: { oauth: true, slip: `slips/${agent}.json`, book: `books/${agent}.jsonl`, keys: `keys/${agent}.jwk`, issuerKeys: ["<thumbprint of the person's passkey>"] } },
    executor: { keys: 'keys/executor.jwk' },
    tools: { echo: { action: 'demo.echo' }, add: { action: 'demo.add' } },
    contentRules: 'content-rules.json',
    unlisted: 'refuse',
    hideUnlisted: true,
    allowedOrigins: [],
  };
  writeFileSync(settingsAt, `${JSON.stringify(settings, null, 2)}\n`, { flag: 'wx' });
  copyFileSync(join(HERE, 'demo', 'content-rules.json'), rulesAt, constants.COPYFILE_EXCL);
  writeFileSync(tokenAt, `${randomBytes(16).toString('hex')}\n`, { mode: 0o600, flag: 'wx' });
  const name = basename(settingsAt);
  const steps = [
    `In ${name}, put in each value written <like this>: the public https address the executor is reached at ("oauth.issuer"), the address of the client's metadata document ("oauth.clients") and, once the permission is signed, the passkey's thumbprint.`,
    `provared-mcp-executor keys --config ${name}`,
    `The person signs a permission for the agent "${agent}" with a passkey, holding what "keys" printed, for the actions demo.echo and demo.add; save it as slips/${agent}.json (in the folder slips/, which you make), and put the passkey's thumbprint in its "issuerKeys".`,
    `provared-mcp-executor check --config ${name}   (it lists every problem left)`,
    `provared-mcp-executor owner --config ${name}   (the link that sets up the owner's passkey), then: provared-mcp-executor http --config ${name}`,
  ];
  process.stdout.write(`Wrote ${[settingsAt, rulesAt, tokenAt].join(', ')}.\nThese settings run the demonstration's made-up server (${settings.server.args[0]}; the tools "echo" and "add", which reach no network) as a local program behind the executor, one for each session. The file demo-token holds a made-up credential, made now, which that server asks for.\nNext:\n${steps.map((s, i) => `  ${i + 1}. ${s}`).join('\n')}\n`);
  return 0;
}

/** "stdio" (and "demo --stdio"): run the executor over this process's standard input and output until the server ends. */
async function runStdio({ config, root }) {
  const executor = await openExecutor(config, { root });
  const ended = await executor.attach(process.stdin, process.stdout);
  // The server has ended and every receipt is written: the executor ends
  // too, whether or not the client still holds its input open (the
  // client restarts it, as the specification says).
  process.exit(typeof ended.code === 'number' ? ended.code : 1);
}

async function main(args) {
  const command = args[0];
  if (!command || command === '--help' || command === '-h') {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  if (command === '--version' || command === '-v') {
    process.stdout.write(`provared-mcp-executor ${VERSION}\n`);
    return 0;
  }
  if (command === 'demo') {
    const unknown = args.slice(1).filter((a) => a !== '--stdio');
    if (unknown.length) throw new Error(`demo takes no ${unknown.map((a) => `"${a}"`).join(', ')}; only --stdio.`);
    const { prepareStdioDemo, runDemo } = await import('./demo.mjs');
    if (!args.includes('--stdio')) return (await runDemo()).ok ? 0 : 1;
    // Nothing on the standard output but MCP messages.
    const { settingsPath, notice } = await prepareStdioDemo();
    process.stderr.write(`provared-mcp-executor: ${notice}\n`);
    return runStdio(readConfig(['--config', settingsPath]));
  }
  if (command === 'init') {
    const http = args.includes('--http');
    const unknown = args.slice(1).filter((a) => a !== '--http' && a !== '--demo');
    if (unknown.length) throw new Error(`init takes no ${unknown.map((a) => `"${a}"`).join(', ')}; only --http and, with it, --demo.`);
    if (args.includes('--demo')) {
      if (!http) throw new Error('init takes --demo only with --http: settings for the demonstration\'s made-up server behind the HTTP executor. For the demonstration over stdio, run "provared-mcp-executor demo". Nothing was written.');
      return initHttpDemo();
    }
    const files = EXAMPLES[http ? 'http' : 'stdio'].map(([from, to]) => [join(HERE, from), resolve(to)]);
    // Nothing is written unless every file can be: none is overwritten.
    const there = files.filter(([, to]) => existsSync(to)).map(([, to]) => to);
    if (there.length) throw new Error(`Nothing was written: ${there.join(' and ')} already ${there.length > 1 ? 'exist' : 'exists'}. Move ${there.length > 1 ? 'them' : 'it'}, or run init in another folder.`);
    for (const [from, to] of files) copyFileSync(from, to, constants.COPYFILE_EXCL);
    const settings = basename(files[0][1]);
    const steps = http
      ? [
          `In ${settings}, put in each value written <like this>: the upstream's credential file, and each agent's secret hash ("provared-mcp-executor secret" makes a secret and its hash); set "upstream.url" to your HTTP MCP server and "tools" to its tools; and change content-rules.json to rules of your own, or take "contentRules" out.`,
          `provared-mcp-executor keys --config ${settings}`,
          'The person signs a permission for each agent with a passkey, holding what "keys" printed; save each where its "slip" says (in the folder slips/, which you make), and put the passkey\'s thumbprint in its "issuerKeys".',
          `provared-mcp-executor check --config ${settings}   (it lists every problem left)`,
        ]
      : [
          `In ${settings}, put in each value written <like this>: your MCP tool server's program, the folder it runs in and the file that holds its credential; set "tools" to its tools; and change content-rules.json to rules of your own, or take "contentRules" out.`,
          `provared-mcp-executor keys --config ${settings}`,
          'The person signs the permission with a passkey, holding what "keys" printed; save it as slip.json, and put the passkey\'s thumbprint in "agent.issuerKeys".',
          `provared-mcp-executor check --config ${settings}   (it lists every problem left)`,
        ];
    process.stdout.write(`Wrote ${files.map(([, to]) => to).join(' and ')}, copied from the examples in ${HERE}.\nNext:\n${steps.map((s, i) => `  ${i + 1}. ${s}`).join('\n')}\n`);
    return 0;
  }
  if (command === 'stdio') return runStdio(readConfig(args));
  if (command === 'http') {
    const { config, root } = readConfig(args);
    const executor = await openHttpExecutor(config, { root });
    await executor.listen();
    const stop = async () => {
      const { endsNotWritten, tokensNotWritten } = await executor.close();
      // Tokens renewed while the executor ran that the tokens file does not hold: the provider may have spent the refresh token the file still holds, so the next start may find that agent not connected (DESIGN.md, X478).
      if (tokensNotWritten === true) await new Promise((done) => process.stderr.write('provared-mcp-executor: tokens of the upstream renewed while the executor ran could not be written to the tokens file (upstream.oauth.tokens), even at this stop. The file holds the ones before, which the provider may no longer take: an agent may need to be connected again.\n', done));
      // A connection ended while the executor ran, and the state file could not be written since, even now: the file still holds it, so the next start would bring it back. That must not pass unseen (DESIGN.md, X210).
      if (endsNotWritten.length > 0) {
        const one = endsNotWritten.length === 1;
        process.stderr.write(
          `provared-mcp-executor: ${endsNotWritten.length} connection${one ? ' was' : 's were'} ended, and ${one ? 'its' : 'their'} end could not be written to the state file (oauth.state), even at this stop:\n` +
            `${endsNotWritten.map((c) => `  agent "${c.agent}", client "${c.client}" (${c.why})\n`).join('')}` +
            `The file still holds ${one ? 'it' : 'them'}, so the next start would bring ${one ? 'it' : 'them'} back, with ${one ? 'its' : 'their'} tokens. Before the executor is started again, see that the file can be written and take the entry of ${one ? 'that agent' : 'each of those agents'} out of its "grants"; or run "provared-mcp-executor owner --reset", which removes the owner and ends every connection.\n`,
          // The process ends only once the text has gone out.
          () => process.exit(1),
        );
        return;
      }
      process.exit(tokensNotWritten === true ? 1 : 0);
    };
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
    return null;
  }
  if (command === 'secret') {
    const secret = newSecret();
    process.stdout.write(`The secret (give it to the agent, or, where it is the administrator's, keep it from every agent; it is not stored anywhere):\n  ${secret}\nIts hash (put it in the settings: as the agent's "secretHash", or as "admin.secretHash" for the administrator's):\n  ${secretHash(secret)}\n`);
    return 0;
  }
  if (command === 'check') {
    const { config, root } = readConfig(args);
    const report = isHttp(config) ? await checkHttpConfig(config, root) : await checkConfig(config, root);
    // The start's test of the JSON reader, here too: a warning, not a problem, since a start goes on as it says (X577).
    const readerFault = jsonReaderFault();
    if (readerFault) report.warnings.push(readerFault);
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return report.problems.length ? 1 : 0;
  }
  if (command === 'keys') {
    const { config, root } = readConfig(args);
    const http = isHttp(config);
    // The passkeys' thumbprints and the secret hashes are not needed yet: they come after.
    const { settings, problems } = http ? readHttpSettings(config, root, { keysOnly: true }) : readSettings(config, root, { keysOnly: true });
    if (problems.length) throw new Error(`The settings have problems:\n- ${problems.join('\n- ')}`);
    const out = option(args, '--out');
    const outAt = out ? (isAbsolute(out) ? out : resolve(out)) : null;
    // The executor's public keys alone, in a file of their own, for the commands that ask a running executor (X166).
    const publicOut = option(args, '--public-keys');
    const publicAt = publicOut ? (isAbsolute(publicOut) ? publicOut : resolve(publicOut)) : null;
    if (publicAt && !http) throw new Error('Nothing was written: --public-keys writes the public keys that the commands check a running HTTP executor against, and these settings are the stdio executor\'s, which no command asks.');
    // Everything "keys" needs is read and checked before anything is
    // written: the rules file, each key file already there, and that the
    // folder of each file it would write can be made (its nearest folder
    // that exists is a folder, not a file). A write can still fail after
    // that (a full disk, a folder it may not write in).
    const software = settings.contentRules ? [softwareEntry(settings.name, (await loadRules(settings.contentRules)).fingerprint)] : undefined;
    // The pins file's own fingerprint, where the settings name one and it is there: read strictly first, as the rules file is (X548). One not made yet is said so.
    const pins = settings.pins && existsSync(settings.pins) && statSync(settings.pins).size > 0 ? await loadPins(settings.pins) : null;
    const agents = http ? [...settings.agents].map(([name, paths]) => [name, paths.keys]) : [[null, settings.agent.keys]];
    const keyPaths = [settings.executor.keys, ...agents.map(([, path]) => path)];
    for (const path of keyPaths) {
      if (existsSync(path)) await loadSigningKeys(path);
      else if (!canMakeFolder(dirname(path))) throw new Error(`Nothing was written: the key file ${path} cannot be made, since a file stands where its folder would be.`);
    }
    // The recorder's three keys for sealing, where the settings name a recorder: a file of its own.
    const recorderAt = settings.recorder?.keys ?? null;
    if (recorderAt) {
      if (keyPaths.some((path) => samePath(path, recorderAt))) throw new Error(`Nothing was written: recorder.keys (${recorderAt}) is also the key file of the executor or of an agent. The recorder has a key file of its own.`);
      if (existsSync(recorderAt)) await readRecorderKeyFile(recorderAt);
      else if (!canMakeFolder(dirname(recorderAt))) throw new Error(`Nothing was written: the key file ${recorderAt} cannot be made, since a file stands where its folder would be.`);
    }
    if (outAt) {
      if ([...keyPaths, ...(recorderAt ? [recorderAt] : [])].some((path) => samePath(path, outAt))) throw new Error(`Nothing was written: ${outAt} (--out) is a key file of the settings. Name another file.`);
      if (existsSync(outAt)) throw new Error(`Nothing was written: ${outAt} (--out) already exists. Name a new file.`);
      if (!canMakeFolder(dirname(outAt))) throw new Error(`Nothing was written: ${outAt} (--out) cannot be made, since a file stands where its folder would be.`);
    }
    if (publicAt) {
      if ([...keyPaths, ...(recorderAt ? [recorderAt] : [])].some((path) => samePath(path, publicAt))) throw new Error(`Nothing was written: ${publicAt} (--public-keys) is a key file of the settings. Name another file.`);
      if (outAt && samePath(outAt, publicAt)) throw new Error(`Nothing was written: --out and --public-keys name the same file, ${publicAt}. Name two files.`);
      if (existsSync(publicAt)) throw new Error(`Nothing was written: ${publicAt} (--public-keys) already exists. Name a new file.`);
      if (!canMakeFolder(dirname(publicAt))) throw new Error(`Nothing was written: ${publicAt} (--public-keys) cannot be made, since a file stands where its folder would be.`);
    }
    const executor = await makeKeyFile(settings.executor.keys, 'agent');
    // The agent.software entry for the rules on content, where the settings name a rules file.
    const entry = (agent, who) => ({ agent: { name: who, keys: agent, ...(software ? { software } : {}) }, with: { id: settings.service, name: settings.name, keys: executor }, requires: [{ need: 'countersignature' }] });
    let result;
    if (http) {
      result = {};
      for (const [name, path] of agents) result[name] = entry(await makeKeyFile(path, 'agent'), `${name}, through ${settings.name}`);
    } else result = entry(await makeKeyFile(agents[0][1], 'agent'), `An agent, through ${settings.name}`);
    const text = `${JSON.stringify(result, null, 2)}\n`;
    if (outAt) {
      mkdirSync(dirname(outAt), { recursive: true });
      writeFileSync(outAt, text, { flag: 'wx' });
      process.stderr.write(`provared-mcp-executor: wrote ${outAt}. ${KEYS_NEXT}\n`);
    } else {
      process.stdout.write(text);
      process.stderr.write(`provared-mcp-executor: ${KEYS_NEXT}\n`);
    }
    if (publicAt) {
      // The form of a key file, with the public keys and nothing private in it.
      mkdirSync(dirname(publicAt), { recursive: true });
      writeFileSync(publicAt, `${JSON.stringify({ about: PUBLIC_KEYS_ABOUT, keys: executor }, null, 2)}\n`, { flag: 'wx' });
      process.stderr.write(`provared-mcp-executor: wrote the executor's two public keys to ${publicAt}. It holds no private key and is no secret. "status", "seal" and "acknowledge" check a running executor against it where --public-keys names it; keep it where only the administrator can change it.\n`);
    }
    // The fingerprint of each agent's key set, always: the signing window asks for it before the person signs a
    // permission for keys it has not seen. A central sealer starts a recorder's books only from permissions for
    // the agents it was named with, each by the same fingerprint.
    const named = http ? Object.entries(result).map(([name, e]) => [`the agent "${name}"`, e.agent.keys]) : [['the agent', result.agent.keys]];
    const sealer = config.recorder?.sealer !== undefined ? ' The central sealer is told it too, when this recorder is added (provared-sealer add-recorder --agent).' : '';
    for (const [who, keys] of named) process.stderr.write(`provared-mcp-executor: the fingerprint of the key set of ${who} is ${await keySetFingerprint(keys)}: the signing window asks for it before the person signs a permission for these keys, the whole of it or at least its first 16 characters. Copy it from here only once the signing window has opened, and check that what the box then shows is the one printed here. If the window says it does not match, the keys it holds are not this agent's: do not sign.${sealer}\n`);
    if (recorderAt) {
      // The recorder's keys go into no permission: what a reader needs is the fingerprint of the key set.
      const fingerprint = await keySetFingerprint(await makeRecorderKeyFile(recorderAt));
      process.stderr.write(`provared-mcp-executor: the recorder's keys, with which the books are sealed, are in ${recorderAt}. The fingerprint of its key set is ${fingerprint}: whoever checks a book names it as the recorder they expect (the checker's --sealer).\n`);
    }
    if (pins) process.stderr.write(`provared-mcp-executor: the fingerprint of the pins file ${pins.path} is ${pins.fingerprint} (the SHA-256 of its content in the one form of RFC 8785): write it down beside the agent's keys. It goes into no permission.\n`);
    else if (settings.pins) process.stderr.write(`provared-mcp-executor: the pins file ${settings.pins} is not made yet, so it has no fingerprint to write down. Make it with "provared-mcp-executor tools --config <settings> --approve-all", and run "keys" again to print it.\n`);
    return 0;
  }
  if (command === 'compare') {
    onlyOptions(command, args, [], ['--config', '--book', '--agent', '--sealer']);
    const { config, root } = readConfig(args);
    const { settings, problems } = isHttp(config) ? readHttpSettings(config, root) : readSettings(config, root);
    if (problems.length) throw new Error(`The settings have problems:\n- ${problems.join('\n- ')}`);
    let paths;
    if (isHttp(config)) {
      const name = option(args, '--agent');
      if (!name) throw new Error(`Name the agent whose copy and book to compare: --agent <name> (one of ${[...settings.agents.keys()].join(', ')}).`);
      paths = settings.agents.get(name);
      if (!paths) throw new Error(`The settings name no agent "${name}" (they name ${[...settings.agents.keys()].join(', ')}).`);
    } else paths = { ...settings.agent, copy: settings.executor.copy, copyKey: settings.executor.copyKey };
    const bookPath = option(args, '--book');
    const bookAt = bookPath ? (isAbsolute(bookPath) ? bookPath : resolve(bookPath)) : paths.book;
    if (!existsSync(bookAt)) throw new Error(`The book ${bookAt} does not exist.`);
    const copyKey = loadCopyKey(paths.copyKey, { create: false });
    if (!copyKey) throw new Error(`The copy key ${paths.copyKey} does not exist: the executor has not run yet, or the key was moved. Nothing to compare.`);
    // The recorder a seal in the book must be signed by: the one --sealer names by the fingerprint of its key set (as the
    // checker's --sealer; several with commas), or else the recorder of the settings, where its key file is here. The
    // answer says which was expected (book.sealersExpected), or null where a seal's keys were compared with nothing.
    const named = option(args, '--sealer');
    let sealKeys = null;
    if (named !== undefined) {
      sealKeys = named.split(',').map((s) => s.trim()).filter(Boolean);
      if (sealKeys.length === 0 || !sealKeys.every((f) => /^[A-Za-z0-9_-]{43}$/.test(f))) throw new Error('--sealer must be the fingerprint of a recorder\'s key set (43 characters of base64url), or several with commas between them.');
    } else if (settings.recorder?.sealer) sealKeys = [settings.recorder.sealer.keySet];
    else if (settings.recorder && existsSync(settings.recorder.keys)) sealKeys = [await keySetFingerprint(await readRecorderKeyFile(settings.recorder.keys))];
    const result = await compareCopyWithBook({ copyPath: paths.copy, copyKey, name: settings.name, service: settings.service, book: readIfThere(bookAt), options: { issuerKeys: paths.issuerKeys, ...(sealKeys ? { sealKeys } : {}) } });
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    // 0: they agree. 3: they agree but for calls the administrator set aside, which is all that is known to be wrong. 1: anything else.
    return result.summary.agree ? 0 : result.summary.onlySetAside ? 3 : 1;
  }
  if (command === 'status') {
    onlyOptions(command, args, ['--offline'], ['--config', '--public-keys']);
    const { config, root } = readConfig(args);
    const publicKeys = publicKeysOption(args, isHttp(config) && !args.includes('--offline'));
    let value;
    if (!isHttp(config)) value = await statusFromFiles(config, root);
    else if (args.includes('--offline')) value = await httpStatusFromFiles(config, root);
    else {
      const answer = await askRunning(config, root, 'GET', `${ADMIN_PATH}/status`, undefined, 'To read the files of an executor that is not running, add --offline.', publicKeys);
      process.stdout.write(`${JSON.stringify(answer.value, null, 2)}\n`);
      if (answer.status !== 200) return 1;
      value = answer.value;
      return statusCode(value);
    }
    process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
    return statusCode(value);
  }
  if (command === 'seal') {
    onlyOptions(command, args, ['--offline'], ['--config', '--agent', '--public-keys']);
    const { config, root } = readConfig(args);
    const offline = args.includes('--offline');
    const publicKeys = publicKeysOption(args, isHttp(config) && !offline);
    const name = agentOf(config, args, 'whose book to seal');
    const whose = name === null ? 'the book' : `${name}'s book`;
    if (offline) {
      process.stderr.write(`provared-mcp-executor: ${OFFLINE_NOTICE}\n`);
      const executor = await openOffline(config, root);
      try {
        const sealed = await (name === null ? executor.seal() : executor.seal(name));
        process.stdout.write(`Sealed: entry ${sealed.entry} of ${whose} is the seal ${sealed.fingerprint}${stampWords(sealed)}.\n`);
        if (sealed.stampProblem) process.stderr.write(`provared-mcp-executor: the seal has no time-stamp: ${plainText(sealed.stampProblem.message)} (${plainText(sealed.stampProblem.code)})\n`);
      } finally {
        await executor.close();
      }
      return 0;
    }
    if (name === null) throw new Error(`Over stdio there is no running executor to ask. Seal the book while the executor is not running, with --offline; or set "recorder.sealEvery" in the settings, and the executor seals it on a timer while it runs.`);
    const answer = await askRunning(config, root, 'POST', `${ADMIN_PATH}/seal`, { agent: name }, 'To seal a book while it is stopped, add --offline.', publicKeys);
    if (answer.status !== 200) {
      process.stderr.write(`provared-mcp-executor: the book was not sealed: ${answer.value?.message ?? answer.status}\n`);
      return 1;
    }
    process.stdout.write(`Sealed: entry ${answer.value.entry} of ${whose} is the seal ${answer.value.fingerprint}${stampWords(answer.value)}.\n`);
    if (answer.value.stampProblem) process.stderr.write(`provared-mcp-executor: the seal has no time-stamp: ${plainText(answer.value.stampProblem.message)} (${plainText(answer.value.stampProblem.code)})\n`);
    return 0;
  }
  if (command === 'acknowledge') {
    onlyOptions(command, args, ['--offline'], ['--config', '--agent', '--set-aside', '--public-keys']);
    const { config, root } = readConfig(args);
    const offline = args.includes('--offline');
    const publicKeys = publicKeysOption(args, isHttp(config) && !offline);
    const name = agentOf(config, args, 'whose calls to acknowledge');
    const aside = option(args, '--set-aside');
    const setAside = aside === undefined ? [] : aside.split(',').map((s) => s.trim()).filter(Boolean);
    let value;
    if (offline) {
      process.stderr.write(`provared-mcp-executor: ${OFFLINE_NOTICE}\n`);
      const executor = await openOffline(config, root);
      try {
        value = await (name === null ? executor.acknowledge({ setAside }) : executor.acknowledge(name, { setAside }));
      } finally {
        await executor.close();
      }
    } else {
      if (name === null) throw new Error('Over stdio there is no running executor to ask, and the executor does not start while a call waits to be acknowledged. Run the command with --offline.');
      const answer = await askRunning(config, root, 'POST', `${ADMIN_PATH}/acknowledge`, { agent: name, setAside }, 'To acknowledge while it is stopped, add --offline.', publicKeys);
      if (answer.status !== 200) {
        // The executor refused before it did anything.
        process.stderr.write(`provared-mcp-executor: nothing was acknowledged or set aside: ${answer.value?.message ?? answer.status}\n`);
        return 1;
      }
      value = answer.value;
    }
    const who = name ?? 'The executor';
    // What was done is said first, whatever else went wrong: a call set aside cannot be taken back.
    for (const l of value.setAside) process.stdout.write(`Set aside, with no receipt: ${l.call} (${l.problem ?? 'by the administrator'}).\n`);
    for (const w of value.written) process.stdout.write(w.found ? `Sent at ${w.when} (${w.tool}): the book already held its receipt, ${w.stub}; none was written.\n` : `Sent at ${w.when} (${w.tool}): its receipt, written under the permission it was sent under${w.formerKeys ? ' and countersigned with a key file the executor held before' : ''}, is ${w.stub}.\n`);
    for (const f of value.failed ?? []) process.stdout.write(`Not done: ${f.call} (sent at ${f.when}, ${f.tool}): ${f.problem}\n`);
    if (value.remaining.length) {
      // A call tried just now and refused is not said to be one that can be acknowledged: it gets the same refusal until its reason changes.
      const failed = new Map((value.failed ?? []).map((f) => [f.call, f.problem]));
      for (const l of value.remaining) {
        if (l.problem) process.stdout.write(`Still waiting: ${l.call}: ${l.problem}\n`);
        else if (failed.has(l.call)) process.stdout.write(`Still waiting: ${l.call}: not acknowledged: ${failed.get(l.call)} Acknowledging it again gives the same refusal until that changes. Where it will not change, the call can only be set aside (--set-aside ${l.call}), and then has no receipt.\n`);
        else process.stdout.write(`Still waiting: ${l.call}: can be acknowledged\n`);
      }
      process.stdout.write(`${who} still takes no calls.\n`);
      return 1;
    }
    process.stdout.write(`${who} takes calls again${offline ? ', once it is started' : ''}.\n`);
    return 0;
  }
  if (command === 'owner') {
    onlyOptions(command, args, ['--reset'], ['--config']);
    const { config, root } = readConfig(args);
    if (!isHttp(config) || config.oauth === undefined) throw new Error('owner is for an HTTP executor whose settings name "oauth". Nothing was done.');
    const { settings, problems } = readHttpSettings(config, root);
    if (problems.length) throw new Error(`The settings have problems:\n- ${problems.join('\n- ')}`);
    process.stderr.write(`provared-mcp-executor: ${OFFLINE_NOTICE}\n`);
    // The state file is locked for this command alone, and then the agents' files, so the state file has one writer, whatever agents an executor that holds it has (lock.mjs, X285).
    const lock = await lockState(settings.oauth.state);
    let made;
    try {
      const executor = await openOffline(config, root);
      try {
        made = makeOwnerSetup(settings, { reset: args.includes('--reset') });
      } finally {
        await executor.close();
      }
    } finally {
      await lock.release();
    }
    if (made.revoked > 0) process.stdout.write(`The owner was removed, and ${made.revoked} connection${made.revoked === 1 ? '' : 's'} ended, with ${made.revoked === 1 ? 'its' : 'their'} tokens.\n`);
    else if (args.includes('--reset')) process.stdout.write('The owner was removed. No connection was open.\n');
    process.stdout.write(`Start the executor, then open this link in the browser you will approve connections in. It works once, until ${new Date(made.expires).toISOString()}, and is not shown again:\n  ${made.link}\nThen add the executor in your client, in the same browser: its page makes the owner's passkey and approves that connection in one prompt. Or make the passkey on the link's own page.\n`);
    return 0;
  }
  if (command === 'upstream') return upstreamCommand(args);
  if (command === 'tools') {
    // "--fingerprint=<value>" is taken as "--fingerprint <value>" (X587).
    const words = args.flatMap((a) => (a.startsWith('--fingerprint=') ? ['--fingerprint', a.slice('--fingerprint='.length)] : [a]));
    onlyOptions(command, words, ['--approve-all', '--seen', '--approve-instructions', '--approve-server-info'],['--config', '--agent', '--approve', '--fingerprint', '--approve-prompt', '--approve-resource', '--approve-template']);
    // --approve may be given once for each tool; --approve-prompt, --approve-resource and --approve-template once for each prompt, resource and resource template (X597).
    const given = (flag, what) => {
      const values = [];
      for (let i = 1; i < words.length; i++) {
        if (words[i] !== flag || words[i - 1] === '--fingerprint') continue;
        const value = words[i + 1];
        if (value === undefined || value.startsWith('--')) throw new Error(`${flag} needs ${what}. Nothing was done.`);
        values.push(value);
      }
      return values;
    };
    const approve = given('--approve', 'the name of a tool');
    const approveOthers = { prompt: given('--approve-prompt', 'the name of a prompt'), resource: given('--approve-resource', 'the URI of a resource'), template: given('--approve-template', 'the URI template of a resource template') };
    const approveInstructions = words.includes('--approve-instructions');
    const approveServerInfo = words.includes('--approve-server-info');
    if (approve.length && words.includes('--approve-all')) throw new Error('tools takes --approve <tool> or --approve-all, not both. Nothing was done.');
    if ((approveInstructions || approveServerInfo || Object.values(approveOthers).some((v) => v.length)) && words.includes('--approve-all')) throw new Error('--approve-all approves the instructions, server info, prompts, resources and resource templates that are new or changed as well: give it alone, or name each with --approve-instructions, --approve-server-info, --approve-prompt, --approve-resource or --approve-template. Nothing was done.');
    const { config, root } = readConfig(words);
    const { toolsCommand } = await import('./tools-command.mjs');
    return toolsCommand({ config, root, isHttp: isHttp(config), agent: option(words, '--agent') ?? null, approve, approveAll: words.includes('--approve-all'), approveInstructions, approveServerInfo, approveOthers, seen: words.includes('--seen'), fingerprint: fingerprintOption(words), version: VERSION, out: process.stdout, err: process.stderr });
  }
  throw new Error(`Unknown command "${command}".\n\n${USAGE}`);
}

/** "upstream": OAuth towards the upstream, on a stopped executor (DESIGN.md, X477, X483). */
async function upstreamCommand(args) {
  const { describeFound, discoverUpstream, forgetUpstream, printable, readTokensFile, readTokensKey, registrationWay, scopeToAsk, writeNewKey, CALLBACK_PATH, CLIENT_PATH } = await import('./upstream-oauth.mjs');
  const ways = ['--discover', '--forget', '--new-key'].filter((a) => args.includes(a));
  if (ways.length !== 1) throw new Error('upstream takes one of --discover, --forget [<agent>] and --new-key <file>. Nothing was done.');
  if (ways[0] === '--new-key') {
    onlyOptions('upstream', args, [], ['--new-key']);
    const path = resolve(option(args, '--new-key'));
    writeNewKey(path);
    process.stdout.write(`Wrote a new key to ${path}, readable by its owner alone. Name it in the settings as upstream.oauth.key: {"file": "${path.replace(/\\/g, '\\\\')}"}. Keep it apart from the data folder, so that a copy of that folder carries no usable token.\n`);
    return 0;
  }
  if (ways[0] === '--discover') {
    onlyOptions('upstream', args, ['--discover'], ['--config', '--url', '--issuer']);
    let url = option(args, '--url');
    let issuer = option(args, '--issuer') ?? null;
    let settings = null;
    if (url === undefined) {
      const { config, root } = readConfig(args);
      if (!isHttp(config) || config.upstream?.oauth === undefined) throw new Error('upstream --discover --config is for an HTTP executor whose settings name "upstream.oauth"; or give --url <the upstream\'s address> in place of --config. Nothing was done.');
      const read = readHttpSettings(config, root);
      if (read.problems.length) throw new Error(`The settings have problems:\n- ${read.problems.join('\n- ')}`);
      settings = read.settings;
      url = settings.upstream.url;
      if (issuer === null) issuer = settings.upstream.oauth.issuer;
    } else if (option(args, '--config') !== undefined) throw new Error('upstream --discover takes --config or --url, not both. Nothing was done.');
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      throw new Error('--url must be the address of the upstream MCP endpoint. Nothing was done.');
    }
    // A local address is fetched over plain HTTP only where the executor's own issuer is one (X476); with --url, where the upstream's address is one.
    const local = settings ? settings.oauth.issuer.startsWith('http:') : parsed.protocol === 'http:' && ['127.0.0.1', 'localhost'].includes(parsed.hostname);
    const found = await discoverUpstream({ url, issuer, local });
    // What the upstream and its provider sent reaches the terminal with no control character of theirs (X517).
    process.stdout.write(`What the executor finds for ${printable(url)} (requests with no credential; nothing is registered and no browser is opened):\n${found.steps.map((s, i) => `  ${i + 1}. ${printable(s)}\n`).join('')}`);
    if (found.problem) {
      process.stdout.write(`Refused: ${printable(found.problem)}\n`);
      return 1;
    }
    const s = found.server;
    const base = settings ? settings.oauth.issuer : '<the executor\'s issuer>';
    let kept = null;
    if (settings) {
      try {
        kept = readTokensFile(settings.upstream.oauth.tokens, readTokensKey(settings.upstream.oauth.key)).clients.findLast((c) => c.issuer === found.issuer) ?? null;
      } catch {
        kept = null;
      }
    }
    const way = registrationWay(settings?.upstream.oauth.client ?? null, s);
    const registration = {
      settings: `by hand: the client upstream.oauth.client names (${settings?.upstream.oauth.client?.id ?? ''}, ${settings?.upstream.oauth.client?.auth ?? ''})`,
      document: `a Client ID Metadata Document, served at ${base}${CLIENT_PATH}`,
      registered: kept ? `dynamic registration, kept from before (client ${kept.id})` : `dynamic registration (RFC 7591) at ${s.registration_endpoint}, at the first connection`,
    }[way] ?? `none offered: register the client by hand at the provider, with the redirect address ${base}${CALLBACK_PATH}, and name it in upstream.oauth.client`;
    const scopes = settings
      ? [...settings.agents].map(([name, paths]) => `  scope asked for, agent ${name}: ${scopeToAsk({ agentScope: paths.upstreamScope ?? null, settingsScope: settings.upstream.oauth.scope, found }) ?? 'none'}\n`).join('')
      : `  scope asked for: ${scopeToAsk({ found }) ?? 'none'}\n`;
    process.stdout.write(`${describeFound(found)}  registration: ${printable(registration)}\n${scopes}`);
    return way === null ? 1 : 0;
  }
  const at = args.indexOf('--forget');
  const agent = args[at + 1] !== undefined && !args[at + 1].startsWith('--') ? args[at + 1] : null;
  const rest = agent === null ? args : args.filter((a, i) => i !== at + 1);
  onlyOptions('upstream', rest, ['--forget'], ['--config']);
  const { config, root } = readConfig(rest);
  if (!isHttp(config) || config.upstream?.oauth === undefined) throw new Error('upstream --forget is for an HTTP executor whose settings name "upstream.oauth". Nothing was done.');
  const { settings, problems } = readHttpSettings(config, root);
  if (problems.length) throw new Error(`The settings have problems:\n- ${problems.join('\n- ')}`);
  if (agent !== null && !settings.agents.has(agent)) throw new Error(`The settings name no agent "${agent}" (they name ${[...settings.agents.keys()].join(', ')}). Nothing was done.`);
  process.stderr.write(`provared-mcp-executor: ${OFFLINE_NOTICE}\n`);
  // The state file's lock is the executor's: so the tokens file has one writer (lock.mjs, X285).
  const lock = await lockState(settings.oauth.state);
  let done;
  try {
    done = forgetUpstream(settings, agent);
  } catch (e) {
    // With an agent named, a file that cannot be opened is left as it is (X516).
    process.stderr.write(`provared-mcp-executor: ${e.message}\n`);
    return 1;
  } finally {
    await lock.release();
  }
  if (done.whole) process.stdout.write('The tokens file could not be opened with the key, or there is no key, so it was taken away whole: every agent\'s tokens and every registration. Each agent is to be connected again.\n');
  else if (done.agents.length === 0) process.stdout.write(`${agent === null ? 'No agent' : `Agent ${agent}`} had tokens in the file; nothing was changed.\n`);
  else process.stdout.write(`The tokens of ${done.agents.map((n) => `"${n}"`).join(', ')} were taken out of the file; the registrations were kept. Withdraw the connection at the provider too: the executor does not tell the provider.\n`);
  return 0;
}

if (libraryProblem !== null) {
  // The library lacks the passkey checks (X281): the message says what was looked for and what to install. No command is run.
  process.stderr.write(`${libraryProblem}\n`);
  process.exitCode = 1;
} else {
  main(process.argv.slice(2)).then(
    (code) => {
      // null: "http" keeps running until it is stopped.
      if (code !== null) process.exitCode = code;
    },
    (e) => {
      process.stderr.write(`provared-mcp-executor: ${e.message}\n`);
      process.exitCode = 2;
    },
  );
}
