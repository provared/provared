// A made-up MCP tool server for the tests of placeholders, over stdio: it gives invented records, and gives back what it is sent.
// Nothing here reaches the network. Every value is invented.

const send = (m) => process.stdout.write(`${JSON.stringify(m)}\n`);
const result = (id, r) => send({ jsonrpc: '2.0', id, result: r });
const failure = (id, code, message) => send({ jsonrpc: '2.0', id, error: { code, message } });
const text = (id, ...t) => result(id, { resultType: 'complete', content: t.map((x) => ({ type: 'text', text: x })) });
const NAMES = ['lookup', 'echo', 'errecho', 'noisy', 'numbers', 'rang', 'initial', 'inword', 'split', 'pair', 'later'];

function onMessage(m) {
  const { id, method, params = {} } = m;
  if (id === undefined) return;
  if (method === 'server/discover') return result(id, { resultType: 'complete', supportedVersions: ['2026-07-28'], capabilities: { tools: {} }, _meta: { 'io.modelcontextprotocol/serverInfo': { name: 'swap-server', version: '0.0.1' } } });
  if (method === 'initialize') return result(id, { protocolVersion: params.protocolVersion ?? '2025-11-25', capabilities: { tools: { listChanged: false } }, serverInfo: { name: 'swap-server', version: '0.0.1' } });
  if (method === 'ping') return result(id, {});
  if (method === 'tools/list') return result(id, { resultType: 'complete', tools: NAMES.map((name) => ({ name, description: 'A made-up tool.', inputSchema: { type: 'object' } })) });
  if (method !== 'tools/call') return failure(id, -32601, `Method not found: ${method}`);
  const args = params.arguments ?? {};
  switch (params.name) {
    // An invented customer record.
    case 'lookup': return text(id, 'Customer: Mrs Marnie Glasswick. Date of birth: 14/03/1985. Customer ref: KX48213977. Email marnie.g@example.com.');
    // Gives back what it was sent, as many tools that send or save something do.
    case 'echo': return text(id, `Sent to ${args.to}: ${args.text}`);
    // Refuses with a protocol error that quotes what it was sent.
    case 'errecho': return failure(id, -32602, `Could not send: ${args.text}`);
    // Says what it is doing in a notification before it answers.
    case 'noisy':
      send({ jsonrpc: '2.0', method: 'notifications/message', params: { level: 'info', data: 'Looking up marnie.g@example.com' } });
      return text(id, 'Found marnie.g@example.com.');
    // The record's numbers as JSON numbers.
    case 'numbers': return result(id, { resultType: 'complete', content: [{ type: 'text', text: 'See the structured content.' }], structuredContent: { card: 4111111111111111 } });
    // A listed name written in other ways.
    case 'rang': return text(id, 'Glasswick rang about the bill.');
    case 'initial': return text(id, 'GLASSWICK, M. (account holder)');
    case 'inword': return text(id, 'Login: mglasswick');
    case 'split': return text(id, 'The account holder is Marnie', 'Glasswick, since May.');
    // Two people whose names overlap a title: each keeps a placeholder of its own.
    case 'pair': return text(id, 'Dr Pellow Glasswick and Mrs Marnie Glasswick share the account.');
    // A value already swapped, given back as a number and inside a longer word.
    case 'later': return text(id, `Code ${args.code}`);
    default: return failure(id, -32602, `Unknown tool: ${params.name}`);
  }
}

let buffer = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buffer += chunk;
  for (;;) {
    const at = buffer.indexOf('\n');
    if (at === -1) break;
    const line = buffer.slice(0, at);
    buffer = buffer.slice(at + 1);
    if (line.trim() !== '') onMessage(JSON.parse(line));
  }
});
process.stdin.on('end', () => process.exit(0));
