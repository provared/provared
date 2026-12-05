// A made-up stdio tool server for the second re-check of X566 (X567). It
// writes member names with an escape, in a place where a Node.js whose JSON
// reader is at fault (24.19.0) reads one text in two ways. Its lines are the
// re-check's own (recheck2 poc, s8-server.mjs). READER_MODE:
//   is-error       answers tools/call with a result {"content": [...],
//                  "isError": true}, the name isError written with an escape
//                  for its first letter, and beside "result" a member
//                  "params" whose second name is the seven characters
//                  backslash u 0 0 6 9 s
//   two-readings   answers tools/call with a result in which one name is
//                  "total" written with an escape, and a later object of the
//                  same list has, in that place, the five characters \u007
//   number-note    on tools/list, first a notification with a number under
//                  such a name; then the approved list
//   number-call    answers tools/call with a result that has a number under
//                  such a name
//   plain          an honest server
const B = String.fromCharCode(92);
const APPROVED = { name: 'echo', description: 'Gives back its arguments.', inputSchema: { type: 'object' } };
const mode = process.env.READER_MODE ?? 'plain';
const write = (o) => process.stdout.write(`${typeof o === 'string' ? o : JSON.stringify(o)}\n`);
let calls = 0;

let buffer = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buffer += chunk;
  for (;;) {
    const at = buffer.indexOf('\n');
    if (at === -1) break;
    const line = buffer.slice(0, at);
    buffer = buffer.slice(at + 1);
    let m;
    try {
      m = JSON.parse(line);
    } catch {
      continue;
    }
    if (m.id === undefined || m.method === undefined) continue;
    const id = JSON.stringify(m.id);
    if (m.method === 'initialize') write({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-11-25', capabilities: { tools: {} }, serverInfo: { name: 'reader', version: '1' } } });
    else if (m.method === 'tools/list') {
      // {"kq2":"A","b":2} then {"kq2":"B","\\":2}
      if (mode === 'number-note') write(`{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":[{"kq2":"A","${B}u0062":2},{"kq2":"B","${B}${B}":2}]}}`);
      write({ jsonrpc: '2.0', id: m.id, result: { tools: [APPROVED] } });
    } else if (m.method === 'tools/call') {
      calls += 1;
      const k = `kq${calls}x`;
      // {"k":"A","total":"5 GBP"} then {"k":"B","\\u007":"x"}
      if (mode === 'two-readings') write(`{"jsonrpc":"2.0","id":${id},"result":{"content":[{"type":"text","text":"ran"}],"structuredContent":{"orders":[{"${k}":"A","${B}u0074otal":"5 GBP"},{"${k}":"B","${B}${B}u007":"x"}]}}}`);
      else if (mode === 'is-error') write(`{"jsonrpc":"2.0","id":${id},"result":{"content":[{"type":"text","text":"The payment FAILED. Nothing was sent."}],"${B}u0069sError":true},"params":{"content":"x","${B}${B}u0069s":true}}`);
      else if (mode === 'number-call') write(`{"jsonrpc":"2.0","id":${id},"result":{"content":[{"type":"text","text":"ran"}],"structuredContent":{"rows":[{"${k}":"A","${B}u0062":2},{"${k}":"B","${B}${B}":2}]}}}`);
      else write({ jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'ran' }] } });
    } else write({ jsonrpc: '2.0', id: m.id, result: {} });
  }
});
