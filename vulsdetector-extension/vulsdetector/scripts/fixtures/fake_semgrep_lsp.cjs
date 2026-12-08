const mode = process.argv[2] || 'healthy';
if (process.argv[3]?.endsWith('.json')) {
  const child = require('child_process').spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'ignore',windowsHide:true});
  require('fs').writeFileSync(process.argv[3],JSON.stringify({pid:process.pid,childPid:child.pid}));
}
let buffer = Buffer.alloc(0);

function send(message) {
  const body = Buffer.from(JSON.stringify(message), 'utf8');
  process.stdout.write(`Content-Length: ${body.length}\r\n\r\n`);
  process.stdout.write(body);
}

function malformed() {
  process.stdout.write('Not-A-Content-Length: 4\r\n\r\nnope');
}

function dispatch(message) {
  if (message.method === 'initialize') {
    if (mode === 'hang-initialize') return;
    if (mode === 'malformed-startup') {
      malformed();
      return;
    }
    send({ jsonrpc: '2.0', id: message.id, result: { capabilities: {} } });
    return;
  }
  if (message.method === 'initialized') {
    if (mode === 'hang-startup-idle') return;
    send({ jsonrpc: '2.0', method: 'semgrep/rulesRefreshed', params: {} });
    send({ jsonrpc: '2.0', method: '$/progress', params: { value: { kind: 'end' } } });
    return;
  }
  if (message.method === 'textDocument/didOpen' || message.method === 'textDocument/didChange') {
    if (mode === 'exit-on-scan') {
      process.exit(17);
    }
    if (mode === 'malformed-on-scan') {
      malformed();
      return;
    }
    const textDocument = message.params?.textDocument || {};
    send({
      jsonrpc: '2.0',
      method: 'textDocument/publishDiagnostics',
      params: { uri: textDocument.uri, diagnostics: [] }
    });
    return;
  }
  if (message.method === 'shutdown') {
    send({ jsonrpc: '2.0', id: message.id, result: null });
    return;
  }
  if (message.method === 'exit') {
    process.exit(0);
  }
}

function parse() {
  while (true) {
    const boundary = buffer.indexOf('\r\n\r\n');
    if (boundary < 0) return;
    const header = buffer.subarray(0, boundary).toString('ascii');
    const match = /Content-Length:\s*(\d+)/i.exec(header);
    if (!match) process.exit(2);
    const length = Number(match[1]);
    const start = boundary + 4;
    if (buffer.length < start + length) return;
    const body = buffer.subarray(start, start + length).toString('utf8');
    buffer = buffer.subarray(start + length);
    dispatch(JSON.parse(body));
  }
}

process.stdin.on('data', chunk => {
  buffer = Buffer.concat([buffer, chunk]);
  parse();
});
