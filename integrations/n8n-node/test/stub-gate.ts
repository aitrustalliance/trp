import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

/**
 * A stub gate that serves the proposed interface in README.md. It is a constructed stand-in for a real gate.
 * Its rules are fixed and written for these tests, and the receipts it returns are plain labeled strings, not
 * signed Verifiable Trust Receipts. A result from this stub says nothing about a real gate.
 */

export interface RecordedRequest {
  method: string | undefined;
  url: string | undefined;
  contentType: string | undefined;
  headers: Record<string, string | string[] | undefined>;
  body: Record<string, unknown>;
}

export type Mode = 'normal' | 'error500' | 'garbage' | 'wrong-action' | 'allow-without-receipt' | 'hang' | 'array' | 'null-reason' | 'error401' | 'error401-echo' | 'error400' | 'error404';

export interface StubGate {
  url: string;
  requests: RecordedRequest[];
  setMode(mode: Mode): void;
  /** Clears the recorded requests, restarts the receipt count and returns to the normal mode. */
  reset(): void;
  close(): Promise<void>;
}

function readBody(request: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    let data = '';
    request.setEncoding('utf8');
    request.on('data', (chunk: string) => (data += chunk));
    request.on('end', () => resolve(data));
    request.on('error', reject);
  });
}

/** The stub's constructed rules. A step named delete_customer is refused, and so is any item with an amount above 1000. */
function decide(body: Record<string, unknown>): { action: 'allow' | 'refuse'; reason: string; rules: string[] } {
  const args = (body.arguments ?? {}) as Record<string, unknown>;
  if (body.tool === 'delete_customer') {
    return { action: 'refuse', reason: 'Refused by the stub. The step delete_customer is not approved.', rules: ['unapproved_tool_called'] };
  }
  if (typeof args.amount === 'number' && args.amount > 1000) {
    return { action: 'refuse', reason: 'Held for a person to approve. The stub requires review above 1000.', rules: ['amount_requires_review'] };
  }
  return { action: 'allow', reason: 'Conforms to the stub profile.', rules: [] };
}

export async function startStubGate(): Promise<StubGate> {
  const requests: RecordedRequest[] = [];
  let mode: Mode = 'normal';
  let counter = 0;
  const sockets = new Set<import('node:net').Socket>();
  const server: Server = createServer(async (request, response) => {
    const raw = await readBody(request);
    let body: Record<string, unknown> = {};
    try {
      body = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      body = {};
    }
    requests.push({ method: request.method, url: request.url, contentType: request.headers['content-type'], headers: request.headers, body });
    const send = (status: number, payload: string): void => {
      response.writeHead(status, { 'content-type': 'application/json' });
      response.end(payload);
    };
    if (mode === 'hang') return;
    if (mode === 'error500') return send(500, JSON.stringify({ error: 'stub failure' }));
    if (mode === 'error401') return send(401, JSON.stringify({ error: 'subject is not the agent the token names' }));
    if (mode === 'error401-echo') return send(401, JSON.stringify({ error: `bad credential ${String(request.headers['x-test-credential'])} ${'x'.repeat(400)}` }));
    if (mode === 'error400') return send(400, JSON.stringify({ error: 'malformed request body' }));
    if (mode === 'error404') return send(404, 'not json');
    if (mode === 'null-reason') return send(200, JSON.stringify({ action: 'allow', reason: null, rules: [], receipt: 'stub-receipt-null' }));
    if (mode === 'garbage') return send(200, 'not json at all');
    if (mode === 'array') return send(200, JSON.stringify(['allow']));
    if (mode === 'wrong-action') return send(200, JSON.stringify({ action: 'maybe', reason: 'unclear', rules: [], receipt: 'stub-receipt' }));
    const verdict = decide(body);
    counter += 1;
    const receipt = mode === 'allow-without-receipt' && verdict.action === 'allow' ? undefined : `stub-receipt-${counter}`;
    send(200, JSON.stringify({ ...verdict, receipt }));
  });
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}/verdict`,
    requests,
    setMode: (next) => {
      mode = next;
    },
    reset: () => {
      requests.length = 0;
      counter = 0;
      mode = 'normal';
    },
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  };
}
