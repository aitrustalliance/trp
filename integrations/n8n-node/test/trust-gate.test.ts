import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, it } from 'node:test';
import { createServer } from 'node:net';

import { TrustGate } from '../nodes/TrustGate/TrustGate.node';
import type { ExecuteContext, HttpRequestOptions, NodeItem } from '../nodes/TrustGate/interface';
import { GATE_ERROR_CAP, judgeItem, parseVerdict } from '../nodes/TrustGate/verdict';
import { type Mode, type StubGate, startStubGate } from './stub-gate';

/**
 * Unit tests for the Trust Gate node against a constructed stub gate (see stub-gate.ts). The node runs against a
 * hand-written ExecuteContext that stands in for n8n, and its httpRequest stand-in sends a real HTTP request to
 * the stub over the loopback interface. None of this ran inside n8n and none of it touched a real gate.
 */

let stub: StubGate;

before(async () => {
  stub = await startStubGate();
});
after(async () => {
  await stub.close();
});
beforeEach(() => {
  stub.reset();
});

/**
 * The stand-in for n8n's httpRequest helper. It posts JSON with the given headers and parses the body. With
 * returnFullResponse it returns the status and the body, and it throws on a non-2xx status only when
 * ignoreHttpStatusErrors is not set. The option names come from the n8n-workflow type declarations. How a running
 * n8n answers was not observed.
 */
async function httpRequest(options: HttpRequestOptions): Promise<unknown> {
  const response = await fetch(options.url, {
    method: options.method,
    headers: { 'content-type': 'application/json', ...(options.headers ?? {}) },
    body: JSON.stringify(options.body),
    signal: AbortSignal.timeout(options.timeout),
  });
  if (!response.ok && options.ignoreHttpStatusErrors !== true) throw new Error(`Request failed with status ${response.status}`);
  const text = await response.text();
  let body: unknown = text;
  try {
    body = JSON.parse(text);
  } catch {
    body = text;
  }
  return options.returnFullResponse === true ? { statusCode: response.status, body } : body;
}

interface Parameters {
  gateUrl?: string | ((i: number) => string);
  subject?: string | ((i: number) => string);
  stepName?: string;
  requireReceipt?: boolean;
  resultField?: string | ((i: number) => string);
  credentialHeader?: string;
  credential?: string;
}

function context(items: NodeItem[], parameters: Parameters, nodeName = 'Approve Payment'): ExecuteContext {
  const values: Record<string, unknown> = {
    gateUrl: parameters.gateUrl ?? stub.url,
    subject: parameters.subject ?? 'urn:trp:workflow:payments',
    stepName: parameters.stepName ?? '',
    requireReceipt: parameters.requireReceipt ?? true,
    resultField: parameters.resultField ?? 'trp',
    credentialHeader: parameters.credentialHeader ?? 'Authorization',
    credential: parameters.credential ?? '',
  };
  return {
    getInputData: () => items,
    getNodeParameter: (name, itemIndex) => {
      const value = values[name];
      return typeof value === 'function' ? (value as (i: number) => string)(itemIndex) : value;
    },
    getNode: () => ({ name: nodeName }),
    getExecutionId: () => 'exec-1',
    helpers: { httpRequest },
  };
}

const run = (items: NodeItem[], parameters: Parameters = {}, nodeName?: string) =>
  new TrustGate().execute.call(context(items, parameters, nodeName));

describe('node description', () => {
  const { description } = new TrustGate();
  it('has one input and two outputs named Allowed and Refused', () => {
    assert.deepEqual(description.inputs, ['main']);
    assert.deepEqual(description.outputs, ['main', 'main']);
    assert.deepEqual(description.outputNames, ['Allowed', 'Refused']);
  });
  it('has a Credential Header text parameter that defaults to Authorization and a masked Credential that defaults to empty', () => {
    const header = description.properties.find((p) => p.name === 'credentialHeader');
    const credential = description.properties.find((p) => p.name === 'credential');
    assert.equal(header?.displayName, 'Credential Header');
    assert.equal(header?.type, 'string');
    assert.equal(header?.default, 'Authorization');
    assert.equal(credential?.displayName, 'Credential');
    assert.equal(credential?.type, 'string');
    assert.equal(credential?.default, '');
    assert.equal(credential?.typeOptions?.password, true);
  });
  it('takes a gate address and a subject identifier', () => {
    const names = description.properties.map((p) => p.name);
    assert.ok(names.includes('gateUrl') && names.includes('subject'));
    assert.equal(description.properties.find((p) => p.name === 'gateUrl')?.required, true);
    assert.equal(description.properties.find((p) => p.name === 'subject')?.required, true);
  });
});

describe('stub gate, verdict routing', () => {
  it('passes an allowed item to the first output with the receipt stored on it', async () => {
    const [allowed, refused] = await run([{ json: { invoice: 'A-1', amount: 40 } }]);
    assert.equal(refused?.length, 0);
    assert.equal(allowed?.length, 1);
    const trp = allowed?.[0]?.json.trp as Record<string, unknown>;
    assert.equal(trp.action, 'allow');
    assert.equal(trp.receipt, 'stub-receipt-1');
    assert.equal(trp.subject, 'urn:trp:workflow:payments');
    assert.equal(trp.unavailable, false);
    assert.equal(allowed?.[0]?.json.invoice, 'A-1');
    assert.equal(allowed?.[0]?.json.amount, 40);
  });

  it('routes a refused item to the second output with the reason, the rules and the receipt', async () => {
    const [allowed, refused] = await run([{ json: { invoice: 'A-2', amount: 5000 } }]);
    assert.equal(allowed?.length, 0);
    assert.equal(refused?.length, 1);
    const trp = refused?.[0]?.json.trp as Record<string, unknown>;
    assert.equal(trp.action, 'refuse');
    assert.deepEqual(trp.rules, ['amount_requires_review']);
    assert.match(String(trp.reason), /Held for a person/);
    assert.equal(trp.receipt, 'stub-receipt-1');
    assert.equal(trp.unavailable, false);
  });

  it('splits a mixed batch and keeps the pairing with the input position', async () => {
    const items: NodeItem[] = [
      { json: { id: 0, amount: 10 } },
      { json: { id: 1, amount: 9000 } },
      { json: { id: 2, amount: 20 } },
      { json: { id: 3, amount: 2000 } },
    ];
    const [allowed, refused] = await run(items);
    assert.deepEqual(allowed?.map((i) => i.json.id), [0, 2]);
    assert.deepEqual(refused?.map((i) => i.json.id), [1, 3]);
    assert.deepEqual(allowed?.map((i) => i.pairedItem), [{ item: 0 }, { item: 2 }]);
    assert.deepEqual(refused?.map((i) => i.pairedItem), [{ item: 1 }, { item: 3 }]);
    assert.equal((allowed?.length ?? 0) + (refused?.length ?? 0), items.length);
  });

  it('gives each item its own receipt', async () => {
    const [allowed] = await run([{ json: { amount: 1 } }, { json: { amount: 2 } }]);
    const receipts = allowed?.map((i) => (i.json.trp as Record<string, unknown>).receipt);
    assert.deepEqual(receipts, ['stub-receipt-1', 'stub-receipt-2']);
  });

  it('stores the result under the field the user names and leaves an earlier result in place', async () => {
    const earlier = { action: 'allow', receipt: 'earlier-receipt' };
    const [allowed] = await run([{ json: { amount: 1, trp: earlier } }], { resultField: 'secondCheck' });
    assert.deepEqual(allowed?.[0]?.json.trp, earlier);
    assert.equal((allowed?.[0]?.json.secondCheck as Record<string, unknown>).receipt, 'stub-receipt-1');
  });

  it('stores each item result under its own field name', async () => {
    const [allowed, refused] = await run([{ json: { amount: 1 } }, { json: { amount: 9000 } }], {
      resultField: (i) => (i === 0 ? 'firstCheck' : 'secondCheck'),
    });
    assert.equal((allowed?.[0]?.json.firstCheck as Record<string, unknown>).action, 'allow');
    assert.equal(allowed?.[0]?.json.secondCheck, undefined);
    assert.equal((refused?.[0]?.json.secondCheck as Record<string, unknown>).action, 'refuse');
    assert.equal(refused?.[0]?.json.firstCheck, undefined);
    assert.equal(allowed?.[0]?.json.trp, undefined);
  });

  it('keeps binary data and every other member of an item on both outputs', async () => {
    const binary = { file: { data: 'aGVsbG8=', mimeType: 'text/plain', fileName: 'note.txt' } };
    const [allowed, refused] = await run([
      { json: { amount: 1 }, binary, custom: { kept: true } },
      { json: { amount: 9000 }, binary, custom: { kept: true } },
    ]);
    assert.deepEqual(allowed?.[0]?.binary, binary);
    assert.deepEqual(refused?.[0]?.binary, binary);
    assert.deepEqual(allowed?.[0]?.custom, { kept: true });
    assert.deepEqual(refused?.[0]?.custom, { kept: true });
  });

  it('returns two empty outputs for no input', async () => {
    const [allowed, refused] = await run([]);
    assert.deepEqual([allowed, refused], [[], []]);
    assert.equal(stub.requests.length, 0);
  });
});

describe('stub gate, request', () => {
  it('posts JSON with the subject, the step name, the item data as arguments and a call id', async () => {
    await run([{ json: { invoice: 'A-9', amount: 12 } }], {}, 'Approve Payment');
    assert.equal(stub.requests.length, 1);
    const request = stub.requests[0];
    assert.equal(request?.method, 'POST');
    assert.equal(request?.url, '/verdict');
    assert.equal(request?.contentType, 'application/json');
    assert.deepEqual(request?.body, {
      subject: 'urn:trp:workflow:payments',
      tool: 'Approve Payment',
      arguments: { invoice: 'A-9', amount: 12 },
      call_id: 'exec-1/Approve Payment/0',
    });
  });

  it('uses the step name the user sets in place of the node name', async () => {
    await run([{ json: { amount: 1 } }], { stepName: 'release_payment' });
    assert.equal(stub.requests[0]?.body.tool, 'release_payment');
  });

  it('reads the subject for each item, so an expression can differ by item', async () => {
    await run([{ json: { amount: 1 } }, { json: { amount: 2 } }], { subject: (i) => `urn:trp:workflow:payments:${i}` });
    assert.deepEqual(stub.requests.map((r) => r.body.subject), ['urn:trp:workflow:payments:0', 'urn:trp:workflow:payments:1']);
  });

  it('asks the gate once for each item and in order', async () => {
    await run([{ json: { n: 0 } }, { json: { n: 1 } }, { json: { n: 2 } }, { json: { n: 3 } }]);
    assert.deepEqual(stub.requests.map((r) => (r.body.arguments as Record<string, unknown>).n), [0, 1, 2, 3]);
    assert.deepEqual(stub.requests.map((r) => r.body.call_id), [0, 1, 2, 3].map((i) => `exec-1/Approve Payment/${i}`));
  });
});

describe('stub gate, a gate that fails closed', () => {
  async function refusedFor(prepare: () => void, parameters: Parameters = {}): Promise<Record<string, unknown>> {
    prepare();
    const [allowed, refused] = await run([{ json: { amount: 1 } }], parameters);
    assert.equal(allowed?.length, 0, 'the item must not pass');
    assert.equal(refused?.length, 1);
    const trp = refused?.[0]?.json.trp as Record<string, unknown>;
    assert.equal(trp.action, 'refuse');
    assert.equal(trp.unavailable, true);
    assert.equal(trp.receipt, null);
    assert.match(String(trp.reason), /^The gate gave no usable verdict\./);
    return trp;
  }

  it('refuses the item when the gate answers with an error status', async () => {
    await refusedFor(() => stub.setMode('error500'));
  });
  it('refuses the item when the gate answers with text that is not JSON', async () => {
    await refusedFor(() => stub.setMode('garbage'));
  });
  it('refuses the item when the gate answers with a JSON array', async () => {
    await refusedFor(() => stub.setMode('array'));
  });
  it('refuses the item when the action is neither allow nor refuse', async () => {
    const trp = await refusedFor(() => stub.setMode('wrong-action'));
    assert.match(String(trp.reason), /other than allow or refuse/);
  });
  it('refuses an allow that carries no receipt when a receipt is required', async () => {
    const trp = await refusedFor(() => stub.setMode('allow-without-receipt'));
    assert.match(String(trp.reason), /no receipt/);
  });
  it('passes an allow with no receipt when the user turns the requirement off, and stores a null receipt', async () => {
    stub.setMode('allow-without-receipt');
    const [allowed, refused] = await run([{ json: { amount: 1 } }], { requireReceipt: false });
    assert.equal(refused?.length, 0);
    assert.equal((allowed?.[0]?.json.trp as Record<string, unknown>).receipt, null);
  });
  it('refuses the item when nothing listens at the gate address', async () => {
    const free = await new Promise<number>((resolve) => {
      const probe = createServer();
      probe.listen(0, '127.0.0.1', () => {
        const port = (probe.address() as { port: number }).port;
        probe.close(() => resolve(port));
      });
    });
    await refusedFor(() => undefined, { gateUrl: `http://127.0.0.1:${free}/verdict` });
  });
  it('refuses the item when the gate address is empty, is not a URL or is not http', async () => {
    for (const gateUrl of ['', 'not a url', 'file:///etc/hosts', 'ftp://gate.example.com/verdict']) {
      await refusedFor(() => undefined, { gateUrl });
    }
    assert.equal(stub.requests.length, 0);
  });
  it('refuses every item in a batch and reaches the gate for none of them when the address is bad', async () => {
    const [allowed, refused] = await run([{ json: { a: 1 } }, { json: { a: 2 } }], { gateUrl: 'not a url' });
    assert.equal(allowed?.length, 0);
    assert.equal(refused?.length, 2);
  });
  it('refuses the item when the gate does not answer within the timeout', async () => {
    stub.setMode('hang');
    const settings = { url: stub.url, subject: 's', tool: 't', requireReceipt: true, timeoutMs: 150, credentialHeader: 'Authorization', credential: '' };
    const result = await judgeItem(
      (url, body, timeoutMs, headers) => httpRequest({ method: 'POST', url, body, json: true, timeout: timeoutMs, headers }),
      settings,
      { json: {} },
      'call-1',
    );
    assert.equal(result.action, 'refuse');
    assert.equal(result.unavailable, true);
  });
});

describe('credential', () => {
  const MARKER = 'MARKER-7f3a91-credential';
  const header = (name: string): string | undefined => {
    const value = stub.requests[0]?.headers[name.toLowerCase()];
    return Array.isArray(value) ? value.join(',') : value;
  };
  const everything = (value: unknown): string => JSON.stringify(value);

  it('sends the credential in the header the operator names', async () => {
    await run([{ json: { amount: 1 } }], { credentialHeader: 'X-Test-Credential', credential: MARKER });
    assert.equal(header('x-test-credential'), MARKER);
    assert.equal(header('authorization'), undefined);
  });
  it('sends it in Authorization by default', async () => {
    await run([{ json: { amount: 1 } }], { credential: MARKER });
    assert.equal(header('authorization'), MARKER);
  });
  it('sends no credential header when the credential is empty', async () => {
    await run([{ json: { amount: 1 } }], { credentialHeader: 'X-Test-Credential', credential: '' });
    assert.equal(header('x-test-credential'), undefined);
    assert.equal(header('authorization'), undefined);
  });
  it('sends the credential with every item in a batch', async () => {
    await run([{ json: { n: 0 } }, { json: { n: 1 } }], { credentialHeader: 'X-Test-Credential', credential: MARKER });
    assert.deepEqual(stub.requests.map((r) => r.headers['x-test-credential']), [MARKER, MARKER]);
  });
  it('puts the credential in no output item, allowed or refused', async () => {
    const outputs = await run([{ json: { amount: 1 } }, { json: { amount: 9000 } }], { credentialHeader: 'X-Test-Credential', credential: MARKER });
    assert.equal(everything(outputs).includes(MARKER), false);
    assert.equal((outputs[0]?.length ?? 0) + (outputs[1]?.length ?? 0), 2);
  });
  it('puts the credential in no refusal text even when the gate echoes it back', async () => {
    stub.setMode('error401-echo');
    const outputs = await run([{ json: { amount: 1 } }], { credentialHeader: 'X-Test-Credential', credential: MARKER });
    const trp = outputs[1]?.[0]?.json.trp as Record<string, unknown>;
    assert.equal(trp.unavailable, true);
    assert.equal(everything(outputs).includes(MARKER), false);
    assert.match(String(trp.reason), /\[removed\]/);
  });
  it('puts the credential in no refusal text when the helper throws an error that contains it', async () => {
    const result = await judgeItem(
      async () => {
        throw new Error(`connect failed with header ${MARKER}`);
      },
      { url: stub.url, subject: 's', tool: 't', requireReceipt: true, timeoutMs: 100, credentialHeader: 'X-Test-Credential', credential: MARKER },
      { json: {} },
      'call-1',
    );
    assert.equal(result.unavailable, true);
    assert.equal(everything(result).includes(MARKER), false);
  });
  it('refuses the item with unavailable set when a credential is set and the header name is empty', async () => {
    const [allowed, refused] = await run([{ json: { amount: 1 } }], { credentialHeader: '', credential: MARKER });
    assert.equal(allowed?.length, 0);
    const trp = refused?.[0]?.json.trp as Record<string, unknown>;
    assert.equal(trp.unavailable, true);
    assert.equal(trp.action, 'refuse');
    assert.match(String(trp.reason), /credential header name is empty or not a valid header name/);
    assert.equal(stub.requests.length, 0);
    assert.equal(everything(refused).includes(MARKER), false);
  });
  it('refuses a header name with characters a header cannot carry', async () => {
    for (const credentialHeader of ['X Bad', 'X-Bad\r\nInjected: 1', 'X:Bad']) {
      const [allowed] = await run([{ json: { amount: 1 } }], { credentialHeader, credential: MARKER });
      assert.equal(allowed?.length, 0);
    }
    assert.equal(stub.requests.length, 0);
  });
  it('accepts an empty header name when no credential is set', async () => {
    const [allowed] = await run([{ json: { amount: 1 } }], { credentialHeader: '', credential: '' });
    assert.equal(allowed?.length, 1);
  });
});

describe('error status and reason', () => {
  async function refusal(mode: Mode): Promise<Record<string, unknown>> {
    stub.setMode(mode);
    const [allowed, refused] = await run([{ json: { amount: 1 } }]);
    assert.equal(allowed?.length, 0);
    const trp = refused?.[0]?.json.trp as Record<string, unknown>;
    assert.equal(trp.unavailable, true);
    assert.equal(trp.receipt, null);
    return trp;
  }

  it('puts the status and the gate error text in the reason on a 401', async () => {
    const trp = await refusal('error401');
    assert.match(String(trp.reason), /status 401\. subject is not the agent the token names$/);
  });
  it('does the same on a 400', async () => {
    const trp = await refusal('error400');
    assert.match(String(trp.reason), /status 400\. malformed request body$/);
  });
  it('gives only the status on a 404 whose body is not JSON', async () => {
    const trp = await refusal('error404');
    assert.match(String(trp.reason), /status 404\.$/);
  });
  it('gives the status and no gate text on a 500 with a body of unknown shape', async () => {
    const trp = await refusal('error500');
    assert.match(String(trp.reason), /status 500\. stub failure$/);
  });
  it('caps the gate error text at the limit', async () => {
    stub.setMode('error401-echo');
    const [, refused] = await run([{ json: { amount: 1 } }]);
    const reason = String((refused?.[0]?.json.trp as Record<string, unknown>).reason);
    const prefix = 'The gate gave no usable verdict. The gate answered with status 401. ';
    assert.ok(reason.startsWith(prefix));
    assert.equal(reason.length - prefix.length, GATE_ERROR_CAP);
  });
  it('does not refuse a 200 answer whose reason is null, and stores an empty reason', async () => {
    stub.setMode('null-reason');
    const [allowed, refused] = await run([{ json: { amount: 1 } }]);
    assert.equal(refused?.length, 0);
    const trp = allowed?.[0]?.json.trp as Record<string, unknown>;
    assert.equal(trp.action, 'allow');
    assert.equal(trp.reason, '');
    assert.equal(trp.unavailable, false);
  });
  it('still refuses a reason that is a number', () => {
    assert.throws(() => parseVerdict({ action: 'allow', reason: 5, receipt: 'r' }, true), /reason/);
  });
  it('reads a helper answer with no status as the body', async () => {
    const result = await judgeItem(
      (url, body, timeoutMs, headers) => httpRequest({ method: 'POST', url, body, json: true, timeout: timeoutMs, headers }),
      { url: stub.url, subject: 's', tool: 't', requireReceipt: true, timeoutMs: 1000, credentialHeader: 'Authorization', credential: '' },
      { json: { amount: 1 } },
      'call-1',
    );
    assert.equal(result.action, 'allow');
  });
});

describe('verdict parsing', () => {
  it('accepts a minimal refuse with no receipt', () => {
    assert.deepEqual(parseVerdict({ action: 'refuse' }, true), { action: 'refuse', reason: '', rules: [], receipt: null });
  });
  it('rejects rules that are not text and a receipt that is not text', () => {
    assert.throws(() => parseVerdict({ action: 'allow', rules: [1], receipt: 'r' }, true), /rules/);
    assert.throws(() => parseVerdict({ action: 'allow', receipt: 5 }, true), /receipt/);
  });
  it('treats a null reason as an empty reason', () => {
    assert.deepEqual(parseVerdict({ action: 'refuse', reason: null }, true), { action: 'refuse', reason: '', rules: [], receipt: null });
  });
  it('treats an empty receipt as no receipt', () => {
    assert.throws(() => parseVerdict({ action: 'allow', receipt: '' }, true), /no receipt/);
  });
});
