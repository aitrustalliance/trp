import type { HttpRequestOptions, JsonObject, NodeItem } from './interface';

/** What the node sends to the gate. The shape is the proposed interface in README.md. */
export interface GateRequest {
  subject: string;
  tool: string;
  arguments: JsonObject;
  call_id: string;
}

export interface GateVerdict {
  action: 'allow' | 'refuse';
  reason: string;
  rules: string[];
  receipt: string | null;
}

/** What the node stores on the item. */
export interface StoredResult extends GateVerdict {
  subject: string;
  tool: string;
  /** True when the gate gave no usable verdict. The item is refused and carries no receipt. */
  unavailable: boolean;
}

export interface GateSettings {
  url: string;
  subject: string;
  tool: string;
  requireReceipt: boolean;
  timeoutMs: number;
  /** The name of the request header that carries the credential. The operator sets it. */
  credentialHeader: string;
  /** The credential value. Empty means the request carries no credential. It is never stored or written into a reason. */
  credential: string;
}

export type Post = (url: string, body: JsonObject, timeoutMs: number, headers: Record<string, string>) => Promise<unknown>;

export class GateResponseError extends Error {}

/** The most characters of the gate's own error text that the node copies into a reason. */
export const GATE_ERROR_CAP = 200;

const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

/** The headers for one request. An empty credential adds none. A credential with no usable header name is an error. */
export function buildHeaders(settings: GateSettings): Record<string, string> {
  if (settings.credential === '') return {};
  if (!HEADER_NAME.test(settings.credentialHeader)) {
    throw new GateResponseError('A credential is set and the credential header name is empty or not a valid header name.');
  }
  return { [settings.credentialHeader]: settings.credential };
}

export function buildRequest(settings: GateSettings, item: NodeItem, callId: string): GateRequest {
  return { subject: settings.subject, tool: settings.tool, arguments: item.json, call_id: callId };
}

function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Reads the gate's answer. Anything other than a clear allow or refuse is an error, so the item is refused. */
export function parseVerdict(raw: unknown, requireReceipt: boolean): GateVerdict {
  if (!isObject(raw)) throw new GateResponseError('The gate answered with something other than a JSON object.');
  const { action, reason, rules, receipt } = raw;
  if (action !== 'allow' && action !== 'refuse') {
    throw new GateResponseError('The gate answered with an action other than allow or refuse.');
  }
  if (reason !== undefined && reason !== null && typeof reason !== 'string') throw new GateResponseError('The reason is not text.');
  if (rules !== undefined && !(Array.isArray(rules) && rules.every((r) => typeof r === 'string'))) {
    throw new GateResponseError('The rules are not a list of text.');
  }
  if (receipt !== undefined && receipt !== null && typeof receipt !== 'string') {
    throw new GateResponseError('The receipt is not text.');
  }
  const stored = typeof receipt === 'string' && receipt.length > 0 ? receipt : null;
  if (action === 'allow' && requireReceipt && stored === null) {
    throw new GateResponseError('The gate allowed the step and returned no receipt.');
  }
  return { action, reason: reason ?? '', rules: (rules as string[] | undefined) ?? [], receipt: stored };
}

function checkUrl(url: string): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new GateResponseError('The gate address is not a valid URL.');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new GateResponseError('The gate address must start with http or https.');
  }
}

/** Removes the credential value from text that is about to become a reason. */
function withoutCredential(detail: string, credential: string): string {
  return credential === '' ? detail : detail.split(credential).join('[removed]');
}

type HttpRequest = (options: HttpRequestOptions) => Promise<unknown>;

/** Reads the gate's own error text from an error response body, at most GATE_ERROR_CAP characters. */
export function gateErrorText(body: unknown): string {
  if (typeof body === 'string') {
    try {
      return gateErrorText(JSON.parse(body));
    } catch {
      return '';
    }
  }
  if (typeof body !== 'object' || body === null || Array.isArray(body)) return '';
  const { error } = body as JsonObject;
  return typeof error === 'string' ? error.slice(0, GATE_ERROR_CAP) : '';
}

/**
 * Builds the node's Post from n8n's HTTP helper. The request asks the helper for the full response and not to throw
 * on an error status, so the node can read the status and the gate's own error text. A success status returns the
 * body. Any other status throws an error that carries the status and the gate's error text. If the helper answers
 * with something that has no numeric statusCode, the answer is read as the body, and parseVerdict still refuses
 * anything that is not a clear verdict.
 */
export function makePost(httpRequest: HttpRequest): Post {
  return async (url, body, timeoutMs, headers) => {
    const response = await httpRequest({
      method: 'POST',
      url,
      body,
      json: true,
      timeout: timeoutMs,
      headers,
      returnFullResponse: true,
      ignoreHttpStatusErrors: true,
    });
    if (typeof response !== 'object' || response === null || typeof (response as JsonObject).statusCode !== 'number') return response;
    const { statusCode, body: answer } = response as JsonObject & { statusCode: number };
    if (statusCode >= 200 && statusCode < 300) return answer;
    const text = gateErrorText(answer);
    throw new GateResponseError(`The gate answered with status ${statusCode}.${text === '' ? '' : ` ${text}`}`);
  };
}

/**
 * Asks the gate about one item. The function never throws. When the gate cannot be reached, answers with an
 * error status or answers with something unreadable, the item is refused with unavailable set, so a gate
 * outage stops items and does not let them through.
 */
export async function judgeItem(post: Post, settings: GateSettings, item: NodeItem, callId: string): Promise<StoredResult> {
  const base = { subject: settings.subject, tool: settings.tool };
  try {
    checkUrl(settings.url);
    const headers = buildHeaders(settings);
    const answer = await post(settings.url, { ...buildRequest(settings, item, callId) }, settings.timeoutMs, headers);
    const verdict = parseVerdict(answer, settings.requireReceipt);
    return { ...verdict, ...base, unavailable: false };
  } catch (error) {
    const detail = error instanceof Error ? error.message : 'Unknown error.';
    return {
      action: 'refuse',
      reason: `The gate gave no usable verdict. ${withoutCredential(detail, settings.credential)}`,
      rules: [],
      receipt: null,
      ...base,
      unavailable: true,
    };
  }
}

/**
 * Splits items into the allowed output and the refused output. Each item keeps every member it arrived with,
 * including binary data, and gains its result under its own field name.
 */
export function route(items: NodeItem[], results: StoredResult[], fields: string[]): [NodeItem[], NodeItem[]] {
  const allowed: NodeItem[] = [];
  const refused: NodeItem[] = [];
  items.forEach((item, index) => {
    const result = results[index];
    if (result === undefined) throw new Error('Every item needs a result.');
    const field = fields[index];
    if (field === undefined) throw new Error('Every item needs a field name.');
    const out: NodeItem = { ...item, json: { ...item.json, [field]: result }, pairedItem: { item: index } };
    (result.action === 'allow' ? allowed : refused).push(out);
  });
  return [allowed, refused];
}
