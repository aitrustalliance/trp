import type { JsonObject, NodeItem } from './interface';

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
}

export type Post = (url: string, body: JsonObject, timeoutMs: number) => Promise<unknown>;

export class GateResponseError extends Error {}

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
  if (reason !== undefined && typeof reason !== 'string') throw new GateResponseError('The reason is not text.');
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

/**
 * Asks the gate about one item. The function never throws. When the gate cannot be reached, answers with an
 * error status or answers with something unreadable, the item is refused with unavailable set, so a gate
 * outage stops items and does not let them through.
 */
export async function judgeItem(post: Post, settings: GateSettings, item: NodeItem, callId: string): Promise<StoredResult> {
  const base = { subject: settings.subject, tool: settings.tool };
  try {
    checkUrl(settings.url);
    const verdict = parseVerdict(await post(settings.url, { ...buildRequest(settings, item, callId) }, settings.timeoutMs), settings.requireReceipt);
    return { ...verdict, ...base, unavailable: false };
  } catch (error) {
    const detail = error instanceof Error ? error.message : 'Unknown error.';
    return { action: 'refuse', reason: `The gate gave no usable verdict. ${detail}`, rules: [], receipt: null, ...base, unavailable: true };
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
