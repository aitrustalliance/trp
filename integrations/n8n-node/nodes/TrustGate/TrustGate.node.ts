import type { ExecuteContext, NodeItem, NodeType } from './interface';
import { type GateSettings, type Post, judgeItem, route } from './verdict';

const TIMEOUT_MS = 10_000;

function text(value: unknown, fallback: string): string {
  return typeof value === 'string' && value.trim() !== '' ? value.trim() : fallback;
}

export class TrustGate implements NodeType {
  description: NodeType['description'] = {
    displayName: 'Trust Gate',
    name: 'trustGate',
    group: ['transform'],
    version: 1,
    description: 'Asks a Trust Requirements Profile gate for a verdict before an item moves on',
    defaults: { name: 'Trust Gate' },
    inputs: ['main'],
    outputs: ['main', 'main'],
    outputNames: ['Allowed', 'Refused'],
    properties: [
      {
        displayName: 'Gate Address',
        name: 'gateUrl',
        type: 'string',
        default: '',
        required: true,
        placeholder: 'https://gate.example.com/verdict',
        description: 'The address the node posts to. It must answer as the proposed interface in the package README describes.',
      },
      {
        displayName: 'Subject Identifier',
        name: 'subject',
        type: 'string',
        default: '',
        required: true,
        placeholder: 'urn:trp:workflow:invoice-approval',
        description: 'The subject the gate judges and chains receipts under',
      },
      {
        displayName: 'Step Name',
        name: 'stepName',
        type: 'string',
        default: '',
        description: 'The name the gate sees for this step. Empty uses the name of this node.',
      },
      {
        displayName: 'Require Receipt',
        name: 'requireReceipt',
        type: 'boolean',
        default: true,
        description: 'Refuse an item the gate allows without returning a receipt',
      },
      {
        displayName: 'Receipt Field',
        name: 'resultField',
        type: 'string',
        default: 'trp',
        description: 'The field on each item that receives the verdict and the receipt',
      },
    ],
  };

  async execute(this: ExecuteContext): Promise<NodeItem[][]> {
    const items = this.getInputData();
    const post: Post = (url, body, timeoutMs) =>
      this.helpers.httpRequest({ method: 'POST', url, body, json: true, timeout: timeoutMs });
    const results = [];
    const fields: string[] = [];
    for (let i = 0; i < items.length; i++) {
      const item = items[i] as NodeItem;
      const settings: GateSettings = {
        url: text(this.getNodeParameter('gateUrl', i), ''),
        subject: text(this.getNodeParameter('subject', i), ''),
        tool: text(this.getNodeParameter('stepName', i), this.getNode().name),
        requireReceipt: this.getNodeParameter('requireReceipt', i) !== false,
        timeoutMs: TIMEOUT_MS,
      };
      fields.push(text(this.getNodeParameter('resultField', i), 'trp'));
      results.push(await judgeItem(post, settings, item, `${this.getExecutionId()}/${this.getNode().name}/${i}`));
    }
    return route(items, results, fields);
  }
}
