/**
 * The part of the n8n node interface this package uses, declared here so the package compiles without any n8n
 * package. n8n's own type packages are under the Sustainable Use License, which is source-available and not
 * permissive, so this package neither depends on them nor copies from them. The shapes below follow the
 * documented community node format. They were not run inside n8n.
 */

export type JsonObject = Record<string, unknown>;

export interface NodeItem {
  json: JsonObject;
  binary?: Record<string, unknown>;
  pairedItem?: number | { item: number };
  /** Any other member of an item passes through the node untouched. */
  [member: string]: unknown;
}

export interface HttpRequestOptions {
  method: 'POST';
  url: string;
  body: JsonObject;
  json: true;
  timeout: number;
  headers?: Record<string, string>;
  returnFullResponse?: boolean;
  ignoreHttpStatusErrors?: boolean;
}

export interface NodeProperty {
  displayName: string;
  name: string;
  type: 'string' | 'boolean' | 'number';
  default: string | boolean | number;
  required?: boolean;
  description?: string;
  placeholder?: string;
  typeOptions?: { password?: boolean };
}

export interface NodeDescription {
  displayName: string;
  name: string;
  group: string[];
  version: number;
  description: string;
  defaults: { name: string };
  inputs: string[];
  outputs: string[];
  outputNames: string[];
  properties: NodeProperty[];
}

/** What n8n passes as `this` when it runs a node. */
export interface ExecuteContext {
  getInputData(): NodeItem[];
  getNodeParameter(name: string, itemIndex: number): unknown;
  getNode(): { name: string };
  getExecutionId(): string;
  helpers: {
    httpRequest(options: HttpRequestOptions): Promise<unknown>;
  };
}

export interface NodeType {
  description: NodeDescription;
  execute(this: ExecuteContext): Promise<NodeItem[][]>;
}
