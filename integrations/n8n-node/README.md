# Trust Gate Node For n8n

An n8n community node that asks a Trust Requirements Profile (TRP) gate for a verdict before a workflow step passes an item on. An allowed item leaves through the first output, named Allowed. A refused item leaves through the second output, named Refused. Each item carries the gate's verdict and signed receipt in a field of its own, so a later step can read the receipt, store it or send it to a verifier.

## Status

| Item | State |
|---|---|
| Unit tests against a constructed stub gate | 27 pass |
| A running n8n | Not run |
| A real gate behind the proposed interface | Not run, and the open repository has no such interface yet |
| Publication to npm or to n8n's community node list | Not done. `package.json` sets `private` so `npm publish` refuses |

## The Gate Interface Is Proposed

The open repository offers the gate as a Python library in `adapters/gate/trp_gate.py`. The Model Context Protocol checkpoint in `adapters/mcp` runs as a standard input and output proxy, and the Agent2Agent adapter in `adapters/a2a` speaks the Agent2Agent protocol. Neither serves a Hypertext Transfer Protocol (HTTP) verdict. The node therefore defines the smallest interface it needs, and the tests run against a stub server that follows it. A gate that serves this interface is separate work.

The interface maps onto the gate's existing methods. The request carries what `Gate.check_call(tool, args, call_id)` takes plus the subject the receipt chains under. The response carries what the returned `Decision` holds plus the receipt the gate writes into its log line when receipts are on.

### Request

The node sends one `POST` for each item. The body is JavaScript Object Notation (JSON) and the content type is `application/json`.

| Field | Type | Meaning |
|---|---|---|
| `subject` | string | The subject identifier the gate judges and chains receipts under, for example `urn:trp:workflow:invoice-approval` |
| `tool` | string | The step name. It is the tool name the gate's policy knows |
| `arguments` | object | The item's `json` object |
| `call_id` | string | The execution identifier, the node name and the item position, joined with slashes. The gate logs it as the request identifier |

### Response

The gate answers with status 200 and a JSON object.

| Field | Type | Meaning |
|---|---|---|
| `action` | `"allow"` or `"refuse"` | Required. Any other value refuses the item |
| `reason` | string | Optional. Why the gate decided as it did |
| `rules` | array of strings | Optional. The names of the rules that triggered |
| `receipt` | string or null | A Verifiable Trust Receipt as a compact JSON Web Signature (JWS). Required on `allow` unless Require Receipt is off |

### Open Questions For The Interface

The proposed interface defines no authentication, no path convention beyond the address the user enters, no batching and no result-phase decision after the step runs. A real gate needs the first two before it faces a network.

## Node Parameters

| Parameter | Default | Meaning |
|---|---|---|
| Gate Address | none | The address the node posts to. Only `http` and `https` addresses are accepted |
| Subject Identifier | none | Sent as `subject`. It can be an n8n expression, and the node reads it for each item |
| Step Name | the node's name | Sent as `tool` |
| Require Receipt | on | Refuses an item the gate allows without a receipt |
| Receipt Field | `trp` | The item field that receives the result. A second Trust Gate node in the same workflow needs its own field name so the first receipt stays |

## Result On The Item

Each output item keeps every member it arrived with, including binary data, and its `json` data gains one field. Each item stores its result under the field name set for that item.

```json
{
  "trp": {
    "action": "allow",
    "reason": "Conforms to the stub profile.",
    "rules": [],
    "receipt": "<compact JWS>",
    "subject": "urn:trp:workflow:invoice-approval",
    "tool": "Approve Payment",
    "unavailable": false
  }
}
```

## Limits

- The node does not verify the receipt signature. It stores the text the gate returned.
- The whole item `json` object is sent to the Gate Address as `arguments`.
- The request carries no authentication.

## Fail Closed

The node refuses an item, with `unavailable` set to `true` and `receipt` set to `null`, whenever the gate gives no usable verdict. That covers an invalid or non-HTTP address, a connection error, a timeout of ten seconds, an error status, a body that is not a JSON object, an action other than `allow` or `refuse`, and an `allow` with no receipt while Require Receipt is on. A gate outage stops items at the Refused output.

The node relies on n8n's HTTP helper to throw on a non-success status. That behavior comes from n8n's public documentation and was not observed in a running n8n.

## No n8n Package Is A Dependency

The n8n packages `n8n-workflow`, `n8n-core`, `n8n-nodes-base` and `@n8n/node-cli` state `SEE LICENSE IN LICENSE.md` in their npm metadata. The `LICENSE.md` inside `n8n-workflow` 2.16.0, read from the package itself, grants the Sustainable Use License. That license allows use only for the licensee's own internal business purposes or for non-commercial and personal use, and allows distribution only free of charge for non-commercial purposes. It is source-available and is not a permissive license. This package therefore declares no n8n package as a dependency and copies no n8n code. It compiles against the minimal interface in `nodes/TrustGate/interface.ts`, which declares only the parts of the community node format this node uses.

The node description follows the documented community node format. The field names were checked against the type declarations that `n8n-workflow` 2.16.0 publishes, and no code was copied. Loading the node in n8n has not been tried, so the declared shapes need that check before release.

## Licenses

This package is Apache License 2.0, read from `LICENSE` at the repository root, and the file here is a copy. The package has no runtime dependencies. Development dependencies are read from each installed package's `package.json`.

| Package | Version | License | Use |
|---|---|---|---|
| typescript | 5.9.3 | Apache-2.0 | Compiles the package |
| @types/node | 22.20.5 | MIT | Node.js type declarations for the tests |
| undici-types | 6.21.0 | MIT | Installed by @types/node |

## Build And Test

The package needs Node.js 20 or later. Node.js 22 ran the tests.

```bash
cd integrations/n8n-node
npm ci
npm test
```

`npm test` compiles with `tsc` into `dist` and runs `dist/test/trust-gate.test.js` with the Node.js test runner. The tests start a stub gate on the loopback interface. The stub's rules are constructed for the tests, and its receipts are plain strings and not signed receipts, so a pass says nothing about a real gate. The tests run the node with a hand-written stand-in for n8n's execution context.

What the tests cover. Allowed and refused items, including a mixed batch, route to the right outputs with the right pairing. The receipt is stored on the item under the chosen field, and an earlier result stays in place. The request body matches the proposed interface. An unreachable gate, an error status, unreadable answers, a missing receipt, a bad address and a timeout each refuse the item.
