# Trust Gate Node For n8n

An n8n community node that asks a Trust Requirements Profile (TRP) gate for a verdict before a workflow step passes an item on. An allowed item leaves through the first output, named Allowed. A refused item leaves through the second output, named Refused. Each item carries the gate's verdict and signed receipt in a field of its own, so a later step can read the receipt, store it or send it to a verifier.

## Status

| Item | State |
|---|---|
| Unit tests against a constructed stub gate | 47 pass |
| A running n8n | Not run. A local `npm install n8n` into an empty folder used all of the 3.8 GB of free disk space on the build machine and the install failed with no space left on the device, so the node was never loaded. The next attempt needs a machine with well over 4 GB free for the install, and the node itself is unchanged by this attempt |
| A real gate behind the proposed interface | Not run from this package. The open repository has no such interface yet |
| n8n credential type | Not declared. The node takes the credential as two parameters, see Credential below |
| Publication to npm or to n8n's community node list | Not done. `package.json` sets `private` so `npm publish` refuses |

## The Gate Interface Is Proposed

The open repository offers the gate as a Python library in `adapters/gate/trp_gate.py`. The Model Context Protocol checkpoint in `adapters/mcp` runs as a standard input and output proxy, and the Agent2Agent adapter in `adapters/a2a` speaks the Agent2Agent protocol. Neither serves a Hypertext Transfer Protocol (HTTP) verdict. The node therefore defines the smallest interface it needs, and the tests run against a stub server that follows it. A gate that serves this interface is separate work.

The interface maps onto the gate's existing methods. The request carries what `Gate.check_call(tool, args, call_id)` takes plus the subject the receipt chains under. The response carries what the returned `Decision` holds plus the receipt the gate writes into its log line when receipts are on.

### Request

The node sends one `POST` for each item. The body is JavaScript Object Notation (JSON) and the content type is `application/json`.

| Field | Type | Meaning |
|---|---|---|
| `subject` | string | The subject identifier the gate judges and chains receipts under, for example `urn:trp:workflow:invoice-approval`. A gate may require it to equal the identity the credential names and answer 401 for any other value, so the value to enter is the one the gate's operator states |
| `tool` | string | The step name. It is the tool name the gate's policy knows. A step name the policy does not approve can come back as a refusal that names a rule |
| `arguments` | object | The item's `json` object |
| `call_id` | text | The execution identifier, the node name and the item position, joined with slashes. The node always sends text. A gate may also accept a whole number. The gate logs it as the request identifier |

The request also carries the credential, in the header the operator names. See Credential below. A gate may ignore body members it does not know.

### Response

The gate answers with status 200 and a JSON object for a verdict, allow or refuse alike.

| Field | Type | Meaning |
|---|---|---|
| `action` | `"allow"` or `"refuse"` | Required. Any other value refuses the item |
| `reason` | string or null | Optional. Why the gate decided as it did. A missing or null reason is stored as empty text |
| `rules` | array of strings | Optional. The names of the rules that triggered |
| `receipt` | string or null | A Verifiable Trust Receipt as a compact JSON Web Signature (JWS). Required on `allow` unless Require Receipt is off |

A gate's profile may refuse a step that has no model call before it. A workflow step that runs with no earlier model call can therefore come back as a refusal that names a rule, and the node routes it to Refused like any other refusal. The fix belongs in the gate's profile or in the workflow, and the node does nothing about it.

### Status Codes

| Status | Meaning at a real gate | What the node does |
|---|---|---|
| 200 | A verdict | Reads `action`, `reason`, `rules` and `receipt`. Anything that is not a clear allow or refuse refuses the item |
| 400 | The body is malformed or lacks a field | Refuses the item with `unavailable` set. The reason carries the status and the gate's `error` text |
| 401 | The credential is missing, expired, revoked or closed, or the subject is not the identity the credential names | Same as 400 |
| 404 | The gate does not serve this interface at the address | Same as 400 |
| Any other non-2xx | A failure at the gate | Same as 400 |

On an error status the node reads the response body, takes the gate's own `error` text when the body is a JSON object with a text `error` member, cuts it to 200 characters and puts it in the reason after the status, for example `The gate gave no usable verdict. The gate answered with status 401. subject is not the agent the token names`. A body that is not JSON adds no text. A gate that answers 401 for a wrong subject therefore reads as an unavailable gate on the item, and the reason tells the operator which of the two it was.

### Open Questions For The Interface

The proposed interface defines no path convention beyond the address the user enters, no batching and no result-phase decision after the step runs. The credential header is the operator's setting, and the interface names no header.

## Node Parameters

| Parameter | Default | Meaning |
|---|---|---|
| Gate Address | none | The address the node posts to. Only `http` and `https` addresses are accepted |
| Subject Identifier | none | Sent as `subject`. It can be an n8n expression, and the node reads it for each item. A gate may require the identity its credential names |
| Step Name | the node's name | Sent as `tool` |
| Credential Header | `Authorization` | The name of the request header that carries the credential. The gate's operator states which header it reads. The node names no vendor header |
| Credential | empty | Shown masked through the parameter's `typeOptions.password` option. When it is not empty, the node sends it in the named header with every request |
| Require Receipt | on | Refuses an item the gate allows without a receipt |
| Receipt Field | `trp` | The item field that receives the result. A second Trust Gate node in the same workflow needs its own field name so the first receipt stays |

## Credential

Credential Header and Credential are two node parameters. When Credential is not empty the node sends its value in the header named by Credential Header. When Credential is empty the node sends no credential header. A Credential with an empty or invalid Credential Header refuses the item with `unavailable` set, and nothing is sent.

The credential value is not stored on the item and is not written into a reason, an error text or a log. The node removes the value from any error text before the text becomes a reason, in case a gate echoes it, and a planted marker value is searched for in every output in the tests.

The parameter and header names `typeOptions.password`, `typeOptions`, `headers`, `returnFullResponse` and `ignoreHttpStatusErrors` were checked against the type declarations that `n8n-workflow` 2.16.0 publishes. An n8n credential type was not declared. It needs the node to fetch the credential and a declared authentication rule, and neither was checked against a running n8n. Two limits follow from that choice. The masked parameter hides the value on screen, and n8n saves a parameter value with the workflow, which this package has not observed and an operator should check before putting a long-lived credential there. The value can be set through an n8n expression where the operator keeps the credential elsewhere.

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
- The credential is a node parameter and not an n8n credential. See Credential above.
- The node asks n8n's HTTP helper for the full response without an error on an error status, and reads the status and body from it. The option names come from the type declarations. How a running n8n answers was not observed. A helper answer with no numeric `statusCode` is read as the body, and the node still refuses anything that is not a clear verdict.

## Fail Closed

The node refuses an item, with `unavailable` set to `true` and `receipt` set to `null`, whenever the gate gives no usable verdict. That covers an invalid or non-HTTP address, a connection error, a timeout of ten seconds, an error status (400, 401, 404 and every other non-2xx status), a credential set with an empty or invalid header name, a body that is not a JSON object, an action other than `allow` or `refuse`, and an `allow` with no receipt while Require Receipt is on. A gate outage stops items at the Refused output.

The node reads the status itself, so it does not rely on the HTTP helper to throw on a non-success status.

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

What the tests cover. Allowed and refused items, including a mixed batch, route to the right outputs with the right pairing. The receipt is stored on the item under the chosen field, and an earlier result stays in place. The request body matches the proposed interface. The credential header is sent when set, is absent when empty and appears in no output item or refusal text, checked with a planted marker, and an empty header name with a credential set refuses the item. A 400, 401 or 404 puts the status and the gate's error text, cut to 200 characters, in the reason, and a null reason in a 200 answer is read as empty. An unreachable gate, an error status, unreadable answers, a missing receipt, a bad address and a timeout each refuse the item.
