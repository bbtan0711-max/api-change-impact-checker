# API Change Impact Checker

API Change Impact Checker compares two OpenAPI-style JSON documents and
classifies the proposed API change as `COMPATIBLE`, `BREAKING`, or `UNCERTAIN`.
Unlike a prompt-only classifier, it parses a defined specification subset,
performs structural comparisons in Python, applies explicit compatibility
rules, and reserves GenLayer LLM consensus for changes that need semantic
interpretation.

## Supported specification subset

Inputs are JSON strings using OpenAPI `3.0.x`. The checker reads:

- Paths, HTTP methods, operation identifiers, summaries, and descriptions.
- Path-, operation-, and query/header/cookie parameters, including schemas
  and required status.
- `application/json` request bodies and response schemas.
- Response status codes and required/optional object properties.
- Global and operation-level security requirements using `apiKey` or `http`
  security schemes.

Each input is limited to 32,768 characters, paths to 512 characters, 100
operations, 100 properties per object, eight nested schema levels, 200 total
findings, and 20 semantic findings in an 8,000-character prompt. The supported
schema keywords are `type`, `properties`, `required`, `items`, `description`,
`format`, `enum`, and `nullable`. Only `info.title` and `info.version` are
accepted from `info`.

The checker rejects duplicate JSON keys, missing required structures,
unsupported schema keywords, and unsupported OpenAPI fields. It does not
resolve `$ref`, YAML, OpenAPI 3.1, composed schemas (`oneOf`, `anyOf`, `allOf`),
response-code ranges, non-JSON media types, OAuth/OpenID security schemes or
scopes, `servers`, tags, deprecation metadata, callbacks, webhooks, or arbitrary
JSON Schema. These are errors, not silently ignored input.

## Deterministic analysis and compatibility rules

`check_api_compatibility(old_spec, new_spec)` parses and validates both JSON
documents, then compares the supported structures. Every finding contains a
category, affected endpoint, field, previous and proposed values, severity,
rule identifier, technical explanation, and resolution status.

| Rule | Enforced behavior |
| --- | --- |
| `RULE-001` | Removing an endpoint, changing its path, or changing its HTTP method is breaking. |
| `RULE-002` | Removing a request parameter, request body, or request field is breaking because existing clients may still send it. |
| `RULE-003` | Making a parameter, request body, or request field newly required is breaking. |
| `RULE-004` | Changing a supported schema type is breaking; no automatic type coercions are assumed safe. |
| `RULE-005` | Removing a response status or required response field, or making a required response field optional, is breaking. |
| `RULE-006` | Adding an endpoint, optional request field/parameter, response field, or response status is compatible. Relaxing request requiredness is compatible. |
| `RULE-007` | Tightening an authentication policy or changing the API-key location/name or HTTP scheme is breaking; a policy that is no stricter is compatible. |
| `RULE-008` | An added endpoint does not change existing endpoint behavior. |
| `RULE-009` | Structural changes that cannot be interpreted safely remain ambiguous. |

Removing an optional response field is ambiguous because clients may still
consume it. A parameter with a new name is reported as a possible rename only
when exactly one removed and one added parameter at the same location have the
same supported schema shape. The checker still reports the removed request
parameter as breaking; it does not assume the names are interchangeable.

## GenLayer semantic evaluation and precedence

Deterministic code handles structural facts such as removed paths, required
parameters, type changes, response fields, and security requirements. The
contract invokes `gl.nondet.exec_prompt` only when findings need interpretation,
including changed operation/field descriptions, changed operation identifiers,
possible parameter renames, and changed schema constraints.

The semantic evaluator receives the bounded structured findings, not the full
specifications. The leader and validators independently evaluate the same
evidence inside `gl.vm.run_nondet_unsafe`. Consensus compares the semantic
classification. The explanation and confidence are schema-validated leader
output, not independently agreed fields.

Classification precedence is enforced in code:

1. Any deterministic `BREAKING` finding keeps the final classification
   `BREAKING`; an LLM cannot downgrade it.
2. Without a deterministic break, a semantic `BREAKING` result produces
   `BREAKING`.
3. A consensus semantic result of `UNCERTAIN`, or a bounded-review limit,
   produces `UNCERTAIN` when no deterministic break exists.
4. `COMPATIBLE` requires no deterministic break and either no material
   ambiguity or a consensus semantic assessment that resolves the ambiguity as
   compatible.

If validators disagree on the semantic classification or execution fails,
the transaction may fail or remain undetermined; it does not save an
`UNCERTAIN` result or change contract state.

If more than 20 findings require semantic review, or the review prompt exceeds
8,000 characters, semantic review is skipped; without an existing
deterministic break, the result is `UNCERTAIN`. Malformed input, malformed
semantic output, or failed consensus does not update contract state.

## Example

An optional response property added to an existing operation is compatible:

```json
{
  "openapi": "3.0.3",
  "info": {"title": "Items API", "version": "1.0.0"},
  "paths": {
    "/items": {
      "get": {
        "operationId": "listItems",
        "responses": {
          "200": {
            "description": "Items",
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "properties": {
                    "items": {"type": "array", "items": {"type": "string"}},
                    "nextPage": {"type": "string"}
                  },
                  "required": ["items"]
                }
              }
            }
          }
        }
      }
    }
  }
}
```

The result is derived from findings, not chosen freely by the LLM. A removed
required query parameter produces a finding similar to:

```json
{
  "category": "REQUEST_PARAMETER_REMOVED",
  "endpoint": "GET /items",
  "field": "query.id",
  "previous": "{\"in\":\"query\",\"name\":\"id\",\"required\":true,...}",
  "proposed": "absent",
  "severity": "BREAKING",
  "rule_id": "RULE-002",
  "explanation": "Existing clients may still send this parameter.",
  "resolution": "deterministic"
}
```

The full result includes `classification`, `structural_findings`,
`semantic_evaluation`, `applied_rules`, `breaking_changes`, `uncertain_changes`,
`affected_endpoints`, `confidence`, and `explanation`.

## State and failure safety

The contract retains only the latest old-spec hash, new-spec hash,
classification, a short explanation with up to three finding categories, and
the evaluation count. It does not store complete specifications or a history
of comparisons. State changes happen only after both documents validate and
any required semantic consensus completes.

## Tests

From this project directory:

```bash
python3 -m pip install "genlayer-test==0.30.2" genvm-linter
genvm-lint check contracts/api_change_impact_checker.py
pytest tests/ -v
```

Direct Mode tests exercise parsing, deterministic rules, semantic-result
validation, classification precedence, and state preservation. Their LLM
responses are mocked and **do not establish real validator consensus**. The
tests include a test-only adapter for the installed `genlayer-test` release's
older SDK import paths.

The opt-in Studio Mode test uses a real network and creates a fresh test
deployment. It covers compatible, breaking, and semantic-evaluation
transactions:

```bash
GENLAYER_RUN_STUDIO_TESTS=1 gltest tests/ -v -s --network studionet
```

Each run creates a new contract deployment and requires an available configured
account with test GEN. Do not run it only to inspect the earlier deployment
listed below.

## Existing deployment evidence — prior implementation only

The following deployment and receipts belong to the earlier prompt-based
classifier, **not** the rebuilt structured-analysis source in this README. They
are preserved as historical evidence and do not verify the rebuilt contract.
The existing address has not been redeployed or overwritten.

Read-only RPC receipt checks for the prior deployment and its two writes
reported finalized `MAJORITY_AGREE` transactions with `FINISHED_WITH_RETURN`,
accepted outcomes, three validator approvals, and two idle votes per receipt.

| Transaction | Hash | Prior result |
| --- | --- | --- |
| Deployment | `0xc6b11aee1c22f6851174690e147133cad6b454b359c1ebeca3e637abd1e74286` | `MAJORITY_AGREE`; `FINISHED_WITH_RETURN` |
| `COMPATIBLE` evaluation | `0xedb1b7c8deb8e71cdcb6d7292731bba2f070c46131e99a82e5d25fcb8e9a41a0` | `MAJORITY_AGREE`; `FINISHED_WITH_RETURN` |
| `BREAKING` evaluation | `0x81ceca6c311da12ffedcf22a39690d4c66e47aa6123924ee3d8b8e8bf12b5e72` | `MAJORITY_AGREE`; `FINISHED_WITH_RETURN` |

Prior deployed contract address: `0x0fc9EE2AD4d197C3351fF376f606db7394DE32Ac`

The prior `COMPATIBLE` write persisted classification `COMPATIBLE` at
evaluation count 1. The prior `BREAKING` write persisted `BREAKING` at count
2. The vote lists for deployment, compatible, and breaking respectively were
`[AGREE, AGREE, IDLE, IDLE, AGREE]`,
`[AGREE, IDLE, IDLE, AGREE, AGREE]`, and
`[AGREE, IDLE, AGREE, IDLE, AGREE]`.

## Rebuilt source: hosted Studionet integration evidence

The opt-in integration test was run against hosted Studionet on 2026-12-13.
The runner selected `studionet` at `https://studio.genlayer.com/api` with
leader-only mode disabled. The test deployed a fresh contract, waited for
finalization, and passed all four execution-success checks (deployment plus
three contract writes).

| Evidence | Value |
| --- | --- |
| Test deployment transaction | `0x1277b4b4e71179cda076e016c7467a80dff3237d3ef5df1e5851a8868027e807` |
| Fresh test contract address | `0x032D648cEAadf6eF934A8bF1c164D0620720a2aC` |
| Semantic-evaluation transaction | `0x06882315270e68522dcc8c2e5d40b671ec40634b8385f9cdced1d17501227401` |

The integration assertions verified an optional response-property addition as
`COMPATIBLE` at evaluation count 1, a removed required query parameter as
`BREAKING` at count 2, and the description-change semantic case as
`UNCERTAIN` at count 3. The semantic transaction persisted the explanation:
“The available structural and semantic evidence does not establish
compatibility.” Its finding was `OPERATION_DESCRIPTION_CHANGED`.

The test output did not include individual transaction hashes for the
`COMPATIBLE` and `BREAKING` writes, so none are claimed here. The log also does
not expose per-validator vote lists or the exact receipt status name. The
leader-only setting was `False`, and the hosted test finalized successfully;
the prior deployment's vote counts above must not be attributed to this fresh
test deployment. This test contract is separate from the historical address
and did not overwrite it.

## Reproducibility and separate deployment

To run the new Studio integration test, configure a GenLayer Studio network and
use the command above. It deploys a fresh test contract. For a separate CLI
deployment, select the desired network and estimate fees using the current
GenLayer CLI workflow:

```bash
genlayer network set studionet
genlayer network info
genlayer deploy --contract contracts/api_change_impact_checker.py --fee-profile fee-profile.json
```

The earlier deployed address must not be treated as an upgrade target. The
fresh test deployment above is separate from it; any additional deployment
requires its own verification and approval. The Clarke node RPC was not
published when the prior deployment was verified, so this README does not claim
a persistent Clarke deployment.

## Limitations

- This is a deliberately narrow OpenAPI JSON subset, not a complete OpenAPI or
  JSON Schema implementation.
- The checker analyzes documentation, not a live API implementation.
- Clients may depend on undocumented behavior; deterministic rules cannot
  model every client.
- Semantic conclusions depend on LLM evaluation. If validators disagree or
  evidence stays ambiguous, no compatible result is asserted.
- The historical Studionet receipts above verify only the earlier
  prompt-classifier implementation. The separate rebuilt-source test deployment
  and its verified outcomes are documented above.

## Standalone quest submission description

API Change Impact Checker parses a defined OpenAPI JSON subset and compares API
operations with executable compatibility rules. It produces evidence-linked
findings for endpoint, parameter, request/response schema, status-code, and
authentication changes. GenLayer semantic evaluation is reserved for
ambiguous changes; deterministic breaking rules cannot be overridden, and
validators reach consensus on the semantic classification. The rebuilt source
has passing Direct Mode coverage and passed hosted Studionet integration tests
for compatible, breaking, and uncertain semantic outcomes. The earlier
deployed contract remains the prior implementation.

Public GitHub repository: https://github.com/bbtan0711-max/api-change-impact-checker

The rebuilt source is published in this repository. The historical deployed contract address above still refers to the earlier prompt-classifier implementation; the rebuilt source was separately deployed and tested at the Studionet address documented above.
