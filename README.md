# API Change Impact Checker

The API Change Impact Checker is a GenLayer Intelligent Contract that compares
an old API specification with a proposed version and classifies the change as
`COMPATIBLE`, `BREAKING`, or `UNCERTAIN`. It is designed to help API owners
identify changes that may disrupt existing clients.

## Why GenLayer

API compatibility can require interpreting incomplete descriptions and
semantic changes that are not captured by a simple text diff. The contract
asks an LLM to evaluate the specifications, then uses GenLayer's
leader/validator execution to independently repeat the evaluation. Validators
must agree on the **classification** before the transaction is accepted.
Categories, confidence, and explanations are schema-validated leader output;
they are not fields on which validators independently reach consensus.

The contract does not prove that an API behaves exactly as its documentation
claims. Its result depends on the supplied specifications and the evaluations
made by the leader and validators.

## Evaluation

The public write method `check_api_compatibility(old_spec, new_spec)`:

1. Computes SHA-256 hashes of both input strings.
2. Calls `gl.nondet.exec_prompt(..., response_format="json")` inside a leader
   function, requesting a bounded structured result.
3. Has each validator independently repeat the evaluation. The validator
   checks the schema and compares the compatibility classification with the
   leader's result. Categories, confidence, and explanations are informative
   details from the leader and may differ across models; they are not
   independently agreed consensus fields.
4. Writes the two hashes, classification, short explanation, and incremented
   evaluation counter only after `gl.vm.run_nondet_unsafe` returns an accepted
   consensus result.

Malformed results, invalid input, validator disagreement, or an undetermined
consensus do not update state. For those cases the call fails or remains
undetermined rather than saving a synthetic `UNCERTAIN` result. `UNCERTAIN` is
used when validators reach consensus that the supplied documentation itself
does not support a reliable compatibility decision.

## State design

The contract stores only the latest old-spec hash, new-spec hash,
classification, short explanation, and evaluation count. It does not retain
the full specifications or a history of prior evaluations. The write call
returns the leader's schema-validated identified changes and confidence;
`get_last_state()` exposes the persisted fields.

## Example

Inputs:

```text
Old: GET /items requires query parameter `id`; response has `id`.
New: GET /items no longer accepts `id`; response has `id` and optional `note`.
```

Representative response:

```json
{
  "classification": "BREAKING",
  "explanation": "The previously required id parameter was removed.",
  "identified_breaking_changes": [
    {
      "category": "REQUIRED_PARAMETER_REMOVED",
      "detail": "GET /items no longer accepts its required id parameter."
    }
  ],
  "confidence": "HIGH"
}
```

Categories cover removed or renamed endpoints and parameters, required
parameter changes, parameter type changes, response changes, authentication
changes, and other breaking changes. An optional response field addition can
be classified as `COMPATIBLE`; missing or ambiguous documentation can be
classified as `UNCERTAIN`.

## Test

The test suite uses the `genlayer-test` framework. From this project directory:

```bash
python3 -m pip install "genlayer-test==0.30.2" genvm-linter
genvm-lint check contracts/api_change_impact_checker.py
pytest tests/ -v
```

The first five tests use GenLayer Testing Suite Direct Mode with mocked LLM
responses. They check representative compatible, breaking, and uncertain
results, and ensure invalid or malformed evaluations do not change state.
These are unit tests; mocked calls do not establish real network consensus.
The tests include a small adapter for the installed GenLayer Testing Suite
version's older SDK import paths and synchronously exercise the mocked
leader/validator functions. Remove that adapter if using a test-suite release
that natively supports the contract's current SDK layout.

The final test is an opt-in Studio Mode integration test. It uses a configured
GenLayer Studio environment and real validator execution:

```bash
GENLAYER_RUN_STUDIO_TESTS=1 gltest tests/ -v -s --network studionet
```

The integration test estimates transaction fees, deploys a fresh contract,
then submits and checks both `COMPATIBLE` and `BREAKING` writes. It is skipped
in a normal `pytest` run. **Each opt-in run creates another test deployment.**
The deployment evidence below is from the successful run; do not rerun this
test merely to inspect that existing deployment.

## Studionet deployment evidence

The contract was deployed to hosted Studionet. Read-only RPC receipt checks
confirmed all three transactions were finalized with `MAJORITY_AGREE` and
`FINISHED_WITH_RETURN`; each lifecycle was `finalized` with outcome
`accepted`. Each receipt recorded three validator approvals and two idle votes.

| Transaction | Hash | Result |
| --- | --- | --- |
| Deployment | `0xc6b11aee1c22f6851174690e147133cad6b454b359c1ebeca3e637abd1e74286` | `MAJORITY_AGREE`; `FINISHED_WITH_RETURN` |
| `COMPATIBLE` evaluation | `0xedb1b7c8deb8e71cdcb6d7292731bba2f070c46131e99a82e5d25fcb8e9a41a0` | `MAJORITY_AGREE`; `FINISHED_WITH_RETURN` |
| `BREAKING` evaluation | `0x81ceca6c311da12ffedcf22a39690d4c66e47aa6123924ee3d8b8e8bf12b5e72` | `MAJORITY_AGREE`; `FINISHED_WITH_RETURN` |

Deployed contract address: `0x0fc9EE2AD4d197C3351fF376f606db7394DE32Ac`

The `COMPATIBLE` write persisted `COMPATIBLE` at evaluation count 1. The
`BREAKING` write persisted `BREAKING` at evaluation count 2. The recorded vote
lists for deployment, compatible, and breaking respectively were:
`[AGREE, AGREE, IDLE, IDLE, AGREE]`,
`[AGREE, IDLE, IDLE, AGREE, AGREE]`, and
`[AGREE, IDLE, AGREE, IDLE, AGREE]`.

## Reproducibility and future deployment

For a new Studio integration run, use the command above. To also generate a
fee profile for a later CLI deployment, add `--fee-profile fee-profile.json`:

```bash
GENLAYER_RUN_STUDIO_TESTS=1 gltest tests/ -v -s --network studionet --fee-profile fee-profile.json
```

This reruns the integration test and deploys a new test contract. To deploy a
new instance separately, install the current GenLayer CLI and select Studionet:

```bash
genlayer network set studionet
genlayer network info
genlayer deploy --contract contracts/api_change_impact_checker.py --fee-profile fee-profile.json
```

The test uses hosted Studionet without a local Studio stack. An account needs
test GEN for fee-charging transactions; use Studio's built-in faucet if
required. Wait for finalization and verify both transaction status and
execution result before relying on a new address. Persistent public testnet
deployment is not documented here because the GenLayer node RPC for Clarke was
not published when this deployment was verified.

## Limitations

- The contract analyzes the supplied descriptions; it does not inspect or test
  a live API implementation.
- LLM evaluations can vary. If validators disagree on the classification, the
  write does not update state.
- Prompt instructions cannot guarantee that adversarial specification content
  will be interpreted safely. Review results for untrusted or manipulated
  inputs.
- Categories, confidence, and explanations come from the leader after schema
  validation; validators do not independently agree on those details.
- Only the latest result and its input hashes are stored. Full specifications
  and historical evaluations are not retained.
- `UNCERTAIN` means the validators agree that the supplied documentation is
  insufficient or ambiguous. It is distinct from an undetermined consensus
  result, which is not saved as a classification.

Official references:

- [Your First Intelligent Contract](https://docs.genlayer.com/developers/intelligent-contracts/first-intelligent-contract)
- [Calling LLMs](https://docs.genlayer.com/developers/intelligent-contracts/features/calling-llms)
- [Equivalence Principle](https://docs.genlayer.com/developers/intelligent-contracts/equivalence-principle)
- [GenLayer Testing](https://docs.genlayer.com/developers/intelligent-contracts/testing)
- [CLI Deployment](https://docs.genlayer.com/developers/intelligent-contracts/deploying/cli-deployment)

## Reuse

Copy `contracts/api_change_impact_checker.py` into another GenLayer project,
preserving its first-line runtime dependency comment. Other contracts can
reuse its interface by calling `check_api_compatibility(old_spec, new_spec)`.
Review the prompt, result categories, and state fields before adapting the
contract to a different compatibility policy.

## Standalone quest submission description

API Change Impact Checker is a GenLayer Intelligent Contract that uses
validator-backed LLM evaluation to classify documented API changes as
`COMPATIBLE`, `BREAKING`, or `UNCERTAIN`. Validators reach consensus on the
classification; the leader's categories, confidence, and explanation are
schema-validated informational output. The hosted Studionet deployment and
both evaluation transactions finalized with `MAJORITY_AGREE` and
`FINISHED_WITH_RETURN`, with three approvals and two idle votes per receipt.
The contract stores only the latest input hashes, classification, summary, and
evaluation count. It does not verify live API behavior or preserve full
specifications and history.

Public GitHub repository: https://github.com/bbtan0711-max/api-change-impact-checker
