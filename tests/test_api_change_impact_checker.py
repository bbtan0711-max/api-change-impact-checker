import hashlib
import json
import importlib
import os
import sys

import pytest
from gltest import get_contract_factory
from gltest.assertions import tx_execution_succeeded
from gltest.clients import get_gl_client
from gltest.utils import extract_contract_address
from gltest.direct import loader as direct_loader
from gltest.direct import sdk_compat
from gltest.direct import vm as direct_vm_module
from gltest.direct import wasi_mock


# GenLayer's current runtime exposes these modules under genlayer.py.*.
# genlayer-test 0.30.2 still imports them from genlayer.* in its Direct Mode
# compatibility helpers, so adapt the test harness without changing contract
# code or production behavior.
def _current_calldata():
    return importlib.import_module("genlayer.py.calldata")


def _current_types():
    return importlib.import_module("genlayer.py.types")


sdk_compat.import_calldata = _current_calldata
sdk_compat.import_types = _current_types
sdk_compat.import_address = lambda: _current_types().Address
sdk_compat.import_address_u256 = lambda: (
    _current_types().Address,
    _current_types().u256,
)
sdk_compat.import_lazy = lambda: _current_types().Lazy
direct_loader.import_calldata = _current_calldata
direct_loader.import_address = lambda: _current_types().Address
direct_loader.import_lazy = lambda: _current_types().Lazy
direct_vm_module.import_address = lambda: _current_types().Address
direct_vm_module.import_address_u256 = sdk_compat.import_address_u256
wasi_mock.import_calldata = _current_calldata
def _allocate_with_current_storage(contract_cls, vm, *args, **kwargs):
    storage = importlib.import_module("genlayer.py.storage")
    sys.modules["genlayer.storage"] = storage

    gl_vm = importlib.import_module("genlayer.gl.vm")

    def _run_nondet_unsafe(leader_fn, validator_fn, /, **_kwargs):
        vm._in_nondet = True
        try:
            proposed = leader_fn()
            accepted = validator_fn(gl_vm.Return(proposed))
        finally:
            vm._in_nondet = False
        if not accepted:
            raise RuntimeError("Mock validator rejected the leader result.")
        vm._captured_validators.append((proposed, leader_fn, validator_fn))
        return proposed

    gl_vm.run_nondet_unsafe = _run_nondet_unsafe
    return storage.inmem_allocate(contract_cls, *args, **kwargs)


direct_loader._allocate_contract = _allocate_with_current_storage


CONTRACT_PATH = "contracts/api_change_impact_checker.py"
PROMPT_PATTERN = r"API CHANGE IMPACT CHECKER EVALUATION"


def evaluation(classification, changes=None, confidence="HIGH", explanation=None):
    return {
        "classification": classification,
        "explanation": explanation or f"Mocked {classification.lower()} result.",
        "identified_breaking_changes": changes or [],
        "confidence": confidence,
    }


def deploy(direct_deploy):
    return direct_deploy(CONTRACT_PATH)


def test_optional_response_field_is_compatible(direct_vm, direct_deploy):
    direct_vm.mock_llm(
        PROMPT_PATTERN,
        json.dumps(evaluation("COMPATIBLE", explanation="An optional response field was added.")),
    )
    contract = deploy(direct_deploy)

    result = contract.check_api_compatibility(
        '{"GET /items": {"response": {"id": "string"}}}',
        '{"GET /items": {"response": {"id": "string", "note": "string, optional"}}}',
    )

    assert result["classification"] == "COMPATIBLE"
    assert result["identified_breaking_changes"] == []
    state = contract.get_last_state()
    assert state["old_spec_hash"] == hashlib.sha256(
        b'{"GET /items": {"response": {"id": "string"}}}'
    ).hexdigest()
    assert state["new_spec_hash"] == hashlib.sha256(
        b'{"GET /items": {"response": {"id": "string", "note": "string, optional"}}}'
    ).hexdigest()
    assert state["evaluation_count"] == 1


def test_removed_required_parameter_is_breaking(direct_vm, direct_deploy):
    changes = [
        {
            "category": "REQUIRED_PARAMETER_REMOVED",
            "detail": "The required id parameter is absent from the new endpoint.",
        }
    ]
    direct_vm.mock_llm(PROMPT_PATTERN, json.dumps(evaluation("BREAKING", changes)))
    contract = deploy(direct_deploy)

    result = contract.check_api_compatibility(
        '{"GET /items": {"required": ["id"]}}',
        '{"GET /items": {"required": []}}',
    )

    assert result["classification"] == "BREAKING"
    assert result["identified_breaking_changes"][0]["category"] == (
        "REQUIRED_PARAMETER_REMOVED"
    )


def test_incomplete_documentation_is_uncertain(direct_vm, direct_deploy):
    direct_vm.mock_llm(
        PROMPT_PATTERN,
        json.dumps(
            evaluation(
                "UNCERTAIN",
                confidence="LOW",
                explanation="The supplied descriptions do not define endpoint behavior.",
            )
        ),
    )
    contract = deploy(direct_deploy)

    result = contract.check_api_compatibility("legacy API", "updated API")

    assert result["classification"] == "UNCERTAIN"
    assert result["confidence"] == "LOW"


def test_invalid_input_does_not_modify_state(direct_deploy):
    contract = deploy(direct_deploy)
    before = contract.get_last_state()

    with pytest.raises(Exception):
        contract.check_api_compatibility(None, "new API")

    assert contract.get_last_state() == before


def test_malformed_evaluator_result_does_not_modify_state(direct_vm, direct_deploy):
    direct_vm.mock_llm(PROMPT_PATTERN, '{"classification": "NOT_A_VERDICT"}')
    contract = deploy(direct_deploy)
    before = contract.get_last_state()

    with pytest.raises(Exception):
        contract.check_api_compatibility("old API", "new API")

    assert contract.get_last_state() == before


@pytest.mark.skipif(
    os.environ.get("GENLAYER_RUN_STUDIO_TESTS") != "1",
    reason="Enable explicitly and run with gltest against a configured GenLayer Studio network.",
)
def test_studio_mode_uses_real_validator_consensus(default_account):
    fee_estimate = get_gl_client().estimate_transaction_fees(
        {
            "leaderTimeunitsAllocation": 100,
            "validatorTimeunitsAllocation": 200,
            "totalMessageFees": 0,
            "rotations": [1],
        }
    )
    fees = {
        "distribution": fee_estimate["distribution"],
        "feeValue": fee_estimate["feeValue"],
    }
    factory = get_contract_factory(
        contract_file_path="api_change_impact_checker.py"
    )
    deployment_receipt = factory.deploy_contract_tx(
        args=[],
        account=default_account,
        fees=fees,
        wait_until="finalized",
    )
    assert tx_execution_succeeded(deployment_receipt)
    contract_address = extract_contract_address(deployment_receipt)
    contract = factory.build_contract(
        contract_address=contract_address,
        account=default_account,
    )

    print(
        "Studio deployment:",
        {
            "transaction_hash": deployment_receipt.get("hash")
            or deployment_receipt.get("tx_id"),
            "contract_address": contract_address,
        },
    )

    compatible_tx = contract.check_api_compatibility(
        args=[
            '{"GET /items": {"response": {"id": "string"}}}',
            '{"GET /items": {"response": {"id": "string", "note": "string, optional"}}}',
        ]
    ).transact(fees=fees, wait_until="finalized")
    assert tx_execution_succeeded(compatible_tx)
    compatible_state = contract.get_last_state().call()
    assert compatible_state["classification"] == "COMPATIBLE"
    assert compatible_state["evaluation_count"] == 1

    breaking_tx = contract.check_api_compatibility(
        args=[
            '{"paths": {"/items": {"get": {"parameters": [{"name": "id", "in": "query", "required": true, "schema": {"type": "string"}}], "responses": {"200": {"description": "Items"}}}}}}',
            '{"paths": {"/items": {"get": {"parameters": [], "responses": {"200": {"description": "Items"}}}}}}',
        ]
    ).transact(fees=fees, wait_until="finalized")
    assert tx_execution_succeeded(breaking_tx)
    breaking_state = contract.get_last_state().call()
    print(
        "Studio consensus results:",
        {
            "compatible_transaction_hash": compatible_tx.get("hash")
            or compatible_tx.get("tx_id"),
            "compatible_state": compatible_state,
            "breaking_transaction_hash": breaking_tx.get("hash")
            or breaking_tx.get("tx_id"),
            "breaking_state": breaking_state,
        },
    )
    assert breaking_state["classification"] == "BREAKING"
    assert breaking_state["evaluation_count"] == 2
