import importlib
import importlib.util
import json
import os
import sys
import types

import pytest
from gltest import get_contract_factory
from gltest.assertions import tx_execution_succeeded
from gltest.clients import get_gl_client
from gltest.utils import extract_contract_address
from gltest.direct import loader as direct_loader
from gltest.direct import sdk_compat
from gltest.direct import vm as direct_vm_module
from gltest.direct import wasi_mock

CONTRACT_PATH = "contracts/api_change_impact_checker.py"
SEMANTIC_PROMPT_PATTERN = r"SEMANTIC API COMPATIBILITY REVIEW"


def _load_analysis_helpers():
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    contract_path = os.path.join(project_root, CONTRACT_PATH)
    module_spec = importlib.util.spec_from_file_location(
        "api_change_impact_checker_analysis_helpers", contract_path
    )
    module = importlib.util.module_from_spec(module_spec)
    genlayer_stub = types.ModuleType("genlayer")

    def _identity_decorator(function):
        return function

    genlayer_stub.gl = types.SimpleNamespace(
        Contract=type("Contract", (), {}),
        public=types.SimpleNamespace(write=_identity_decorator, view=_identity_decorator),
        vm=types.SimpleNamespace(UserError=ValueError),
    )
    genlayer_stub.u256 = int
    previous_genlayer = sys.modules.get("genlayer")
    sys.modules["genlayer"] = genlayer_stub
    try:
        module_spec.loader.exec_module(module)
    finally:
        if previous_genlayer is None:
            sys.modules.pop("genlayer", None)
        else:
            sys.modules["genlayer"] = previous_genlayer
    return module


_analysis_helpers = _load_analysis_helpers()
analyze_specs = _analysis_helpers.analyze_specs
_semantic_prompt = _analysis_helpers._semantic_prompt
_semantic_fields_match = _analysis_helpers._semantic_fields_match


# GenLayer's current runtime exposes these modules under genlayer.py.*.
# genlayer-test 0.30.2 still imports them from genlayer.* in its Direct Mode
# compatibility helpers, so adapt the test harness without changing the contract.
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


def _operation(**overrides):
    operation = {
        "operationId": "getItem",
        "summary": "Get one item",
        "description": "Returns the requested item.",
        "parameters": [],
        "responses": {
            "200": {
                "description": "Successful response",
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                "id": {"type": "string"},
                            },
                            "required": ["id"],
                        }
                    }
                },
            }
        },
    }
    operation.update(overrides)
    return operation


def _document(operation=None, paths=None, security=None, schemes=None):
    if paths is None:
        paths = {"/items": {"get": operation or _operation()}}
    document = {
        "openapi": "3.0.3",
        "info": {"title": "Items API", "version": "1.0.0"},
        "paths": paths,
    }
    if security is not None:
        document["security"] = security
    if schemes is not None:
        document["components"] = {"securitySchemes": schemes}
    return document


def _json(document):
    return json.dumps(document, sort_keys=True)


def _compare(old_document, new_document):
    return analyze_specs(_json(old_document), _json(new_document))


def _classification(findings):
    if any(item["severity"] == "BREAKING" for item in findings):
        return "BREAKING"
    if any(item["severity"] == "AMBIGUOUS" for item in findings):
        return "UNCERTAIN"
    return "COMPATIBLE"


def _find(findings, category):
    return [item for item in findings if item["category"] == category]


def test_adding_optional_response_field_is_compatible():
    old = _document()
    new = _document(
        operation=_operation(
            responses={
                "200": {
                    "description": "Successful response",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "id": {"type": "string"},
                                    "note": {"type": "string"},
                                },
                                "required": ["id"],
                            }
                        }
                    },
                }
            }
        )
    )
    findings = _compare(old, new)
    assert _classification(findings) == "COMPATIBLE"
    assert _find(findings, "RESPONSE_FIELD_ADDED")[0]["rule_id"] == "RULE-006"


def test_removing_required_request_parameter_is_breaking():
    old = _document(operation=_operation(parameters=[{
        "name": "id",
        "in": "query",
        "required": True,
        "schema": {"type": "string"},
    }]))
    new = _document(operation=_operation())
    findings = _compare(old, new)
    assert _classification(findings) == "BREAKING"
    assert _find(findings, "REQUEST_PARAMETER_REMOVED")[0]["rule_id"] == "RULE-002"


def test_removing_endpoint_is_breaking():
    old = _document(paths={
        "/items": {"get": _operation()},
        "/health": {"get": _operation(operationId="health")},
    })
    new = _document(paths={"/health": {"get": _operation(operationId="health")}})
    findings = _compare(old, new)
    assert _classification(findings) == "BREAKING"
    assert _find(findings, "ENDPOINT_REMOVED")[0]["rule_id"] == "RULE-001"


def test_changing_http_method_is_breaking():
    old = _document(paths={"/items": {"get": _operation()}})
    new = _document(paths={"/items": {"post": _operation(operationId="createItem")}})
    findings = _compare(old, new)
    assert _classification(findings) == "BREAKING"
    assert _find(findings, "HTTP_METHOD_CHANGED")[0]["rule_id"] == "RULE-001"


def test_adding_endpoint_is_compatible():
    old = _document()
    new = _document(paths={
        "/items": {"get": _operation()},
        "/health": {"get": _operation(operationId="health")},
    })
    findings = _compare(old, new)
    assert _classification(findings) == "COMPATIBLE"
    assert _find(findings, "ENDPOINT_ADDED")[0]["rule_id"] == "RULE-008"


def test_parameter_type_change_is_breaking():
    old = _document(operation=_operation(parameters=[{
        "name": "limit",
        "in": "query",
        "schema": {"type": "integer"},
    }]))
    new = _document(operation=_operation(parameters=[{
        "name": "limit",
        "in": "query",
        "schema": {"type": "string"},
    }]))
    findings = _compare(old, new)
    assert _classification(findings) == "BREAKING"
    assert _find(findings, "SCHEMA_TYPE_CHANGED")[0]["rule_id"] == "RULE-004"


def test_optional_request_parameter_becoming_required_is_breaking():
    old = _document(operation=_operation(parameters=[{
        "name": "filter",
        "in": "query",
        "required": False,
        "schema": {"type": "string"},
    }]))
    new = _document(operation=_operation(parameters=[{
        "name": "filter",
        "in": "query",
        "required": True,
        "schema": {"type": "string"},
    }]))
    findings = _compare(old, new)
    assert _classification(findings) == "BREAKING"
    assert _find(findings, "PARAMETER_REQUIREDNESS_CHANGED")[0]["rule_id"] == "RULE-003"


def test_new_required_request_body_is_breaking():
    old = _document()
    new = _document(
        operation=_operation(
            requestBody={
                "required": True,
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": {"name": {"type": "string"}},
                            "required": ["name"],
                        }
                    }
                },
            }
        )
    )
    findings = _compare(old, new)
    assert _classification(findings) == "BREAKING"
    assert _find(findings, "REQUEST_BODY_ADDED")[0]["rule_id"] == "RULE-003"


def test_removing_required_response_field_is_breaking():
    old = _document()
    new = _document(
        operation=_operation(
            responses={
                "200": {
                    "description": "Successful response",
                    "content": {
                        "application/json": {
                            "schema": {"type": "object", "properties": {}}
                        }
                    },
                }
            }
        )
    )
    findings = _compare(old, new)
    assert _classification(findings) == "BREAKING"
    assert _find(findings, "RESPONSE_FIELD_REMOVED")[0]["rule_id"] == "RULE-005"


def test_removing_response_status_is_breaking():
    old = _document(
        operation=_operation(
            responses={
                "200": {"description": "Successful response"},
                "404": {"description": "Not found"},
            }
        )
    )
    new = _document(
        operation=_operation(responses={"200": {"description": "Successful response"}})
    )
    findings = _compare(old, new)
    assert _classification(findings) == "BREAKING"
    assert _find(findings, "RESPONSE_STATUS_REMOVED")[0]["rule_id"] == "RULE-005"


def test_removing_optional_response_field_is_uncertain():
    old = _document(
        operation=_operation(
            responses={
                "200": {
                    "description": "Successful response",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "id": {"type": "string"},
                                    "note": {"type": "string"},
                                },
                                "required": ["id"],
                            }
                        }
                    },
                }
            }
        )
    )
    new = _document()
    findings = _compare(old, new)
    assert _classification(findings) == "UNCERTAIN"
    assert _find(findings, "RESPONSE_FIELD_REMOVED")[0]["severity"] == "AMBIGUOUS"


def test_stricter_authentication_is_breaking():
    schemes = {"apiKey": {"type": "apiKey", "in": "header", "name": "X-API-Key"}}
    old = _document()
    new = _document(security=[{"apiKey": []}], schemes=schemes)
    findings = _compare(old, new)
    assert _classification(findings) == "BREAKING"
    assert _find(findings, "AUTHENTICATION_REQUIREMENTS_CHANGED")[0]["rule_id"] == "RULE-007"


def test_changing_api_key_header_is_breaking():
    old_scheme = {"apiKey": {"type": "apiKey", "in": "header", "name": "X-Old-Key"}}
    new_scheme = {"apiKey": {"type": "apiKey", "in": "header", "name": "X-New-Key"}}
    old = _document(security=[{"apiKey": []}], schemes=old_scheme)
    new = _document(security=[{"apiKey": []}], schemes=new_scheme)
    findings = _compare(old, new)
    assert _classification(findings) == "BREAKING"
    assert _find(findings, "AUTHENTICATION_REQUIREMENTS_CHANGED")


def test_possible_parameter_rename_is_reported_as_ambiguous():
    old = _document(operation=_operation(parameters=[{
        "name": "itemId",
        "in": "query",
        "required": True,
        "schema": {"type": "string"},
    }]))
    new = _document(operation=_operation(parameters=[{
        "name": "id",
        "in": "query",
        "required": True,
        "schema": {"type": "string"},
    }]))
    findings = _compare(old, new)
    assert _classification(findings) == "BREAKING"
    candidate = _find(findings, "POSSIBLE_PARAMETER_RENAME")[0]
    assert candidate["severity"] == "AMBIGUOUS"
    assert candidate["previous"] == "itemId"
    assert candidate["proposed"] == "id"


@pytest.mark.parametrize(
    "invalid",
    [
        "not JSON",
        '{"openapi":"3.0.3","info":{"title":"x","version":"1"},"paths":{"/x":{"get":{"responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"$ref":"#/components/schemas/X"}}}}}}}}}',
        '{"openapi":"3.0.3","info":{"title":"x","version":"1"},"paths":{"/x":{"get":{"responses":{"200":{"description":"ok"}},"unknownField":true}}}}',
    ],
)
def test_malformed_or_unsupported_specification_is_rejected(invalid):
    with pytest.raises(ValueError):
        analyze_specs(invalid, _json(_document()))


def test_oversized_specification_is_rejected():
    with pytest.raises(ValueError, match="32768"):
        analyze_specs(" " * 32769, _json(_document()))


def test_openapi_31_is_outside_supported_subset():
    unsupported = _document()
    unsupported["openapi"] = "3.1.0"
    with pytest.raises(ValueError, match="3.0.x"):
        analyze_specs(_json(unsupported), _json(_document()))


def test_enum_values_must_match_schema_type():
    invalid = _document(
        operation=_operation(parameters=[{
            "name": "limit",
            "in": "query",
            "schema": {"type": "integer", "enum": ["ten"]},
        }])
    )
    with pytest.raises(ValueError, match="enum values must match"):
        analyze_specs(_json(invalid), _json(_document()))


def test_duplicate_json_keys_are_rejected():
    duplicate = (
        '{"openapi":"3.0.3","info":{"title":"x","version":"1"},'
        '"paths":{"/x":{"get":{"responses":{"200":{"description":"ok"}}}}},'
        '"paths":{"/y":{"get":{"responses":{"200":{"description":"ok"}}}}}}'
    )
    with pytest.raises(ValueError, match="duplicate keys"):
        analyze_specs(duplicate, _json(_document()))


def test_operation_description_change_requires_semantic_review():
    old = _document()
    new = _document(
        operation=_operation(description="Returns the requested item to its owner.")
    )
    findings = _compare(old, new)
    assert _classification(findings) == "UNCERTAIN"
    assert _find(findings, "OPERATION_DESCRIPTION_CHANGED")
    prompt = _semantic_prompt(findings)
    assert prompt.startswith("SEMANTIC API COMPATIBILITY REVIEW")
    assert "Returns the requested item." in prompt
    assert "Returns the requested item to its owner." in prompt


def test_semantic_prompt_includes_related_structural_findings():
    old = _document(
        operation=_operation(
            parameters=[{
                "name": "id",
                "in": "query",
                "required": True,
                "schema": {"type": "string"},
            }]
        )
    )
    new = _document(
        operation=_operation(description="Returns the item to its owner.")
    )
    prompt = _semantic_prompt(_compare(old, new))
    assert "REQUEST_PARAMETER_REMOVED" in prompt
    assert "OPERATION_DESCRIPTION_CHANGED" in prompt


def test_operation_identifier_change_requires_semantic_review():
    old = _document()
    new = _document(operation=_operation(operationId="fetchItem"))
    findings = _compare(old, new)
    assert _classification(findings) == "UNCERTAIN"
    assert _find(findings, "OPERATION_ID_CHANGED")


def test_validator_compares_semantic_classification_not_explanation():
    leader = {
        "classification": "BREAKING",
        "explanation": "The meaning changed.",
        "confidence": "HIGH",
    }
    validator = {
        "classification": "BREAKING",
        "explanation": "The description changed the operation's intent.",
        "confidence": "MEDIUM",
    }
    assert _semantic_fields_match(leader, validator)


def test_semantic_breaking_result_is_represented_as_a_finding(direct_vm, direct_deploy):
    direct_vm.mock_llm(
        SEMANTIC_PROMPT_PATTERN,
        json.dumps({
            "classification": "BREAKING",
            "explanation": "The new operation description changes the documented audience.",
            "confidence": "MEDIUM",
        }),
    )
    contract = direct_deploy(CONTRACT_PATH)
    old = _document()
    new = _document(
        operation=_operation(description="Returns the requested item only to administrators.")
    )
    result = contract.check_api_compatibility(_json(old), _json(new))
    assert result["classification"] == "BREAKING"
    assert result["confidence"] == "MEDIUM"
    assert result["breaking_changes"][0]["rule_id"] == "SEMANTIC-001"


def test_malformed_semantic_result_does_not_update_state(direct_vm, direct_deploy):
    direct_vm.mock_llm(SEMANTIC_PROMPT_PATTERN, '{"classification":"INVALID"}')
    contract = direct_deploy(CONTRACT_PATH)
    spec = _json(_document())
    contract.check_api_compatibility(spec, spec)
    before = contract.get_last_state()
    old = _document()
    new = _document(
        operation=_operation(description="Returns the requested item only to administrators.")
    )
    with pytest.raises(Exception):
        contract.check_api_compatibility(_json(old), _json(new))
    assert contract.get_last_state() == before


def test_semantic_result_cannot_override_deterministic_breaking(direct_vm, direct_deploy):
    direct_vm.mock_llm(
        SEMANTIC_PROMPT_PATTERN,
        json.dumps({
            "classification": "COMPATIBLE",
            "explanation": "The descriptions appear similar.",
            "confidence": "HIGH",
        }),
    )
    contract = direct_deploy(CONTRACT_PATH)
    old = _document(
        operation=_operation(
            description="Returns an item.",
            parameters=[{
                "name": "id",
                "in": "query",
                "required": True,
                "schema": {"type": "string"},
            }],
        )
    )
    new = _document(operation=_operation(description="Returns an item to its owner."))
    result = contract.check_api_compatibility(_json(old), _json(new))
    assert result["classification"] == "BREAKING"
    assert result["semantic_evaluation"]["classification"] == "COMPATIBLE"
    assert contract.get_last_state()["evaluation_count"] == 1
    assert "REQUEST_PARAMETER_REMOVED" in contract.get_last_state()["evaluation_summary"]


def test_failed_parse_preserves_last_successful_state(direct_deploy):
    contract = direct_deploy(CONTRACT_PATH)
    spec = _json(_document())
    contract.check_api_compatibility(spec, spec)
    before = contract.get_last_state()
    with pytest.raises(Exception):
        contract.check_api_compatibility("not JSON", spec)
    assert contract.get_last_state() == before


@pytest.mark.skipif(
    os.environ.get("GENLAYER_RUN_STUDIO_TESTS") != "1",
    reason="Enable explicitly; this test deploys a fresh contract to the configured GenLayer network.",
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

    compatible = _document()
    compatible["paths"]["/items"]["get"]["responses"]["200"]["content"][
        "application/json"
    ]["schema"]["properties"]["note"] = {"type": "string"}
    compatible_tx = contract.check_api_compatibility(
        args=[_json(_document()), _json(compatible)]
    ).transact(fees=fees, wait_until="finalized")
    assert tx_execution_succeeded(compatible_tx)
    compatible_state = contract.get_last_state().call()
    assert compatible_state["classification"] == "COMPATIBLE"
    assert compatible_state["evaluation_count"] == 1

    breaking_old = _document(operation=_operation(parameters=[{
        "name": "id",
        "in": "query",
        "required": True,
        "schema": {"type": "string"},
    }]))
    breaking_new = _document(operation=_operation())
    breaking_tx = contract.check_api_compatibility(
        args=[_json(breaking_old), _json(breaking_new)]
    ).transact(fees=fees, wait_until="finalized")
    assert tx_execution_succeeded(breaking_tx)
    breaking_state = contract.get_last_state().call()
    assert breaking_state["classification"] == "BREAKING"
    assert breaking_state["evaluation_count"] == 2

    semantic_old = _document()
    semantic_new = _document(
        operation=_operation(
            description="Returns the requested item to the authenticated account owner."
        )
    )
    semantic_tx = contract.check_api_compatibility(
        args=[_json(semantic_old), _json(semantic_new)]
    ).transact(fees=fees, wait_until="finalized")
    assert tx_execution_succeeded(semantic_tx)
    semantic_state = contract.get_last_state().call()
    assert semantic_state["classification"] in ("COMPATIBLE", "BREAKING", "UNCERTAIN")
    assert semantic_state["evaluation_count"] == 3
    print(
        "Studio semantic consensus:",
        {
            "transaction_hash": semantic_tx.get("hash") or semantic_tx.get("tx_id"),
            "state": semantic_state,
        },
    )
