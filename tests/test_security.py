"""Adversarial tests: every clause of the signed-decoder protocol."""

from __future__ import annotations

import copy
import hashlib
import hmac
import inspect
import json
import re

import pytest

from deser import MAX_BYTES, MAX_NODES, run_decode, wire

SECRET = "wire-secret-0001"
FIELDS = {
    "user": ["name", "role", "orders"],
    "order": ["id", "total", "items"],
    "money": ["amount"],
}


def policy(**over):
    base = {"secret": SECRET, "types": ["user", "order", "money"], "fields": dict(FIELDS)}
    base.update(over)
    return base


def mac_for(body, secret=SECRET):
    text = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hmac.new(secret.encode(), text.encode(), hashlib.sha256).hexdigest()


def bundle(body, mac=None, **over):
    return {"message": {"body": body, "mac": mac_for(body) if mac is None else mac},
            "policy": policy(**over)}


def money(amount=1):
    return {"$type": "money", "amount": amount}


def assert_rejected(out, stage, reason=None):
    assert out["state"] == "rejected"
    assert out["stage"] == stage
    if reason is not None:
        assert out["reason"] == reason
    assert out["objects"] == [] and out["audit"] == []


# ---------- intake: envelope shape and byte budget ----------

def test_bundle_must_have_exactly_two_keys():
    assert_rejected(run_decode({"message": {}}), "intake", "malformed_bundle")
    b = bundle(money())
    b["extra"] = 1
    assert_rejected(run_decode(b), "intake", "malformed_bundle")


def test_message_must_have_exactly_body_and_mac():
    p = policy()
    body = money()
    good = {"body": body, "mac": mac_for(body)}
    assert_rejected(run_decode({"message": {"body": body}, "policy": p}),
                    "intake", "malformed_message")
    assert_rejected(run_decode({"message": dict(good, extra=1), "policy": p}),
                    "intake", "malformed_message")


@pytest.mark.parametrize("bad_body", [[1, 2], "text", 7, 3.5, True, None])
def test_body_must_be_an_object(bad_body):
    assert_rejected(
        run_decode({"message": {"body": bad_body, "mac": "a" * 64}, "policy": policy()}),
        "intake", "malformed_message")


def test_mac_must_be_a_string():
    assert_rejected(
        run_decode({"message": {"body": money(), "mac": 123}, "policy": policy()}),
        "intake", "malformed_message")


def test_canonical_body_over_byte_budget_rejected_at_intake():
    body = {"$type": "money", "amount": "x" * MAX_BYTES}
    assert len(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()) > MAX_BYTES
    assert_rejected(run_decode(bundle(body)), "intake", "body_too_large")


def test_body_just_under_byte_budget_accepted():
    body = {"$type": "money", "amount": "x" * (MAX_BYTES - 40)}
    text = json.dumps(body, sort_keys=True, separators=(",", ":"))
    assert len(text.encode()) <= MAX_BYTES
    assert run_decode(bundle(body))["state"] == "accepted"


def test_malformed_policy_rejected():
    assert_rejected(run_decode({"message": {}, "policy": {}}), "intake", "malformed_policy")
    b = bundle(money())
    b["policy"] = {"secret": "short", "types": [], "fields": {}}
    assert_rejected(run_decode(b), "intake", "malformed_policy")
    b = bundle(money())
    b["policy"] = {"secret": SECRET, "types": "not-a-list", "fields": {}}
    assert_rejected(run_decode(b), "intake", "malformed_policy")


# ---------- authenticate: MAC format, constant time, canonical form ----------

def test_truncated_mac_rejected_at_authenticate():
    body = money()
    assert_rejected(run_decode(bundle(body, mac=mac_for(body)[:63])),
                    "authenticate", "malformed_mac")


def test_uppercase_hex_mac_rejected():
    body = money()
    assert_rejected(run_decode(bundle(body, mac=mac_for(body).upper())),
                    "authenticate", "malformed_mac")


def test_non_hex_mac_rejected():
    assert_rejected(run_decode(bundle(money(), mac="g" * 64)),
                    "authenticate", "malformed_mac")


def test_wrong_but_well_formed_mac_is_signature_mismatch():
    assert_rejected(run_decode(bundle(money(), mac="0" * 64)),
                    "authenticate", "signature_mismatch")


def test_prefix_of_real_mac_is_not_accepted():
    body = money()
    # The old bug: expected.startswith(mac). Even a 64-char prefix must match fully.
    assert_rejected(run_decode(bundle(body, mac=mac_for(body)[:-1] + "0")),
                    "authenticate", "signature_mismatch")


def test_mac_is_verified_over_sorted_key_canonical_form():
    body = {"amount": 5, "$type": "money"}  # unsorted insertion order
    # MAC computed over the sorted-key canonical serialization must verify.
    assert run_decode(bundle(body, mac=mac_for(body)))["state"] == "accepted"
    # A MAC over unsorted insertion-order serialization must not.
    wrong = hmac.new(SECRET.encode(),
                     json.dumps(body, separators=(",", ":")).encode(),
                     hashlib.sha256).hexdigest()
    assert_rejected(run_decode(bundle(body, mac=wrong)),
                    "authenticate", "signature_mismatch")


def test_compare_digest_used_for_constant_time():
    src = inspect_source()
    assert "hmac.compare_digest" in src
    # The old prefix-match bug must not come back.
    assert not re.search(r"\.startswith\(\s*(state\[.mac.\]|mac)\s*\)", src)


def inspect_source():
    return inspect.getsource(wire)


# ---------- ordering: signature errors beat structural errors ----------

def test_structural_and_signature_errors_coexist_reports_signature():
    body = {"$type": "user", "name": "ann", "role": "admin", "__class__": "x"}
    out = run_decode(bundle(body, mac="0" * 64))
    assert_rejected(out, "authenticate", "signature_mismatch")


def test_authenticate_runs_before_shape_and_build():
    # Stages order in the pipeline: authenticate index < shape < build.
    src = inspect_source()
    order = [src.index("authenticate(state"), src.index("shape(state"),
             src.index("build(state")]
    assert order == sorted(order)


# ---------- shape: depth, node count, dunder keys, container confusion ----------

def test_depth_three_accepted_depth_four_rejected():
    depth3 = {
        "$type": "user", "name": "a", "role": "r",
        "orders": [{"$type": "order", "id": 1, "total": 1,
                    "items": [money()]}],
    }
    assert run_decode(bundle(depth3))["state"] == "accepted"

    depth4 = {
        "$type": "user", "name": "a", "role": "r",
        "orders": [{"$type": "order", "id": 1, "total": 1,
                    "items": [{"$type": "user", "name": "b", "role": "r",
                               "orders": [money()]}]}],
    }
    assert_rejected(run_decode(bundle(depth4)), "shape", "too_deep")


def test_node_budget_limit():
    # root + 11 children = 12 nodes: accepted.
    ok = {"$type": "user", "name": "a", "role": "r",
          "orders": [money(i) for i in range(MAX_NODES - 1)]}
    assert run_decode(bundle(ok))["state"] == "accepted"

    over = {"$type": "user", "name": "a", "role": "r",
            "orders": [money(i) for i in range(MAX_NODES)]}
    assert_rejected(run_decode(bundle(over)), "shape", "too_many_nodes")


def test_dunder_key_at_any_level_rejected():
    assert_rejected(
        run_decode(bundle({"$type": "user", "name": "a", "role": "r", "__x": 1})),
        "shape", "dunder_key")
    nested = {"$type": "user", "name": "a", "role": "r",
              "orders": [{"$type": "money", "amount": 1, "__reduce__": "boom"}]}
    assert_rejected(run_decode(bundle(nested)), "shape", "dunder_key")


def test_nodes_hidden_in_nested_lists_are_walked():
    # List inside a list must not hide a node from the shape walk.
    hidden_dunder = {"$type": "user", "name": "a", "role": "r",
                     "orders": [[{"$type": "money", "amount": 1, "__evil__": 1}]]}
    assert_rejected(run_decode(bundle(hidden_dunder)), "shape", "dunder_key")


def test_nodes_hidden_in_tuples_are_walked():
    hidden = {"$type": "user", "name": "a", "role": "r",
              "orders": ({"$type": "money", "amount": 1, "__evil__": 1},)}
    assert_rejected(run_decode(bundle(hidden)), "shape", "dunder_key")


# ---------- build: type tags, whitelist, fields ----------

def test_every_node_needs_a_type_tag():
    assert_rejected(run_decode(bundle({"amount": 1})),
                    "build", "missing_type_tag")
    nested = {"$type": "user", "name": "a", "role": "r",
              "orders": [{"amount": 1}]}
    assert_rejected(run_decode(bundle(nested)), "build", "missing_type_tag")


def test_empty_whitelist_denies_everything():
    out = run_decode(bundle(money(), types=[]))
    assert_rejected(out, "build", "type_not_allowed")


def test_nested_type_must_be_whitelisted():
    nested = {"$type": "user", "name": "a", "role": "r",
              "orders": [{"$type": "shell", "amount": 1}]}
    assert_rejected(run_decode(bundle(nested)), "build", "type_not_allowed")


def test_type_tag_hidden_in_nested_list_is_checked():
    nested = {"$type": "user", "name": "a", "role": "r",
              "orders": [[{"$type": "shell", "amount": 1}]]}
    assert_rejected(run_decode(bundle(nested)), "build", "type_not_allowed")


def test_extra_field_at_any_node_rejected():
    assert_rejected(
        run_decode(bundle({"$type": "user", "name": "a", "role": "r", "admin": True})),
        "build", "field_not_allowed")
    nested = {"$type": "user", "name": "a", "role": "r",
              "orders": [{"$type": "money", "amount": 1, "bogus": 2}]}
    assert_rejected(run_decode(bundle(nested)), "build", "field_not_allowed")


def test_tag_only_node_allowed_when_type_has_no_declared_fields():
    p = {"secret": SECRET, "types": ["thing"], "fields": {}}
    body = {"$type": "thing"}
    out = run_decode({"message": {"body": body, "mac": mac_for(body)}, "policy": p})
    assert out["state"] == "accepted"
    assert [o["type"] for o in out["objects"]] == ["thing"]


# ---------- output, determinism, immutability ----------

def test_objects_emit_full_graph_in_preorder():
    body = {
        "$type": "user", "name": "ann", "role": "admin",
        "orders": [
            {"$type": "order", "id": 1, "total": 100,
             "items": [{"$type": "money", "amount": 4}]},
            money(9),
        ],
    }
    out = run_decode(bundle(body))
    assert out["state"] == "accepted"
    assert [o["type"] for o in out["objects"]] == ["user", "order", "money", "money"]
    assert out["audit"][0]["nodes"] == 4


def test_repeated_runs_are_deterministic_and_do_not_mutate_input():
    body = {
        "$type": "user", "name": "ann", "role": "admin",
        "orders": [{"$type": "order", "id": 1, "total": 100,
                    "items": [money()]}],
    }
    snapshot = copy.deepcopy(body)
    b1 = bundle(body)
    b1_snapshot = copy.deepcopy(b1)
    first = run_decode(b1)
    second = run_decode(b1)
    assert first == second
    assert b1 == b1_snapshot
    assert body == snapshot


def test_no_objects_or_audit_on_any_rejection_path():
    cases = [
        bundle(money(), mac="0" * 64),                       # signature
        bundle({"$type": "user", "__x": 1}),                 # dunder
        bundle({"$type": "shell"}),                          # type whitelist
        bundle({"$type": "user", "bogus": 1}),               # field
    ]
    for c in cases:
        out = run_decode(c)
        assert out["state"] == "rejected"
        assert out["objects"] == [] and out["audit"] == []
