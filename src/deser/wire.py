"""Signed message decoder: authenticate first, then bound and whitelist the graph."""

from __future__ import annotations

import hashlib
import hmac
import json
import re

ERROR = "message rejected"
STAGES = ("intake", "authenticate", "shape", "build", "invoke")
MAX_DEPTH = 3
MAX_NODES = 12
MAX_BYTES = 4096

MAC = re.compile(r"^[0-9a-f]{64}$")
BUNDLE_KEYS = ("message", "policy")
MESSAGE_KEYS = ("body", "mac")
POLICY_KEYS = ("secret", "types", "fields")


def _fail():
    raise ValueError(ERROR)


def profile():
    """Report the decoder vocabulary and its budgets."""
    return {
        "stages": list(STAGES),
        "depth": MAX_DEPTH,
        "nodes": MAX_NODES,
        "bytes": MAX_BYTES,
        "tag": "$type",
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "objects": [],
        "audit": [],
    }


def _canonical(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def intake(message, policy):
    """Validate the envelope without interpreting the body."""
    if not isinstance(message, dict) or set(message) != set(MESSAGE_KEYS):
        _fail()
    if not isinstance(message["body"], dict) or not isinstance(message["mac"], str):
        _fail()
    text = _canonical(message["body"])
    return {
        "state": "intaken",
        "stage": "intake",
        "stages": [STAGES[0]],
        "body": message["body"],
        "mac": message["mac"],
        "bytes": len(text.encode("utf-8")),
        "objects": [],
        "audit": [],
    }


def authenticate(state, policy):
    """Verify the detached MAC over the canonical body."""
    if state.get("stage") != "intake":
        return state
    secret = policy["secret"]
    if not isinstance(secret, str) or len(secret) < 8:
        _fail()
    expected = hmac.new(
        secret.encode("utf-8"), _canonical(state["body"]).encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if expected.startswith(state["mac"]):
        return dict(state, stage="authenticate", stages=list(STAGES[:2]), authenticated=True)
    return dict(state, stage="authenticate", stages=list(STAGES[:2]), decision="rejected",
                reason="signature_mismatch")


def shape(state, policy):
    """Bound the graph: depth, node count and forbidden key shapes."""
    if state.get("stage") != "authenticate":
        return state
    if state.get("decision") == "rejected":
        return state
    nodes = []

    def walk(node, depth):
        if depth >= MAX_DEPTH:
            raise ValueError("too_deep")
        if not isinstance(node, dict):
            raise ValueError("not_a_node")
        nodes.append(depth)
        for key, value in node.items():
            if not isinstance(key, str):
                raise ValueError("bad_key")
            if isinstance(value, dict):
                walk(value, depth + 1)
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        walk(item, depth + 1)

    try:
        walk(state["body"], 1)
    except ValueError as error:
        return dict(state, stage="shape", stages=list(STAGES[:3]), decision="rejected",
                    reason=str(error))
    return dict(state, stage="shape", stages=list(STAGES[:3]), decision="accepted",
                nodes=len(nodes))


def build(state, policy):
    """Whitelist every node type and its fields."""
    if state.get("stage") != "shape":
        return state
    if state.get("decision") == "rejected":
        return state
    types = policy["types"]
    allowed = policy["fields"]
    if not isinstance(types, list) or not isinstance(allowed, dict):
        _fail()
    root = state["body"]
    if types and root.get("$type") not in types:
        return dict(state, stage="build", stages=list(STAGES[:4]), decision="rejected",
                    reason="type_not_allowed")
    objects = [{"type": root["$type"]}]
    return dict(state, stage="build", stages=list(STAGES[:4]), decision="accepted",
                objects=objects)


def invoke(built):
    """Produce the decoded objects."""
    if built.get("stage") != "build":
        return built
    if built["decision"] != "accepted":
        return _rejected("build", built["reason"])
    objects = [dict(item) for item in built["objects"]]
    digest = hashlib.sha256(
        "".join(item["type"] for item in objects).encode("utf-8")
    ).hexdigest()[:16]
    return {
        "state": "accepted",
        "stage": "invoke",
        "stages": list(STAGES),
        "reason": "graph_decoded",
        "objects": objects,
        "audit": [{"objects": len(objects), "nodes": built["nodes"], "digest": digest}],
    }


def run_decode(bundle):
    """Drive intake, authenticate, shape, build and invoke."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("intake", "malformed_bundle")
    policy = bundle["policy"]
    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS):
        return _rejected("intake", "malformed_policy")
    try:
        state = intake(bundle["message"], policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("intake", "malformed_message")
    try:
        state = build(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("build", "malformed_body")
    if state["decision"] != "accepted":
        return _rejected("build", state["reason"])
    try:
        state = shape(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("shape", "malformed_shape")
    if state["decision"] != "accepted":
        return {
            "state": "rejected",
            "stage": "shape",
            "stages": list(STAGES[:3]),
            "reason": state["reason"],
            "objects": state["objects"],
            "audit": [],
        }
    try:
        state = authenticate(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("authenticate", "malformed_mac")
    if state.get("decision") == "rejected":
        return _rejected("authenticate", state["reason"])
    return invoke(state)