"""Signed message decoder: authenticate first, then bound and whitelist the graph.

Pipeline order is a protocol requirement, not an implementation detail:

    intake -> authenticate -> shape -> build -> invoke

The MAC over the canonical (sorted-key) body is verified before any structural
interpretation of the body happens.  When a structural defect and a signature
defect coexist, the signature defect is therefore reported first.  No object is
constructed until every check has passed, and every rejection returns empty
``objects`` / ``audit`` lists.
"""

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
TAG = "$type"

MAC = re.compile(r"^[0-9a-f]{64}$")
BUNDLE_KEYS = ("message", "policy")
MESSAGE_KEYS = ("body", "mac")
POLICY_KEYS = ("secret", "types", "fields")

# Public rejection vocabulary.
MALFORMED_BUNDLE = "malformed_bundle"
MALFORMED_POLICY = "malformed_policy"
MALFORMED_MESSAGE = "malformed_message"
BODY_TOO_LARGE = "body_too_large"
MALFORMED_MAC = "malformed_mac"
SIGNATURE_MISMATCH = "signature_mismatch"
TOO_DEEP = "too_deep"
TOO_MANY_NODES = "too_many_nodes"
BAD_KEY = "bad_key"
DUNDER_KEY = "dunder_key"
MISSING_TYPE_TAG = "missing_type_tag"
TYPE_NOT_ALLOWED = "type_not_allowed"
FIELD_NOT_ALLOWED = "field_not_allowed"

# Tuples are treated as list-like so a Python-level caller cannot hide nodes
# from the walks inside a tuple container.
_SEQUENCES = (list, tuple)
_FIELD_CONTAINERS = (list, tuple, set, frozenset)


def _fail():
    raise ValueError(ERROR)


def profile():
    """Report the decoder vocabulary and its budgets."""
    return {
        "stages": list(STAGES),
        "depth": MAX_DEPTH,
        "nodes": MAX_NODES,
        "bytes": MAX_BYTES,
        "tag": TAG,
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
    """Canonical serialization: sorted keys, no whitespace."""
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def _valid_policy(policy):
    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS):
        return False
    secret = policy["secret"]
    if not isinstance(secret, str) or len(secret) < 8:
        return False
    if not isinstance(policy["types"], list):
        return False
    if not isinstance(policy["fields"], dict):
        return False
    return True


def intake(message, policy):
    """Validate the envelope and byte budget without interpreting the graph."""
    if not isinstance(message, dict) or set(message) != set(MESSAGE_KEYS):
        _fail()
    body = message["body"]
    mac = message["mac"]
    if not isinstance(body, dict) or not isinstance(mac, str):
        _fail()
    # Canonicalization is serialization, not structural interpretation.
    size = len(_canonical(body).encode("utf-8"))
    if size > MAX_BYTES:
        raise ValueError(BODY_TOO_LARGE)
    return {
        "state": "intaken",
        "stage": "intake",
        "stages": [STAGES[0]],
        "body": body,
        "mac": mac,
        "bytes": size,
        "objects": [],
        "audit": [],
    }


def authenticate(state, policy):
    """Verify the detached MAC over the canonical body, in constant time."""
    if state.get("stage") != "intake":
        return state
    secret = policy["secret"]
    if not isinstance(secret, str) or len(secret) < 8:
        _fail()
    mac = state["mac"]
    if not isinstance(mac, str) or MAC.fullmatch(mac) is None:
        return dict(state, stage="authenticate", stages=list(STAGES[:2]),
                    decision="rejected", reason=MALFORMED_MAC)
    expected = hmac.new(
        secret.encode("utf-8"),
        _canonical(state["body"]).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, mac):
        return dict(state, stage="authenticate", stages=list(STAGES[:2]),
                    decision="rejected", reason=SIGNATURE_MISMATCH)
    return dict(state, stage="authenticate", stages=list(STAGES[:2]),
                decision="accepted", authenticated=True)


def shape(state, policy):
    """Bound the graph: depth, node count and forbidden key shapes."""
    if state.get("stage") != "authenticate" or state.get("decision") == "rejected":
        return state
    count = 0

    def walk(node, depth):
        nonlocal count
        if depth > MAX_DEPTH:
            raise ValueError(TOO_DEEP)
        if not isinstance(node, dict):
            raise ValueError("not_a_node")
        count += 1
        if count > MAX_NODES:
            raise ValueError(TOO_MANY_NODES)
        for key, value in node.items():
            if not isinstance(key, str):
                raise ValueError(BAD_KEY)
            if key.startswith("__"):
                raise ValueError(DUNDER_KEY)
            if isinstance(value, dict):
                walk(value, depth + 1)
            elif isinstance(value, _SEQUENCES):
                walk_sequence(value, depth + 1)

    def walk_sequence(items, depth):
        for item in items:
            if isinstance(item, dict):
                walk(item, depth)
            elif isinstance(item, _SEQUENCES):
                walk_sequence(item, depth)

    try:
        walk(state["body"], 1)
    except ValueError as error:
        return dict(state, stage="shape", stages=list(STAGES[:3]),
                    decision="rejected", reason=str(error))
    return dict(state, stage="shape", stages=list(STAGES[:3]),
                decision="accepted", nodes=count)


def build(state, policy):
    """Whitelist every node type tag and every field, then emit objects."""
    if state.get("stage") != "shape" or state.get("decision") == "rejected":
        return state
    types = policy["types"]
    allowed = policy["fields"]
    if not isinstance(types, list) or not isinstance(allowed, dict):
        _fail()
    # An empty whitelist denies everything.
    if not types:
        return dict(state, stage="build", stages=list(STAGES[:4]),
                    decision="rejected", reason=TYPE_NOT_ALLOWED)

    built = []

    def walk(node):
        if not isinstance(node, dict):
            raise ValueError("not_a_node")
        tag = node.get(TAG)
        if tag is None:
            raise ValueError(MISSING_TYPE_TAG)
        if not isinstance(tag, str) or tag not in types:
            raise ValueError(TYPE_NOT_ALLOWED)
        fields = allowed.get(tag)
        if not isinstance(fields, _FIELD_CONTAINERS):
            fields = ()
        for key in node:
            if key == TAG:
                continue
            if key not in fields:
                raise ValueError(FIELD_NOT_ALLOWED)
        # Only record the node after this whole node has passed validation.
        built.append({"type": tag})
        for value in node.values():
            if isinstance(value, dict):
                walk(value)
            elif isinstance(value, _SEQUENCES):
                walk_sequence(value)

    def walk_sequence(items):
        for item in items:
            if isinstance(item, dict):
                walk(item)
            elif isinstance(item, _SEQUENCES):
                walk_sequence(item)

    try:
        walk(state["body"])
    except ValueError as error:
        # Rejection carries no partially constructed objects.
        return dict(state, stage="build", stages=list(STAGES[:4]),
                    decision="rejected", reason=str(error))
    return dict(state, stage="build", stages=list(STAGES[:4]),
                decision="accepted", objects=built)


def invoke(built):
    """Produce the decoded objects."""
    if built.get("stage") != "build":
        return built
    if built.get("decision") != "accepted":
        return _rejected("build", built.get("reason", "malformed_body"))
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
    """Drive intake, authenticate, shape, build and invoke, in that order."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("intake", MALFORMED_BUNDLE)
    policy = bundle["policy"]
    if not _valid_policy(policy):
        return _rejected("intake", MALFORMED_POLICY)

    try:
        state = intake(bundle["message"], policy)
    except ValueError as error:
        reason = str(error)
        return _rejected("intake",
                         reason if reason != ERROR else MALFORMED_MESSAGE)
    except (TypeError, KeyError, AttributeError):
        return _rejected("intake", MALFORMED_MESSAGE)

    try:
        state = authenticate(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("authenticate", MALFORMED_MAC)
    if state.get("decision") == "rejected":
        return _rejected("authenticate", state["reason"])

    try:
        state = shape(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError) as error:
        return _rejected("shape", str(error) or "malformed_shape")
    if state.get("decision") == "rejected":
        return _rejected("shape", state["reason"])

    try:
        state = build(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("build", "malformed_body")
    if state.get("decision") != "accepted":
        return _rejected("build", state["reason"])

    return invoke(state)
