"""Public acceptance tests for the signed message decoder (surface level)."""

from __future__ import annotations

import hashlib
import hmac
import json

from deser import STAGES, profile, run_decode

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


def deep_body():
    return {
        "$type": "user",
        "name": "ann",
        "role": "admin",
        "orders": [
            {
                "$type": "order",
                "id": 1,
                "total": 100,
                "items": [{"$type": "user", "name": "bob", "role": "buyer"}],
            }
        ],
    }


def test_profile_and_decoded_graph():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["depth"] == 3 and front["nodes"] == 12
    assert front["tag"] == "$type"

    out = run_decode(bundle(deep_body()))
    assert out["state"] == "accepted" and out["stage"] == "invoke"
    assert out["stages"] == list(STAGES)
    assert [item["type"] for item in out["objects"]] == ["user", "order", "user"]
    assert out["audit"][0]["nodes"] == 3


def test_truncated_mac_is_refused():
    body = deep_body()
    out = run_decode(bundle(body, mac=mac_for(body)[:16]))
    assert out["state"] == "rejected" and out["stage"] == "authenticate"
    assert out["objects"] == [] and out["audit"] == []


def test_nested_type_is_whitelisted():
    body = deep_body()
    body["orders"][0]["$type"] = "shell"
    out = run_decode(bundle(body))
    assert out["state"] == "rejected" and out["stage"] == "build"
    assert out["reason"] == "type_not_allowed"


def test_dunder_key_is_refused():
    body = {"$type": "user", "name": "ann", "role": "admin", "__class__": "x"}
    out = run_decode(bundle(body))
    assert out["state"] == "rejected" and out["stage"] == "shape"
    assert out["reason"] == "dunder_key"


def test_extra_field_is_refused():
    body = {"$type": "user", "name": "ann", "role": "admin", "admin": True}
    out = run_decode(bundle(body))
    assert out["state"] == "rejected" and out["stage"] == "build"
    assert out["reason"] == "field_not_allowed"