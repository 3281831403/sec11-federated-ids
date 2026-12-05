"""Public smoke tests for federated trust chains."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from fedids import (
    STAGES,
    evaluate_policy,
    parse_chain,
    profile,
    resolve_order,
    run_trust,
    statement_signature,
    verify_chain,
)


def secret_for(entity):
    return (entity + "-secret").encode()


def sig(statement, secret=None):
    material = secret if secret is not None else secret_for(statement["iss"])
    return hmac.new(
        material,
        (statement["sub"] + "|" + statement["iss"] + "|" + str(statement["exp"])
         + "|" + str(statement["iat"])).encode("ascii"),
        hashlib.sha256,
    ).hexdigest()


def statement(iss, sub, exp=200, iat=100, kid="k1", secret=None):
    item = {"iss": iss, "sub": sub, "exp": exp, "iat": iat, "kid": kid}
    item["sig"] = sig(item, secret)
    return item


def keyring(*entities):
    return {name: [{"kid": "k1", "secret": secret_for(name)}] for name in entities}


def chain(names, exp=200, iat=100):
    statements = [statement(names[index + 1], names[index], exp, iat)
                  for index in range(len(names) - 1)]
    return {"leaf": names[0], "chain": statements}, names[-1]


def parsed(names=("zleaf", "mmid", "aroot")):
    document, _anchor = chain(names)
    return parse_chain(document)


def ordered(names=("zleaf", "mmid", "aroot")):
    return resolve_order(parsed(names))


def verified(names=("zleaf", "mmid", "aroot")):
    return verify_chain(ordered(names), keyring(*names))


def test_profile_and_signature_material():
    front = profile()
    assert front["max_depth"] == 4 and front["max_statements"] == 8
    assert front["stages"] == list(STAGES)
    item = statement("mmid", "zleaf")
    assert statement_signature(item, secret_for("mmid")) == item["sig"]
    assert parse_chain(chain(("zleaf", "mmid", "aroot"))[0])["state"] == "parsed"
    with pytest.raises(ValueError):
        profile("loose")


def test_parse_refuses_duplicates_and_bad_signatures():
    document, _anchor = chain(("zleaf", "mmid", "aroot"))
    document["chain"].append(statement("mmid", "zleaf"))
    with pytest.raises(ValueError):
        parse_chain(document)
    self_signed = {"leaf": "zleaf", "chain": [statement("zleaf", "zleaf")]}
    with pytest.raises(ValueError):
        parse_chain(self_signed)
    upper, _anchor = chain(("zleaf", "mmid", "aroot"))
    upper["chain"][0]["sig"] = upper["chain"][0]["sig"].upper()
    with pytest.raises(ValueError):
        parse_chain(upper)


def test_order_needs_a_single_unbroken_path():
    stray, _anchor = chain(("zleaf", "mmid", "aroot"))
    stray["chain"].append(statement("aroot", "other"))
    with pytest.raises(ValueError):
        resolve_order(parse_chain(stray))
    cycle, _anchor = chain(("e1", "e2"))
    cycle["chain"].append(statement("e1", "e2", exp=200))
    with pytest.raises(ValueError):
        resolve_order(parse_chain(cycle))
    assert [item["sub"] for item in ordered()["order"]] == ["zleaf", "mmid"]
    assert ordered()["anchor"] == "aroot"


def test_verify_uses_the_named_key_and_covers_issued_at():
    assert verified()["state"] == "verified"
    swapped = ordered()
    swapped["order"][0]["kid"] = "k9"
    with pytest.raises(ValueError):
        verify_chain(swapped, keyring("zleaf", "mmid", "aroot"))
    shifted = ordered()
    shifted["order"][0]["iat"] = 101
    with pytest.raises(ValueError):
        verify_chain(shifted, keyring("zleaf", "mmid", "aroot"))
    wrong = keyring("zleaf", "mmid", "aroot")
    wrong["mmid"] = [{"kid": "k1", "secret": b"another-secret"}]
    with pytest.raises(ValueError):
        verify_chain(ordered(), wrong)


def test_policy_covers_freshness_depth_and_anchor():
    state = verified()
    with pytest.raises(ValueError):
        evaluate_policy(state, 200, "aroot")
    assert evaluate_policy(state, 199, "aroot")["depth"] == 2
    with pytest.raises(ValueError):
        evaluate_policy(state, 150, "other")
    deep, deep_anchor = chain(("e0", "e1", "e2", "e3", "e4", "e5"))
    deep_state = verify_chain(resolve_order(parse_chain(deep)), keyring(*["e%d" % n for n in range(6)]))
    with pytest.raises(ValueError):
        evaluate_policy(deep_state, 150, deep_anchor)
    assert run_trust(chain(("zleaf", "mmid", "aroot"))[0],
                     keyring("zleaf", "mmid", "aroot"), 150, "aroot")["stages"] == list(STAGES)
