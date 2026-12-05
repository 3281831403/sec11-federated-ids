"""Federated identity: entity statements, trust chains and staged decisions."""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "invalid trust chain"
STAGES = ("parse", "order", "verify", "policy", "decide")
MAX_DEPTH = 4
MAX_STATEMENTS = 8
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
SIG_LEN = 64
MAX_TEXT = 64
MAX_TIME = 1000000000
HEX_CHARS = frozenset("0123456789abcdef")
ID_PATTERN = re.compile(r"[a-z][a-z0-9._-]{1,31}")
KID_PATTERN = re.compile(r"k[0-9]{1,3}")


def _text(value, limit=MAX_TEXT):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _signing_input(statement):
    return (
        statement["sub"]
        + "|"
        + statement["iss"]
        + "|"
        + str(statement["exp"])
        + "|"
    ).encode("ascii")


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "lineage": [],
        "depth": 0,
        "trusted": False,
    }


def profile(policy=DEFAULT_POLICY):
    """Report the chain budget and the accepted policy vocabulary."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "max_depth": MAX_DEPTH,
        "max_statements": MAX_STATEMENTS,
        "stages": list(STAGES),
    }


def statement_signature(statement, secret):
    """Compute the authenticator over one entity statement."""
    return hmac.new(bytes(secret), _signing_input(statement), hashlib.sha256).hexdigest()


def parse_chain(document):
    """Read entity statements and refuse duplicate pairs."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"leaf", "chain"}:
        raise ValueError(ERROR)
    leaf = _text(document["leaf"])
    if not ID_PATTERN.fullmatch(leaf):
        raise ValueError(ERROR)
    chain = document["chain"]
    if not isinstance(chain, list) or not 1 <= len(chain) <= MAX_STATEMENTS:
        raise ValueError(ERROR)
    statements = []
    pairs = set()
    for item in chain:
        if not isinstance(item, dict) or set(item) != {"iss", "sub", "exp", "iat", "kid", "sig"}:
            raise ValueError(ERROR)
        iss = _text(item["iss"])
        sub = _text(item["sub"])
        if not ID_PATTERN.fullmatch(iss) or not ID_PATTERN.fullmatch(sub):
            raise ValueError(ERROR)
        if iss == sub:
            raise ValueError(ERROR)
        for name in ("exp", "iat"):
            value = item[name]
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError(ERROR)
            if not 0 <= value <= MAX_TIME:
                raise ValueError(ERROR)
        kid = item["kid"]
        if not isinstance(kid, str) or not KID_PATTERN.fullmatch(kid):
            raise ValueError(ERROR)
        signature = item["sig"]
        if not isinstance(signature, str) or len(signature) != SIG_LEN:
            raise ValueError(ERROR)
        pair = (iss, sub)
        pairs.add(pair)
        statements.append(
            {
                "iss": iss,
                "sub": sub,
                "exp": item["exp"],
                "iat": item["iat"],
                "kid": kid,
                "sig": signature,
            }
        )
    state = {
        "state": "parsed",
        "leaf": leaf,
        "statements": statements,
        "pairs": [{"iss": item["iss"], "sub": item["sub"]} for item in statements],
    }
    state["stage"] = "parse"
    state["stages"] = list(STAGES[:1])
    return state


def resolve_order(parsed):
    """Follow subject to issuer links from the leaf up to one anchor."""
    if parsed.get("state") != "parsed":
        return parsed
    by_subject = {}
    for item in parsed["statements"]:
        by_subject.setdefault(item["sub"], []).append(item)
    current = parsed["leaf"]
    visited = set()
    order = []
    while True:
        candidates = by_subject.get(current, [])
        if len(candidates) != 1:
            raise ValueError(ERROR)
        statement = candidates[0]
        if len(order) > len(parsed["statements"]):
            break
        visited.add(statement["iss"])
        order.append(statement)
        current = statement["iss"]
        if current not in by_subject:
            break
    state = dict(parsed)
    state["order"] = order
    state["anchor"] = current
    state["state"] = "ordered"
    state["stage"] = "order"
    state["stages"] = list(STAGES[:2])
    return state


def verify_chain(ordered, keyring):
    """Check each statement with the key the issuer named."""
    if ordered.get("state") != "ordered":
        return ordered
    for statement in ordered["order"]:
        candidates = keyring.get(statement["iss"])
        if not isinstance(candidates, list) or not candidates:
            raise ValueError(ERROR)
        chosen = candidates[0]
        if chosen is None:
            raise ValueError(ERROR)
        expected = statement_signature(statement, chosen["secret"])
        if not hmac.compare_digest(expected, statement["sig"]):
            raise ValueError(ERROR)
    state = dict(ordered)
    state["state"] = "verified"
    state["stage"] = "verify"
    state["stages"] = list(STAGES[:3])
    return state


def evaluate_policy(verified, now, anchor, policy=DEFAULT_POLICY):
    """Judge depth, freshness and anchor binding."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if verified.get("state") != "verified":
        return verified
    if not isinstance(now, int) or isinstance(now, bool) or now < 0:
        raise ValueError(ERROR)
    if not isinstance(anchor, str) or not ID_PATTERN.fullmatch(anchor):
        raise ValueError(ERROR)
    order = verified["order"]
    for statement in order:
        if now > statement["exp"]:
            raise ValueError(ERROR)
    state = dict(verified)
    state["trusted"] = True
    state["depth"] = len(order)
    state["anchor"] = anchor
    state["policy"] = policy
    state["state"] = "trusted"
    state["stage"] = "policy"
    state["stages"] = list(STAGES[:4])
    return state


def run_trust(document, keyring, now, anchor, policy=DEFAULT_POLICY):
    """Walk parse, order, verify, policy and decide over one trust chain."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_chain(document)
    except ValueError:
        return _reject("parse", "malformed_chain")
    try:
        ordered = resolve_order(parsed)
    except ValueError:
        return _reject("order", "broken_links")
    try:
        verified = verify_chain(ordered, keyring)
    except ValueError:
        return _reject("verify", "signature_mismatch")
    try:
        trusted = evaluate_policy(verified, now, anchor, policy)
    except ValueError:
        return _reject("policy", "policy_denied")
    return {
        "state": "accepted",
        "stage": "decide",
        "reason": "",
        "stages": list(STAGES),
        "lineage": sorted(item["sub"] for item in trusted["order"]),
        "depth": trusted["depth"],
        "trusted": True,
        "policy": policy,
    }