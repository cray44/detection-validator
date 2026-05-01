"""
Evaluates Sigma detection conditions directly against raw JSON events.
No Splunk required — works in native field space (Zeek/Sysmon/Azure field names).
"""

import ipaddress
import re
from dataclasses import dataclass
from typing import Union


# ---------------------------------------------------------------------------
# Condition AST
# ---------------------------------------------------------------------------

@dataclass
class _Name:
    name: str

@dataclass
class _Not:
    operand: "_Node"

@dataclass
class _And:
    left: "_Node"
    right: "_Node"

@dataclass
class _Or:
    left: "_Node"
    right: "_Node"

@dataclass
class _CountOf:
    count: Union[int, str]  # int or "all"
    pattern: str            # e.g. "selection*", "them"

_Node = Union[_Name, _Not, _And, _Or, _CountOf]


# ---------------------------------------------------------------------------
# Condition tokenizer + parser
# ---------------------------------------------------------------------------

def _tokenize(condition: str) -> list[str]:
    # Captures identifiers (with optional trailing *), parens
    return re.findall(r"\w+\*?|\(|\)", condition)


class _Parser:
    def __init__(self, tokens: list[str]) -> None:
        self._tokens = tokens
        self._pos = 0

    def _peek(self) -> str | None:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def _consume(self, expected: str | None = None) -> str:
        tok = self._tokens[self._pos]
        if expected is not None and tok.lower() != expected.lower():
            raise ValueError(f"expected '{expected}', got '{tok}'")
        self._pos += 1
        return tok

    def parse(self) -> _Node:
        node = self._or()
        if self._pos < len(self._tokens):
            raise ValueError(f"unexpected token: {self._tokens[self._pos]}")
        return node

    def _or(self) -> _Node:
        left = self._and()
        while self._peek() and self._peek().lower() == "or":
            self._consume()
            left = _Or(left, self._and())
        return left

    def _and(self) -> _Node:
        left = self._not()
        while self._peek() and self._peek().lower() == "and":
            self._consume()
            left = _And(left, self._not())
        return left

    def _not(self) -> _Node:
        if self._peek() and self._peek().lower() == "not":
            self._consume()
            return _Not(self._atom())
        return self._atom()

    def _atom(self) -> _Node:
        tok = self._peek()
        if tok == "(":
            self._consume("(")
            node = self._or()
            self._consume(")")
            return node
        if tok and tok.lower() == "all":
            self._consume()
            self._consume("of")
            return _CountOf("all", self._consume())
        if tok and tok.isdigit():
            count = int(self._consume())
            self._consume("of")
            return _CountOf(count, self._consume())
        return _Name(self._consume())


def _parse_condition(condition: str) -> _Node:
    return _Parser(_tokenize(condition)).parse()


# ---------------------------------------------------------------------------
# Field helpers
# ---------------------------------------------------------------------------

def _get_field(event: dict, field_path: str):
    """Get a field value, supporting both literal-dot keys (Zeek: 'id.orig_h')
    and nested dict traversal (Azure: 'DeviceDetail.isCompliant').
    Literal match is tried first so flat Zeek events work without nesting."""
    if not isinstance(event, dict):
        return None
    if field_path in event:
        return event[field_path]
    # Fall back to nested traversal for structured logs
    parts = field_path.split(".")
    if len(parts) == 1:
        return None
    val: object = event
    for part in parts:
        if not isinstance(val, dict):
            return None
        val = val.get(part)
    return val


def _cidr_match(ip_str: str, cidr: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Field-level matching
# ---------------------------------------------------------------------------

def _match_single(event_val, sigma_val: str, modifiers: list[str]) -> bool:
    """Match one event value against one Sigma value given modifiers."""
    if event_val is None:
        return False

    # Wildcard-only value: field must exist with any non-empty value
    if sigma_val == "*" and not modifiers:
        return str(event_val) != ""

    ev = str(event_val)

    if "cidr" in modifiers:
        return _cidr_match(ev, sigma_val)

    if "re" in modifiers:
        return bool(re.search(sigma_val, ev, re.IGNORECASE))

    ev_low = ev.lower()
    sv_low = sigma_val.lower()

    if "contains" in modifiers:
        return sv_low in ev_low
    if "startswith" in modifiers:
        return ev_low.startswith(sv_low)
    if "endswith" in modifiers:
        return ev_low.endswith(sv_low)

    # No modifier — glob-style: treat leading/trailing * as wildcard
    if "*" in sigma_val:
        pattern = re.escape(sigma_val).replace(r"\*", ".*")
        return bool(re.fullmatch(pattern, ev, re.IGNORECASE))

    return ev_low == sv_low


def _match_field(field_expr: str, sigma_values, event: dict) -> bool:
    """Evaluate one key: value pair from a Sigma detection dict against an event."""
    parts = field_expr.split("|")
    field_name = parts[0]
    modifiers = [m.lower() for m in parts[1:]]

    # |fieldref — compare field value to another field's value
    if "fieldref" in modifiers and not isinstance(sigma_values, list):
        return _get_field(event, field_name) == _get_field(event, sigma_values)

    event_val = _get_field(event, field_name)
    values = sigma_values if isinstance(sigma_values, list) else [sigma_values]

    # |contains|all — every value must appear in the field
    if modifiers == ["contains", "all"]:
        if event_val is None:
            return False
        ev_low = str(event_val).lower()
        return all(str(v).lower() in ev_low for v in values)

    # Event field is itself a list (e.g. Zeek 'answers')
    if isinstance(event_val, list):
        return any(
            _match_single(ev, str(sv), modifiers)
            for ev in event_val
            for sv in values
        )

    # Standard: any sigma value matches
    return any(_match_single(event_val, str(v), modifiers) for v in values)


# ---------------------------------------------------------------------------
# Block-level matching
# ---------------------------------------------------------------------------

def _match_dict(block_dict: dict, event: dict) -> bool:
    """AND of all field conditions in a single dict block."""
    return all(_match_field(k, v, event) for k, v in block_dict.items())


def _match_block(block, event: dict) -> bool:
    """Evaluate a named detection block (dict → AND; list of dicts → OR)."""
    if isinstance(block, list):
        return any(_match_dict(item, event) for item in block)
    if isinstance(block, dict):
        return _match_dict(block, event)
    return False


# ---------------------------------------------------------------------------
# Condition tree evaluation
# ---------------------------------------------------------------------------

def _eval(node: _Node, blocks: dict, event: dict) -> bool:
    if isinstance(node, _Name):
        if node.name not in blocks:
            raise ValueError(f"condition references unknown block '{node.name}'")
        return _match_block(blocks[node.name], event)
    if isinstance(node, _Not):
        return not _eval(node.operand, blocks, event)
    if isinstance(node, _And):
        return _eval(node.left, blocks, event) and _eval(node.right, blocks, event)
    if isinstance(node, _Or):
        return _eval(node.left, blocks, event) or _eval(node.right, blocks, event)
    if isinstance(node, _CountOf):
        import fnmatch
        pattern = node.pattern if node.pattern != "them" else "*"
        matched_names = [n for n in blocks if fnmatch.fnmatch(n, pattern)]
        if node.count == "all":
            return all(_match_block(blocks[n], event) for n in matched_names)
        return sum(1 for n in matched_names if _match_block(blocks[n], event)) >= node.count
    raise TypeError(f"unknown node type: {type(node)}")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def match_event(rule_yaml: dict, event: dict) -> bool:
    """Return True if *event* satisfies the rule's detection condition."""
    detection = rule_yaml["detection"]
    condition_str = detection["condition"]
    blocks = {k: v for k, v in detection.items() if k != "condition"}
    return _eval(_parse_condition(condition_str), blocks, event)


def has_unsupported_condition(rule_yaml: dict) -> bool:
    """Return True if the condition uses Sigma aggregation (count|, near, etc.)."""
    condition = rule_yaml.get("detection", {}).get("condition", "")
    return bool(re.search(r"\|\s*(count|min|max|avg|sum|dc)\b|near\b", condition, re.IGNORECASE))
