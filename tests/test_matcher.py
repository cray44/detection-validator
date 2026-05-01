"""Unit tests for the Sigma condition evaluator."""

import pytest
from detection_validator.matcher import match_event, _parse_condition, _Name, _And, _Not


# ---------------------------------------------------------------------------
# Condition parser
# ---------------------------------------------------------------------------

def test_parse_simple():
    node = _parse_condition("selection")
    assert isinstance(node, _Name)
    assert node.name == "selection"


def test_parse_and_not():
    node = _parse_condition("selection and not filter")
    assert isinstance(node, _And)
    assert isinstance(node.left, _Name)
    assert isinstance(node.right, _Not)


def test_parse_multi_and_not():
    node = _parse_condition("sel_a and sel_b and not filter")
    assert isinstance(node, _And)


# ---------------------------------------------------------------------------
# Field equality and OR list
# ---------------------------------------------------------------------------

def test_equality_match():
    rule = {"detection": {"sel": {"status": "active"}, "condition": "sel"}}
    assert match_event(rule, {"status": "active"}) is True
    assert match_event(rule, {"status": "inactive"}) is False


def test_equality_case_insensitive():
    rule = {"detection": {"sel": {"status": "Active"}, "condition": "sel"}}
    assert match_event(rule, {"status": "active"}) is True


def test_or_list():
    rule = {"detection": {"sel": {"proto": ["tcp", "udp"]}, "condition": "sel"}}
    assert match_event(rule, {"proto": "tcp"}) is True
    assert match_event(rule, {"proto": "udp"}) is True
    assert match_event(rule, {"proto": "icmp"}) is False


# ---------------------------------------------------------------------------
# Modifiers
# ---------------------------------------------------------------------------

def test_endswith_single():
    rule = {"detection": {"f": {"query|endswith": ".local"}, "condition": "f"}}
    assert match_event(rule, {"query": "test.local"}) is True
    assert match_event(rule, {"query": "test.com"}) is False


def test_endswith_list():
    rule = {"detection": {"f": {"query|endswith": [".internal.corp", ".local"]}, "condition": "f"}}
    assert match_event(rule, {"query": "server.internal.corp"}) is True
    assert match_event(rule, {"query": "server.local"}) is True
    assert match_event(rule, {"query": "evil.com"}) is False


def test_startswith():
    rule = {"detection": {"sel": {"path|startswith": "\\windows\\"}, "condition": "sel"}}
    assert match_event(rule, {"path": "\\windows\\system32\\lsass.exe"}) is True
    assert match_event(rule, {"path": "\\temp\\evil.exe"}) is False


def test_contains():
    rule = {"detection": {"sel": {"GrantedAccess|contains": ["0x1010", "0x1038"]}, "condition": "sel"}}
    assert match_event(rule, {"GrantedAccess": "0x1010"}) is True
    assert match_event(rule, {"GrantedAccess": "0x1038"}) is True
    assert match_event(rule, {"GrantedAccess": "0x0004"}) is False


def test_contains_all():
    rule = {"detection": {"sel": {"cmdline|contains|all": ["powershell", "bypass"]}, "condition": "sel"}}
    assert match_event(rule, {"cmdline": "powershell -bypass -enc abc"}) is True
    assert match_event(rule, {"cmdline": "powershell -exec unrestricted"}) is False


def test_cidr():
    rule = {
        "detection": {
            "filter": {"id.resp_h|cidr": ["10.0.0.0/8", "192.168.0.0/16"]},
            "condition": "filter",
        }
    }
    assert match_event(rule, {"id.resp_h": "10.5.5.5"}) is True
    assert match_event(rule, {"id.resp_h": "192.168.1.1"}) is True
    assert match_event(rule, {"id.resp_h": "8.8.8.8"}) is False


def test_fieldref():
    rule = {
        "detection": {
            "filter": {"id.orig_h|fieldref": "id.resp_h"},
            "condition": "filter",
        }
    }
    # Same IP → filter matches
    assert match_event(rule, {"id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.1"}) is True
    # Different IPs → filter does not match
    assert match_event(rule, {"id.orig_h": "10.0.0.1", "id.resp_h": "10.0.0.2"}) is False


def test_wildcard_star_means_field_exists():
    rule = {"detection": {"sel": {"subject": "*"}, "condition": "sel"}}
    assert match_event(rule, {"subject": "CN=evil.com"}) is True
    assert match_event(rule, {"subject": ""}) is False
    assert match_event(rule, {}) is False


# ---------------------------------------------------------------------------
# Nested field (dot notation)
# ---------------------------------------------------------------------------

def test_nested_field_equality():
    rule = {"detection": {"sel": {"DeviceDetail.isCompliant": "True"}, "condition": "sel"}}
    assert match_event(rule, {"DeviceDetail": {"isCompliant": "True"}}) is True
    assert match_event(rule, {"DeviceDetail": {"isCompliant": "False"}}) is False
    assert match_event(rule, {"DeviceDetail": {}}) is False


def test_nested_field_contains():
    rule = {"detection": {"sel": {"requestParameters.policyArn|contains": "AdministratorAccess"}, "condition": "sel"}}
    event = {"requestParameters": {"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}}
    assert match_event(rule, event) is True


# ---------------------------------------------------------------------------
# Boolean conditions
# ---------------------------------------------------------------------------

def test_and_not():
    rule = {
        "detection": {
            "sel": {"qtype_name": ["TXT", "NULL"]},
            "filter": {"query|endswith": ".local"},
            "condition": "sel and not filter",
        }
    }
    assert match_event(rule, {"qtype_name": "TXT", "query": "evil.com"}) is True
    assert match_event(rule, {"qtype_name": "TXT", "query": "test.local"}) is False
    assert match_event(rule, {"qtype_name": "A", "query": "evil.com"}) is False


def test_multi_selection_and_not():
    rule = {
        "detection": {
            "sel_target": {"TargetImage|endswith": "\\lsass.exe"},
            "sel_rights": {"GrantedAccess|contains": ["0x1010", "0x1038"]},
            "filter": {"SourceImage|contains": "\\MsMpEng.exe"},
            "condition": "sel_target and sel_rights and not filter",
        }
    }
    good = {"TargetImage": "C:\\windows\\lsass.exe", "GrantedAccess": "0x1010", "SourceImage": "C:\\evil.exe"}
    assert match_event(rule, good) is True

    av_hit = {**good, "SourceImage": "C:\\ProgramData\\MsMpEng.exe"}
    assert match_event(rule, av_hit) is False

    no_rights = {**good, "GrantedAccess": "0x0001"}
    assert match_event(rule, no_rights) is False


def test_multiple_not_filters():
    rule = {
        "detection": {
            "sel": {"proto": ["tcp", "udp"]},
            "f1": {"id.resp_h|cidr": "10.0.0.0/8"},
            "f2": {"orig_bytes": "0"},
            "f3": {"id.resp_p": "123"},
            "condition": "sel and not f1 and not f2 and not f3",
        }
    }
    beacon = {"proto": "tcp", "id.resp_h": "8.8.8.8", "orig_bytes": "512", "id.resp_p": "443"}
    assert match_event(rule, beacon) is True

    internal = {**beacon, "id.resp_h": "10.5.5.5"}
    assert match_event(rule, internal) is False

    ntp = {**beacon, "id.resp_p": "123", "proto": "udp"}
    assert match_event(rule, ntp) is False


# ---------------------------------------------------------------------------
# Rule-level integration (detection blocks from real rules, simplified)
# ---------------------------------------------------------------------------

def test_dns_tunneling_rule():
    rule = {
        "detection": {
            "selection": {"qtype_name": ["TXT", "NULL", "CNAME"]},
            "filter_internal": {"query|endswith": [".internal.corp", ".local"]},
            "condition": "selection and not filter_internal",
        }
    }
    assert match_event(rule, {"qtype_name": "TXT", "query": "encoded.attacker.com"}) is True
    assert match_event(rule, {"qtype_name": "NULL", "query": "data.c2.io"}) is True
    assert match_event(rule, {"qtype_name": "TXT", "query": "spf.internal.corp"}) is False
    assert match_event(rule, {"qtype_name": "A", "query": "evil.com"}) is False


def test_kerberoasting_rule():
    rule = {
        "detection": {
            "selection": {"EventID": "4769", "TicketEncryptionType": "0x17", "Status": "0x0"},
            "filter_machine": {"ServiceName|endswith": "$"},
            "filter_krbtgt": {"ServiceName": "krbtgt"},
            "filter_local": {"IpAddress": ["::1", "127.0.0.1"]},
            "condition": "selection and not filter_machine and not filter_krbtgt and not filter_local",
        }
    }
    malicious = {"EventID": "4769", "TicketEncryptionType": "0x17", "Status": "0x0",
                 "ServiceName": "MSSQLSvc/db.corp.local", "IpAddress": "10.10.1.5"}
    assert match_event(rule, malicious) is True

    machine = {**malicious, "ServiceName": "DESKTOP-ABC$"}
    assert match_event(rule, machine) is False

    local = {**malicious, "IpAddress": "::1"}
    assert match_event(rule, local) is False


def test_aws_iam_rule():
    rule = {
        "detection": {
            "selection_attach": {"eventName": ["AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy",
                                               "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy"]},
            "selection_broad": {"requestParameters.policyArn|contains": ["AdministratorAccess", "PowerUserAccess"]},
            "condition": "selection_attach and selection_broad",
        }
    }
    malicious = {"eventName": "AttachRolePolicy",
                 "requestParameters": {"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}}
    assert match_event(rule, malicious) is True

    benign = {"eventName": "AttachRolePolicy",
              "requestParameters": {"policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}}
    assert match_event(rule, benign) is False
