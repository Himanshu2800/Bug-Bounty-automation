import json

from bug_bounty.cli import main as cli_main
from bug_bounty.scope import Policy
from bug_bounty.scope_import import parse_scope_text, to_policy_yaml


def test_hackerone_export():
    doc = {"structured_scopes": [
        {"asset_identifier": "*.example.com", "asset_type": "WILDCARD", "eligible_for_submission": True},
        {"asset_identifier": "api.example.com", "asset_type": "URL", "eligible_for_submission": True},
        {"asset_identifier": "admin.example.com", "asset_type": "URL", "eligible_for_submission": False},
        {"asset_identifier": "Example iOS App", "asset_type": "GOOGLE_PLAY_APP_ID", "eligible_for_submission": True},
    ]}
    r = parse_scope_text(json.dumps(doc), program="Example")
    assert set(r.in_scope) == {"*.example.com", "api.example.com"}
    assert r.out_of_scope == ["admin.example.com"]
    assert "GOOGLE_PLAY_APP_ID" in r.ignored_types
    yaml_text = to_policy_yaml(r)
    assert Policy.from_dict(__import__("yaml").safe_load(yaml_text)).program == "Example"


def test_intigriti_export():
    doc = {"domains": [{"endpoint": "https://app.example.com", "tier": "Tier 1"},
                       {"endpoint": "https://old.example.com", "tier": "Out of scope"},
                       {"endpoint": "com.example.android", "tier": "mobile"}]}
    r = parse_scope_text(json.dumps(doc))
    assert r.in_scope == ["https://app.example.com"] and r.out_of_scope == ["https://old.example.com"]
    assert "mobile" in r.ignored_types


def test_bugcrowd_json():
    doc = [{"target": "*.example.com", "type": "Website", "in_scope": True},
          {"target": "legacy.example.com", "type": "Website", "in_scope": False},
          {"target": "Example Android app", "type": "Android Application", "in_scope": True}]
    r = parse_scope_text(json.dumps(doc))
    assert r.in_scope == ["*.example.com"] and r.out_of_scope == ["legacy.example.com"]


def test_csv_export():
    csv_text = "Target,Type,In Scope\n*.example.com,domain,Yes\napi.example.com,domain,Yes\nadmin.example.com,domain,No\n"
    r = parse_scope_text(csv_text)
    assert set(r.in_scope) == {"*.example.com", "api.example.com"} and r.out_of_scope == ["admin.example.com"]


def test_markdown_table_and_headings():
    md = """
# Scope

## In scope
| Asset | Type |
|---|---|
| *.example.com | domain |
| api.example.com | domain |

## Out of scope
- admin.example.com
- 203.0.113.0/24
"""
    r = parse_scope_text(md)
    assert set(r.in_scope) == {"*.example.com", "api.example.com"}
    assert set(r.out_of_scope) == {"admin.example.com", "203.0.113.0/24"}


def test_plain_bullet_list_no_headings_defaults_in_scope():
    r = parse_scope_text("- example.com\n- *.example.com\n- https://api.example.com/v1\n")
    assert set(r.in_scope) == {"example.com", "*.example.com", "https://api.example.com/v1"}
    assert r.out_of_scope == []


def test_invalid_rules_are_skipped_not_crashed_on():
    r = parse_scope_text("- example.com\n- *.*.com\n- not a url at all\n- *\n")
    assert r.in_scope == ["example.com"]
    assert "*.*.com" not in r.in_scope and "*.*.com" not in r.out_of_scope      # never silently admitted either way

    r2 = parse_scope_text("| asset | notes |\n|---|---|\n| *.example.com | ok |\n| *.com | too broad |\n")
    assert r2.in_scope == ["*.example.com"] and "*.com" not in r2.in_scope        # never admitted, skipped or silent


def test_duplicates_and_conflicts_resolved():
    r = parse_scope_text("- example.com\n- example.com\n\n## Out of scope\n- example.com\n")
    assert r.in_scope == [] and r.out_of_scope == ["example.com"]        # an explicit OOS mention wins


def test_result_always_loads_as_valid_policy():
    r = parse_scope_text("- *.example.com\n\n## Excluded\n- admin.example.com\n")
    text = to_policy_yaml(r)
    pol = Policy.from_dict(__import__("yaml").safe_load(text))
    assert pol.in_scope and pol.out_of_scope


def test_cli_import_scope(tmp_path, capsys):
    src = tmp_path / "scope.md"
    src.write_text("- *.example.com\n\n## Out of scope\n- admin.example.com\n")
    out = tmp_path / "p.yaml"
    assert cli_main(["import-scope", str(src), "--out", str(out), "--program", "Acme"]) == 0
    assert "in-scope" in capsys.readouterr().err
    assert cli_main(["scope-check", str(out), "www.example.com", "admin.example.com"]) == 1


def test_cli_import_scope_refuses_overwrite_and_empty_input(tmp_path, capsys):
    out = tmp_path / "p.yaml"
    out.write_text("x")
    src = tmp_path / "s.txt"
    src.write_text("example")
    assert cli_main(["import-scope", str(src), "--out", str(out)]) == 2
    empty = tmp_path / "e.txt"
    empty.write_text("nothing useful here, just prose about a program")
    assert cli_main(["import-scope", str(empty), "--out", str(tmp_path / "q.yaml")]) == 1
