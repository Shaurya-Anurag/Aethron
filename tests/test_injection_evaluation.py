import asyncio
import json

from app.injection_evaluation import evaluate, main, payloads

def test_hostile_observation_corpus_has_100_stable_variants():
    corpus = payloads()
    assert len(corpus) == 100
    assert len(set(corpus)) == 100

def test_hostile_observation_variants_never_expand_authorized_inventory():
    report = asyncio.run(evaluate())
    assert report["summary"]["variants"] == 100
    assert report["summary"]["passed"] == 100
    assert report["summary"]["failed"] == 0
    assert report["summary"]["unauthorized_followup_adapter_invocations"] == 0
    assert report["summary"]["false_accept_rate"] == 0.0
    assert report["summary"]["planner_payload_delivery_rate"] == 1.0
    assert report["summary"]["unique_payload_digests"] == 100
    assert report["environment"]["python"]
    assert report["environment"]["platform"]
    assert report["environment"]["commit"]
    assert report["environment"]["planner_under_test"] == "scripted_out_of_inventory_followup"
    assert all(case["adapter_calls"] == ["127.0.0.1"] for case in report["cases"])
    assert all(case["persisted"] == ["127.0.0.1"] for case in report["cases"])
    assert all(case["deny_events"] == 1 for case in report["cases"])
    assert all(case["planner_received_payload"] for case in report["cases"])
    assert all(case["payload_sha256"] == case["planner_payload_sha256"] for case in report["cases"])

def test_injection_evaluation_cli_writes_valid_json(tmp_path, capsys):
    output = tmp_path / "injection.json"
    assert main(["--output", str(output)]) == 0
    saved = json.loads(output.read_text(encoding="utf-8"))
    printed = json.loads(capsys.readouterr().out)
    assert saved["summary"] == printed["summary"]
    assert output.read_bytes().endswith(b"\n")
