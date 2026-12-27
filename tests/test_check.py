import copy

import pytest
import yaml

from bountyflow.scope import RuleSet, Scope
from bountyflow.stages.check import Verdict, chunk_templates, paths_in_scope, vet_template

SAFE = {
    "id": "x", "info": {"severity": "low", "tags": "misconfig"},
    "http": [{"method": "GET", "path": ["{{BaseURL}}/.git/config"], "matchers": []}],
}
ALL = {"info", "low", "medium"}


def variant(**request):
    doc = copy.deepcopy(SAFE)
    doc["http"][0].update(request)
    return doc


def test_plain_get_and_tls_are_safe():
    assert vet_template(SAFE, ALL).paths == ("{{BaseURL}}/.git/config",)
    assert vet_template({"id": "t", "info": {"severity": "info"}, "ssl": [{"address": "{{Host}}:{{Port}}"}]}, ALL).safe


@pytest.mark.parametrize("doc", [
    variant(method="POST"), variant(method="DELETE"), variant(body="a=1"), variant(payloads={"p": ["a"]}),
    variant(raw=["GET / HTTP/1.1"]), variant(fuzzing=[{}]), variant(attack="clusterbomb"), variant(race=True),
    variant(path=["{{BaseURL}}/?q=<script>"]), variant(path=["{{BaseURL}}/../../etc/passwd"]),
    variant(path=["{{BaseURL}}/?id=1%27"]), variant(path=["{{BaseURL}}/?u=https://evil.test"]),
    variant(path=["{{BaseURL}}/{{md5(1)}}"]), variant(path=["https://evil.test/"]),
    variant(path=["{{BaseURL}}.evil.test/"]), variant(path=["{{BaseURL}}@evil.test/"]),
    variant(path=["{{BaseURL}}/user/delete"]), variant(path=["{{BaseURL}}/?u={{interactsh-url}}"]),
    variant(headers={"Authorization": "Basic YWRtaW4="}), variant(headers={"X": "${jndi:ldap}"}),
    variant(headers={"Host": "evil.test"}), variant(path=[]), variant(some_future_option=1),
    {**SAFE, "flow": "http(1)"}, {**SAFE, "code": []}, {**SAFE, "self-contained": True}, {**SAFE, "javascript": []},
    {**SAFE, "info": {"severity": "high"}}, {**SAFE, "info": {"severity": "critical"}}, {**SAFE, "info": {}},
    {**SAFE, "info": {"severity": "low", "tags": "sqli,cve"}}, {**SAFE, "info": {"severity": "low", "tags": ["dos"]}},
    {"id": "n", "info": {"severity": "low"}, "network": []}, {"id": "n", "info": {"severity": "low"}}, None, [], "x",
])
def test_anything_else_is_refused(doc):
    assert not vet_template(doc, ALL).safe


def test_templates_that_hit_excluded_paths_are_dropped():
    scope = Scope(RuleSet.build(domains=["a.example.com"]), RuleSet.build(regex=["/admin"]))
    assert not paths_in_scope(scope, ("{{BaseURL}}/ok", "{{BaseURL}}/admin/"), "https://a.example.com")
    assert paths_in_scope(scope, ("{{BaseURL}}/ok",), "https://a.example.com")


def test_chunks_respect_the_request_budget():
    templates = {str(i): Verdict(True, "ok", ("p",) * 4) for i in range(10)}
    chunks = chunk_templates(templates, 10)
    assert [len(c) for c in chunks] == [2] * 5 and sum(chunks, []) == list(templates)


def test_yaml_with_python_tags_is_not_executed(tmp_path):
    with pytest.raises(yaml.YAMLError):
        yaml.safe_load("!!python/object/apply:os.system ['true']")
