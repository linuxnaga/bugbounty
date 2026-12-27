from pathlib import Path

import pytest

import bountyflow
from bountyflow.config import ConfigError, load_program, load_settings

ROOT = Path(__file__).resolve().parents[1]


def test_shipped_config_is_valid_and_matches_the_packaged_defaults():
    load_settings(ROOT)
    program = load_program(ROOT, "example_prog")
    assert not program.authorized
    defaults = Path(bountyflow.__file__).parent / "defaults"
    assert (defaults / "settings.yaml").read_text() == (ROOT / "config/settings.yaml").read_text()
    assert (defaults / "example_prog.yaml").read_text() == (ROOT / "config/programs/example_prog.yaml").read_text()


@pytest.mark.parametrize("change", [
    lambda p: p.update(out_of_scop={}), lambda p: p["in_scope"].update(regex=["x"]),
    lambda p: p["in_scope"].update(domains="example.com"), lambda p: p.update(max_rps=0),
    lambda p: p.update(max_rps=True), lambda p: p.update(headers={"X": "a\r\nHost: b"}),
    lambda p: p.update(headers={"Host": "b"}), lambda p: p.update(headers={"X": "${UNSET_VAR_X}"}),
    lambda p: p.update(name="other"), lambda p: p.update(in_scope={}),
    lambda p: p["out_of_scope"].update(regex=["(?!a)"]),
])
def test_bad_program_files_are_rejected(lab, change):
    change(lab.program)
    lab.save()
    with pytest.raises(ConfigError):
        load_program(lab.home, "acme")


@pytest.mark.parametrize("section, values", [
    ("limits", {"max_rps": 9999}), ("limits", {"max_rp": 1}), ("check", {"severities": ["critical"]}),
    ("check", {"template_paths": ["../../etc"]}), ("notify", {"webhook_url": "http://plain.test"}),
    ("probe", {"ports": ["1-65535"]}), ("probe", {"allow_private": "yes"}),
])
def test_bad_settings_are_rejected(lab, section, values):
    lab.settings.setdefault(section, {}).update(values)
    lab.save()
    with pytest.raises(ConfigError):
        load_settings(lab.home)


def test_duplicate_keys_are_rejected(lab):
    lab.save()
    path = lab.home / "config/programs/acme.yaml"
    path.write_text(path.read_text() + "out_of_scope: {}\n")
    with pytest.raises(ConfigError, match="duplicate"):
        load_program(lab.home, "acme")


@pytest.mark.parametrize("name", ["../x", "/etc/x", "A", "", "x.yaml"])
def test_program_names_cannot_leave_the_folder(lab, name):
    with pytest.raises(ConfigError):
        load_program(lab.home, name)


def test_lower_rate_wins(lab):
    lab.program["max_rps"] = 100
    lab.settings["limits"] = {"max_rps": 4}
    lab.save()
    assert load_program(lab.home, "acme").rps(load_settings(lab.home)) == 4
