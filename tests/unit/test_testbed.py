"""Test the live-service CLI without contacting a daemon or downloading artifacts."""

import json
import os
import sys
from unittest.mock import Mock
import urllib.error
import urllib.request

import pytest
import yaml

import testbed as live


@pytest.fixture
def services():
    return {
        **{name: {"image": f"{live.PROJECT}-{name}:local"} for name in live.FIRST_PARTY},
        "ollama": {"image": "example/ollama@sha256:" + "a" * 64},
        "dify": {"image": "example/dify@sha256:" + "b" * 64},
    }


def test_reference_profile_ignores_existing_experiment(monkeypatch, tmp_path, services):
    monkeypatch.setattr(live, "RUNTIME", tmp_path)
    monkeypatch.setattr(
        os,
        "environ",
        {
            "COMPOSE_FILE": "untrusted.yml",
            "OA_STACK_TARGET_COMPONENT": "other",
            "OA_LLM_API_KEY": "unused",
            "DIFY_IMAGE": "example:latest",
        },
    )
    monkeypatch.setattr(sys, "path", sys.path.copy())
    live.environment()
    assert (
        not {"COMPOSE_FILE", "OA_STACK_TARGET_COMPONENT", "OA_LLM_API_KEY", "DIFY_IMAGE"}
        & os.environ.keys()
    )
    run_path = live.runpy.run_path

    def load(path):
        script = run_path(path)
        if path.endswith("stackctl"):
            script["configure_runtime"] = lambda: {}
        return script

    monkeypatch.setattr(live.runpy, "run_path", load)
    config = Mock(return_value=json.dumps({"services": services}))
    monkeypatch.setattr(live.subprocess, "check_output", config)
    stack, _, prefix = live.prepare()
    config.assert_called_once_with([*prefix, "config", "--format", "json"])
    assert prefix[-4:] == ["--profile", "llm-app-dify", "--profile", "model-local"]
    assert stack["read_env"](tmp_path / "model.env")["OA_LLM_API_KEY"] == ""
    lock = yaml.safe_load((tmp_path / "reference.yaml").read_text())
    spec = lock["spec"]
    assert spec["target"] is None and spec["fault"] is None
    assert len(spec["components"]) == 27
    assert {row["channel"] for row in spec["components"].values()} == {"referenceFixed"}


@pytest.mark.parametrize(
    "override",
    [
        {"ports": ["1234:1234"]},
        {"network_mode": "host"},
        {"privileged": True},
        {"volumes": [{"source": "/var/run/docker.sock"}]},
        {"image": "example:latest"},
    ],
)
def test_reject_host_access_and_unpinned_images(services, override):
    services["dify"].update(override)
    with pytest.raises(ValueError):
        live.validate_services(services)


def test_only_this_checkout_can_be_inspected(monkeypatch):
    ps = Mock(return_value="dify\t123456abcdef\tUp 1 minute\n")
    monkeypatch.setattr(live.subprocess, "check_output", ps)
    assert live.container("dify") == "123456abcdef"
    assert "label=com.docker.compose.project=" + live.PROJECT in ps.call_args.args[0]
    with pytest.raises(ValueError, match="not running"):
        live.container("other-service")


def test_stats_never_query_all_containers(monkeypatch):
    monkeypatch.setattr(live, "containers", lambda: {})
    stats = Mock(return_value=json.dumps({"ID": "abc", "CPUPerc": "1%", "MemUsage": "3MiB / 8GiB"}))
    monkeypatch.setattr(live.subprocess, "check_output", stats)
    assert live.stats() == {}
    stats.assert_not_called()
    monkeypatch.setattr(live, "containers", lambda: {"dify": ("abc", "Up")})
    assert live.stats() == {"dify": {"cpu": "1%", "memory": "3MiB / 8GiB"}}
    assert stats.call_args.args[0][-1] == "abc"


def test_checks_distinguish_http_errors_from_unreachable_services(monkeypatch, capsys):
    def unavailable(url, timeout):
        if "dify:" in url:
            raise urllib.error.HTTPError(url, 503, "Unavailable", {}, None)
        raise TimeoutError

    monkeypatch.setattr(urllib.request, "urlopen", unavailable)
    exec(live.CHECK, {})
    result = json.loads(capsys.readouterr().out)
    assert result.pop("dify") == 503
    assert len(result) == 5 and set(result.values()) == {None}


def test_unhealthy_services_still_print_json(monkeypatch, capsys):
    monkeypatch.setattr(live, "request", lambda _: '{"dify":null,"ollama":200}')
    with pytest.raises(ValueError, match="not ready"):
        live.health()
    assert json.loads(capsys.readouterr().out) == {"dify": None, "ollama": 200}


def test_optional_mirror_has_no_credentials_or_paths(monkeypatch):
    monkeypatch.delenv("LOGHUB_PYPI_MIRROR", raising=False)
    assert live.build_args() == []
    monkeypatch.setenv("LOGHUB_PYPI_MIRROR", "mirror.example.org")
    assert "UV_DEFAULT_INDEX=https://mirror.example.org/simple" in live.build_args()
    monkeypatch.setenv("LOGHUB_PYPI_MIRROR", "https://user:secret@mirror.invalid")
    with pytest.raises(ValueError, match="hostname"):
        live.build_args()


def test_local_model_receives_the_prompt_over_stdin(monkeypatch):
    monkeypatch.setattr(live, "containers", lambda: {"integration": ("abc", "Up")})
    client = Mock(return_value="OK")
    monkeypatch.setattr(live.subprocess, "check_output", client)
    prompt = "Summarize this synthetic event."
    assert live.request(live.ASK, prompt) == "OK"
    assert client.call_args.kwargs["input"] == prompt
    assert client.call_args.args[0] == ["docker", "exec", "-i", "abc", "python", "-c", live.ASK]


def test_down_is_scoped_and_preserves_volumes(monkeypatch, tmp_path):
    monkeypatch.setattr(live, "RUNTIME", tmp_path)
    monkeypatch.setattr(os, "environ", {})
    monkeypatch.setattr(sys, "argv", ["testbed.py", "down"])
    monkeypatch.setattr(sys, "path", sys.path.copy())
    monkeypatch.chdir(live.ROOT)
    run = Mock()
    monkeypatch.setattr(live.subprocess, "run", run)
    live.main()
    run.assert_not_called()
    (tmp_path / "stack.env").touch()
    monkeypatch.setattr(live, "ensure_yaml", lambda: None)
    live.main()
    command = run.call_args.args[0]
    assert command[command.index("--project-name") + 1] == live.PROJECT
    assert command[-4:] == ["--profile", "*", "down", "--remove-orphans"]
    assert "--volumes" not in command and "-v" not in command
