import argparse
import json

import pytest

from policyguard import paths


def test_a_provider_config_is_a_file_or_a_shipped_one_by_name(tmp_path):
    own = tmp_path / "mine.json"
    own.write_text(json.dumps({"model": "m"}), encoding="utf-8")
    assert paths.provider_file(own) == own
    shipped = paths.PROVIDERS / "nvidia-nemotron.json"
    for name in ("nvidia-nemotron", "nvidia-nemotron.json", "providers/nvidia-nemotron.json"):
        assert paths.provider_file(name).resolve() == shipped.resolve()
    assert json.loads(shipped.read_text(encoding="utf-8"))["key_env"] == "NVIDIA_API_KEY"


def test_an_unknown_provider_names_the_shipped_ones_on_the_command_line():
    with pytest.raises(ValueError, match="nvidia-nemotron"):
        paths.provider_file("no-such-provider")
    parser = argparse.ArgumentParser(exit_on_error=False)
    parser.add_argument("--config", type=paths.provider_file)
    with pytest.raises(argparse.ArgumentError, match="ships with PolicyGuard"):
        parser.parse_args(["--config", "no-such-provider"])
