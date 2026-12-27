"""Unit tests for OpenAIClient retries/compatibility, JSON CacheManager, and Config env expansion."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

from vuln_audit.config import load_config
from vuln_audit.llm.openai_compat import OpenAIClient
from vuln_audit.utils.cache import CacheManager


def test_openai_client_retries_429_and_omits_nonstandard_thinking() -> None:
    resp_429 = MagicMock(status_code=429)
    resp_200 = MagicMock(status_code=200)
    resp_200.raise_for_status.return_value = None
    resp_200.json.return_value = {
        "choices": [{"message": {"content": '{"verdict":"safe"}'}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
    }

    with patch("vuln_audit.llm.openai_compat.requests.post", side_effect=[resp_429, resp_200]) as mock_post, \
         patch("vuln_audit.llm.openai_compat.time.sleep"):
        client = OpenAIClient(api_key="test-key", base_url="https://api.openai.com/v1", model="gpt-4o-mini")
        out = client.generate("hello")
        assert out == '{"verdict":"safe"}'
        assert mock_post.call_count == 2
        sent_payload = mock_post.call_args.kwargs["json"]
        assert "thinking" not in sent_payload
        assert client.get_usage_snapshot()["total_tokens"] == 15


def test_openai_client_thinking_mode_sets_payload_and_token_floor() -> None:
    resp_200 = MagicMock(status_code=200)
    resp_200.raise_for_status.return_value = None
    resp_200.json.return_value = {
        "choices": [{"message": {"content": '{"verdict":"safe"}'}}],
        "usage": {"prompt_tokens": 20, "completion_tokens": 50, "total_tokens": 70},
    }

    with patch("vuln_audit.llm.openai_compat.requests.post", return_value=resp_200) as mock_post:
        client = OpenAIClient(
            api_key="test-key",
            base_url="https://api.deepseek.com",
            model="deepseek-flash",
            thinking="enabled",
        )
        client.generate("hello", max_tokens=512)
        sent_payload = mock_post.call_args.kwargs["json"]
        assert sent_payload["thinking"] == {"type": "enabled"}
        assert sent_payload["max_tokens"] >= 4096


def test_openai_client_fast_fails_on_401() -> None:
    resp_401 = MagicMock(status_code=401)
    http_err = requests.HTTPError("Unauthorized", response=resp_401)
    resp_401.raise_for_status.side_effect = http_err

    with patch("vuln_audit.llm.openai_compat.requests.post", return_value=resp_401) as mock_post:
        client = OpenAIClient(api_key="bad-key", max_retries=3)
        with pytest.raises(requests.HTTPError):
            client.generate("hello")
        assert mock_post.call_count == 1


def test_json_cache_roundtrip_and_full_key_isolation(tmp_path: Path) -> None:
    cache = CacheManager(cache_dir=tmp_path, enabled=True, ttl_hours=1)
    cache.set("key_a", {"final_verdict": "vuln", "score": 0.9})
    cache.set("key_b", {"final_verdict": "safe", "score": 0.2})
    assert cache.get("key_a")["final_verdict"] == "vuln"
    assert cache.get("key_b")["final_verdict"] == "safe"
    # Ensure files are JSON (never pickle)
    files = list(tmp_path.glob("*.json"))
    assert len(files) == 2
    assert list(tmp_path.glob("*.pkl")) == []
    assert cache.clear() == 2


def test_config_env_var_expansion_and_overrides(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("TEST_CUSTOM_KEY", "expanded-secret-value")
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        'llm:\n  provider: "openai"\n  api_key: "${TEST_CUSTOM_KEY}"\n  model: "deepseek-chat"\n',
        encoding="utf-8",
    )
    cfg = load_config(config_path=cfg_file, overrides={"llm": {"model": "gpt-4o"}})
    assert cfg.llm.api_key == "expanded-secret-value"
    assert cfg.llm.model == "gpt-4o"
