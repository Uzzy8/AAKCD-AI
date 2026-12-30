import os
from unittest.mock import patch

from shared.env import load_env


def test_reads_values_and_never_overrides(tmp_path):
    env = tmp_path / ".env"
    env.write_text('# comment\nGEMINI_API_KEY="from-file"\nexport GROQ_API_KEY=groq\n\nBROKEN LINE\n')
    with patch.dict(os.environ, {"GEMINI_API_KEY": "from-terminal"}, clear=False):
        os.environ.pop("GROQ_API_KEY", None)
        assert load_env(env) is True
        assert os.environ["GEMINI_API_KEY"] == "from-terminal"   # terminal wins
        assert os.environ["GROQ_API_KEY"] == "groq"              # quotes/export handled
        os.environ.pop("GROQ_API_KEY")


def test_missing_file_is_fine(tmp_path):
    assert load_env(tmp_path / "nope.env") is False


def test_agent_key_falls_back_to_shared_key():
    from shared.env import gemini_key
    with patch.dict(os.environ, {"GEMINI_API_KEY": "shared", "C2_GEMINI_API_KEY": "c2-own",
                                 "EXPLOITATION_GEMINI_API_KEY": ""}):
        assert gemini_key("c2") == "c2-own"
        assert gemini_key("exploitation") == "shared"   # blank own key -> shared
        assert gemini_key("recon") == "shared"
