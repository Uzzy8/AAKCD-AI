"""Delivery's Groq option: same verdict checks and caps as Ollama. Groq's reply is simulated."""
import io
import json
import os
import urllib.error
from unittest.mock import patch

from agents.delivery.delivery_agent import DeliveryAgent
from agents.delivery.groq_analysis import GroqAnalysis
from agents.delivery.ollama_analysis import OllamaAnalysis


def groq_reply(finding):
    body = {"choices": [{"finish_reason": "stop",
                         "message": {"content": json.dumps(finding)}}]}
    return io.BytesIO(json.dumps(body).encode())


def make_agent(env):
    with patch.dict(os.environ, env):
        return DeliveryAgent(ai_enabled=True)


def test_provider_setting_picks_groq_or_ollama():
    assert isinstance(make_agent({"DELIVERY_AI_PROVIDER": "groq", "GROQ_API_KEY": "k"}).ai_analysis, GroqAnalysis)
    assert type(make_agent({"DELIVERY_AI_PROVIDER": "ollama"}).ai_analysis) is OllamaAnalysis


def test_groq_finding_is_capped_like_ollama():
    agent = make_agent({"DELIVERY_AI_PROVIDER": "groq", "GROQ_API_KEY": "k"})
    reply = groq_reply({"suspicious": True, "reason": "Urgent payment request with a link.", "category": "phishing"})
    with patch("urllib.request.urlopen", return_value=reply):
        alerts = agent.analyse_event({"subject": "hello", "body": "see attached"})
    ai = [a for a in alerts if a.evidence.get("detector") == "cloud_ai"]
    assert len(ai) == 1
    assert (ai[0].severity, ai[0].confidence) == ("MEDIUM", "low")
    assert ai[0].ai_status == "ok" and "Groq" in ai[0].description


def test_groq_explains_rule_alerts_without_changing_them():
    agent = make_agent({"DELIVERY_AI_PROVIDER": "groq", "GROQ_API_KEY": "k"})
    reply = groq_reply({"suspicious": False, "reason": "Filename alone is not enough.", "category": "none"})
    with patch("urllib.request.urlopen", return_value=reply):
        alerts = agent.analyse_event({"attachment": "invoice.pdf.exe"})
    assert len(alerts) == 1
    assert (alerts[0].severity, alerts[0].confidence) == ("CRITICAL", "high")   # rules decided
    assert alerts[0].ai_status == "ok" and "Filename" in alerts[0].ai_summary


def test_groq_failures_keep_the_rule_alert():
    agent = make_agent({"DELIVERY_AI_PROVIDER": "groq", "GROQ_API_KEY": "bad"})
    error = urllib.error.HTTPError("u", 401, "Unauthorized", {}, io.BytesIO(b""))
    with patch("urllib.request.urlopen", side_effect=error):
        alerts = agent.analyse_event({"attachment": "invoice.pdf.exe"})
    assert len(alerts) == 1 and alerts[0].ai_status == "unavailable"
    assert alerts[0].evidence["ai_error"] == "http_401"


def test_groq_rejects_a_bad_verdict():
    agent = make_agent({"DELIVERY_AI_PROVIDER": "groq", "GROQ_API_KEY": "k"})
    reply = groq_reply({"suspicious": True, "reason": "x", "category": "ransomware"})   # not an allowed category
    with patch("urllib.request.urlopen", return_value=reply):
        alerts = agent.analyse_event({"attachment": "invoice.pdf.exe"})
    assert len(alerts) == 1 and alerts[0].evidence["ai_error"] == "invalid_category"


def test_no_groq_key_means_rules_only():
    with patch.dict(os.environ, {"DELIVERY_AI_PROVIDER": "groq"}, clear=False):
        os.environ.pop("GROQ_API_KEY", None)
        agent = DeliveryAgent(ai_enabled=True)
    with patch("urllib.request.urlopen") as network:
        alerts = agent.analyse_event({"attachment": "invoice.pdf.exe"})
    network.assert_not_called()
    assert len(alerts) == 1 and alerts[0].severity == "CRITICAL"
