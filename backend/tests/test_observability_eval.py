"""Tests for Phase 8: observability, detection evaluation, and DevUI helpers."""

from __future__ import annotations

from unittest.mock import MagicMock

from src.agents.devui import fleet_entities
from src.agents.evaluation import FOUNDRY_EVALUATORS, score_detection
from src.agents.observability import configure_observability


def test_configure_observability_is_callable():
    # Enables framework instrumentation; returns a bool and never raises.
    result = configure_observability(enable_sensitive=False)
    assert isinstance(result, bool)


def test_score_detection_perfect():
    s = score_detection({"AITD-1", "AITD-2"}, {"AITD-1", "AITD-2"})
    assert s.precision == 1.0 and s.recall == 1.0 and s.f1 == 1.0


def test_score_detection_partial():
    s = score_detection({"AITD-1", "AITD-2"}, {"AITD-1", "AITD-9"})
    assert s.true_positives == 1
    assert s.false_positives == 1
    assert s.false_negatives == 1
    assert s.precision == 0.5 and s.recall == 0.5


def test_score_detection_empty_produced():
    s = score_detection({"AITD-1"}, set())
    assert s.recall == 0.0 and s.f1 == 0.0


def test_foundry_evaluators_listed():
    assert "TOOL_CALL_ACCURACY" in FOUNDRY_EVALUATORS
    assert "GROUNDEDNESS" in FOUNDRY_EVALUATORS


def test_fleet_entities_collects_built_agents():
    registry = MagicMock()
    registry.get_agent.side_effect = lambda n: f"agent-{n}"
    entities = fleet_entities(registry)
    assert "agent-orchestrator" in entities
    assert len(entities) == 5
