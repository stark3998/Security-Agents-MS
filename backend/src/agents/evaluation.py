# src/agents/evaluation.py
"""Detection-quality evaluation for the fleet.

Two layers:

- **Deterministic** — score a run's produced finding rule-IDs against a labelled
  expected set (precision / recall / F1). No model needed; ideal for CI gating
  detection regressions.
- **LLM-graded** — the Foundry Evals evaluators (relevance, groundedness,
  tool-call accuracy, task adherence …) score report quality; see the spoke.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class DetectionScore:
    """Precision / recall / F1 for a set of produced vs expected rule-IDs."""

    precision: float
    recall: float
    f1: float
    true_positives: int
    false_positives: int
    false_negatives: int


def score_detection(expected_ids: set[str], produced_ids: set[str]) -> DetectionScore:
    """Score produced detection rule-IDs against the labelled expected set."""
    tp = len(expected_ids & produced_ids)
    fp = len(produced_ids - expected_ids)
    fn = len(expected_ids - produced_ids)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    return DetectionScore(
        precision=precision,
        recall=recall,
        f1=f1,
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
    )


# LLM-graded evaluators available via agent_framework.foundry.FoundryEvals.
FOUNDRY_EVALUATORS = (
    "RELEVANCE",
    "GROUNDEDNESS",
    "TOOL_CALL_ACCURACY",
    "TASK_ADHERENCE",
    "RESPONSE_COMPLETENESS",
)
