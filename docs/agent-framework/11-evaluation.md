# 11 — Evaluation

## What it is

Two complementary layers:

- **Deterministic detection scoring** — compare a run's produced finding rule-IDs
  against a labelled expected set (precision / recall / F1). No model, no cost —
  ideal for CI gating against detection regressions.
- **LLM-graded evaluation** — Foundry Evals evaluators score qualitative
  properties (relevance, groundedness, tool-call accuracy, task adherence,
  response completeness) of the agent's output.

## When to use it

- **Deterministic** — every PR: assert the fleet still catches the labelled
  threats in a fixture corpus and doesn't regress precision/recall.
- **LLM-graded** — periodic quality runs on report clarity, grounding, and
  whether the right tools were called.

## When not to

- Don't rely on LLM-graded scores alone for pass/fail gates — they're noisy and
  costly. Gate on deterministic detection metrics; trend LLM scores.

## Advantages

- Deterministic scoring is fast, free, and reproducible.
- Foundry Evals cover agent-specific dimensions (tool-call accuracy, task adherence)
  beyond generic text quality.

## Disadvantages

- Building a labelled corpus takes effort and upkeep.
- LLM-graded eval needs a judge model and spends tokens.

## How our fleet uses it

[evaluation.py](../../backend/src/agents/evaluation.py):

- `score_detection(expected_ids, produced_ids) -> DetectionScore` (precision,
  recall, F1, TP/FP/FN). Feed it the rule-IDs the fleet emits vs the labelled set.
- `FOUNDRY_EVALUATORS` names the LLM-graded evaluators from
  `agent_framework.foundry.FoundryEvals` (`RELEVANCE`, `GROUNDEDNESS`,
  `TOOL_CALL_ACCURACY`, `TASK_ADHERENCE`, `RESPONSE_COMPLETENESS`).

```python
score = score_detection({"AITD-1", "AITD-2"}, produced_rule_ids)
assert score.recall >= 0.9   # CI gate on detection regressions
```

Coverage: [test_observability_eval.py](../../backend/tests/test_observability_eval.py).
