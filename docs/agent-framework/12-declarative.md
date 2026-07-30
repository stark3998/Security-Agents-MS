# 12 — Declarative YAML Workflows

## What it is

Declarative workflows let you define multi-agent orchestration in **YAML** — no
Python — using variables, conditionals, loops, and actions like
`InvokeFunctionTool`. The framework loads the YAML and runs it, so non-developers
(detection engineers, SOC leads) can author and review investigation flows.

## When to use it

- A flow that stakeholders want to read and edit without touching Python.
- Config-as-data investigation playbooks checked into git and reviewed like code.
- Simple routing/looping over agents where a full Python graph is overkill.

## When not to

- Complex control flow, custom executors, or tight typing — use the Python
  `WorkflowBuilder` (spoke 04) instead.
- Anything needing rich error handling or dynamic composition.

## Advantages

- Readable, reviewable, low-code; editable by non-developers.
- Versioned playbooks separate from application code.

## Disadvantages

- Less expressive than Python; harder to unit-test.
- Another authoring surface to learn (YAML action schema).

## Example — an investigation playbook

```yaml
# investigation.yaml — routes an alert then reports
name: alert-investigation
inputs:
  alert: string
nodes:
  - id: triage
    agent: TriageAgent
    input: ${alert}
  - id: route
    switch:
      - case: ${triage.severity == "high"}
        goto: correlate
      - default:
        goto: summarize
  - id: correlate
    agent: CorrelationAgent
    input: ${triage.output}
    goto: report
  - id: summarize
    agent: QualityAgent
    input: ${triage.output}
    goto: report
  - id: report
    agent: QualityAgent
    input: ${node.output}
    output: true
```

Loaded and run with the declarative loader:

```python
from agent_framework import WorkflowBuilder  # declarative loader entrypoint
workflow = load_declarative_workflow("investigation.yaml", agents=fleet_agents)
result = await workflow.run({"alert": "Critical privilege escalation"})
```

## How our fleet uses it

The Python graph in spoke 04 ([investigation_graph.py](../../backend/src/workflows/investigation_graph.py))
is the code-first equivalent of the YAML above — the same classify → route →
report shape. Detection engineers who prefer YAML can express playbooks
declaratively and hand them to the same agent fleet; the runnable, tested path in
this repo is the Python graph, with this spoke documenting the declarative option.
