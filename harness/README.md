# Self-Infer graph for reviewing a VPN switch

[The graph](verified-exit.skill.json) asks one question. Does the evidence establish a different public exit for the same workload? It uses typed input bindings, two independent readings and a final verdict. It runs on supplied evidence and requires a Self-Infer host that supports graph skills v1. The gateway runs independently with Docker Compose.

```mermaid
flowchart LR
    G[Gateway receipt] --> A[Extract gateway observation]
    W[Workload receipt] --> B[Extract workload observation]
    A --> C[Evaluate the switch]
    B --> C
    I[Acceptance rule] --> C
    C --> V[Verdict with evidence]
```

The first two operations each see one receipt. The host checks that they copy its identity and observation exactly. The final operation sees both accepted readings and the rule. It has a higher decision weight because it must reconcile independent evidence. The host checks that the verdict uses one of the declared outcomes and quotes accepted input. The verdict's semantic judgment remains a model result. Actual traffic is governed by the controller and kernel.

The [sample request](review-recorded-run.json) supplies short summaries from the [recorded run](../evidence/live-acceptance.json). An existing Self-Infer installation with the graph skill runner can open it as follows.

```powershell
self-infer-chat -Skill ./harness/review-recorded-run.json -TerminalOnly
```

In the recorded local execution, the graph completed all three operations and returned the expected exit-switch verdict. [Execution summary](../evidence/graph-acceptance.json)

For the same owned staging-site QA workflow, copy the request and replace the two observations with your own redacted evidence. Use the same case ID only when the observations refer to the same switch. Supply one gateway assignment and one independent workload observation. Keep raw IP addresses, tokens, activation URLs and private keys out of the graph.

Self-Infer's project site is planned at **selfinfer.com**, starting on GitHub Pages. The current public reference is the [graph-native agent control plane](https://github.com/danielhamelberg/graph-native-agent-control-plane).
