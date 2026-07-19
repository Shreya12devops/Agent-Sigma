# Agent-Sigma: Universal Detection Framework for Intent-Level Anomalies in Agentic Telemetry

![Agent-Sigma Logo Placeholder](https://via.placeholder.com/800x400?text=Agent-Sigma+Logo)

## Overview

**Agent-Sigma** is an open-source, universal detection framework designed to address the critical 
gap in AI agent security: the lack of robust, intent-level detection capabilities. While existing solutions often focus on pattern-matching for known vulnerabilities like prompt injection, Agent-Sigma provides a novel approach by standardizing **Agentic Telemetry** and enabling the detection of subtle, behavioral anomalies in autonomous systems.

Built on the principle of "observing intent, not just output," Agent-Sigma helps security teams gain unprecedented visibility into the decision-making processes and delegation chains of AI agents. This framework is crucial for identifying sophisticated attacks such as **Provenance Stripping** (where security labels are lost during cross-protocol handoffs) and **Self-Remediation Poisoning** (where an agent is tricked into "fixing" itself into a compromised state).

## Features

*   **Standardized Agentic Telemetry Schema**: Defines a vendor-neutral, YAML-based format for logging agent intents, actions, delegation hops, provenance sources, and tool affinities.
*   **Intent-Level Detection Rules**: A growing library of 100+ behavioral detection rules designed to identify high-level anomalies that bypass traditional signature-based methods.
*   **Cross-Protocol Awareness**: Specifically designed to track and analyze agent behavior across heterogeneous protocols like MCP (Model Context Protocol) and A2A (Agent2Agent).
*   **Integration with AgentHunt**: Seamlessly integrates with the **AgentHunt** open-source IDS for real-time monitoring and alerting of agentic workflows.
*   **Comprehensive Threat Mapping**: Rules are meticulously mapped to industry-standard frameworks, including MITRE ATLAS for AI System Attacks and OWASP Top 10 for Large Language Model Applications (LLM01) and Agentic Systems (ASI01).

## Why Agent-Sigma?

As AI agents gain increasing autonomy and interact across complex trust domains, the "human-review window" is rapidly shrinking. Traditional security tools, designed for human-driven systems, are ill-equipped to understand and defend against the unique attack vectors targeting AI agents. Agent-Sigma fills this critical void by providing:

*   **Early Warning for Advanced Attacks**: Detects subtle shifts in agent behavior that indicate sophisticated attacks, such as the "Fix-to-Fail" scenario where an agent's self-remediation loop is subverted.
*   **Enhanced Transparency**: Brings much-needed visibility into the opaque decision-making processes of autonomous agents.
*   **Actionable Intelligence**: Provides high-fidelity alerts that enable security teams to respond effectively to agent-specific threats.
*   **Community-Driven Defense**: An open-source project that encourages collaboration and continuous improvement of agent security posture.

## Getting Started

### Prerequisites

*   Python 3.8+
*   `pip` package manager
*   (Optional) Integration with an AgentHunt instance for real-time monitoring.

### Installation

```bash
git clone https://github.com/[Your-Username]/agent-sigma.git
cd agent-sigma
pip install -r requirements.txt
```

### Running Agent-Sigma (Example)

To run a basic scan against a sample agent telemetry log:

```bash
python src/agent_sigma.py --rules rules/sample_rules.yaml --log data/sample_telemetry.json
```

### Integrating with AgentHunt

Agent-Sigma can forward detected anomalies to an AgentHunt IDS instance. Configure your `config.yaml` with your AgentHunt API endpoint and API key:

```yaml
agenthunt:
  api_endpoint: "https://api.agenthunt.io/v1/alerts"
  api_key: "your_agenthunt_api_key"
```

## Rule Structure

Agent-Sigma rules are defined in YAML format, similar to Sigma rules, but with extensions for agent-specific telemetry fields. Each rule specifies conditions for detecting anomalous agent behavior.

```yaml
id: AS-2026-0001
title: Unauthorized Tool Delegation Across Trust Domain
status: stable
maturity: production
severity: critical
schema_version: "1.0"

description: >
  Detects instances where an agent delegates a sensitive tool operation
  to another agent in a lower trust domain, bypassing provenance checks.

detection:
  condition: all
  conditions:
    - field: delegation_hop.source_agent_trust_level
      operator: equals
      value: "high"
    - field: delegation_hop.target_agent_trust_level
      operator: equals
      value: "low"
    - field: tool_affinity.sensitive_operation
      operator: equals
      value: true

references:
  - name: "Black Hat Europe 2026 Briefing: The Protocol Handoff Attack"
    url: "https://blackhat.com/eu-26/briefings/protocol-handoff-attack.html"
  - name: "OWASP Agentic Systems Security Top 10 (ASI01)"
    url: "https://owasp.org/www-project-top-10-for-agentic-systems/ASI01"

test_cases:
  true_positives:
    - input: "data/test_cases/tp_unauthorized_delegation.json"
      expected: triggered
  true_negatives:
    - input: "data/test_cases/tn_authorized_delegation.json"
      expected: not_triggered
```

## Contributing

We welcome contributions from the security community! Whether it's new detection rules, improvements to the telemetry schema, or enhancements to the core engine, your input is invaluable. Please refer to our `CONTRIBUTING.md` for guidelines.

## License

Agent-Sigma is released under the MIT License. See `LICENSE` for more details.

## Contact

For questions, feedback, or collaboration, please open an issue on GitHub or contact [Your Name/Email].
