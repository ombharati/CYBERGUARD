# CYBERGUARD Documentation

Technical documentation and architectural specifications for the CYBERGUARD platform.

## Documentation Index

- [Architecture & Pipeline](./architecture.md) — Layered design, scan lifecycle, detection engine, and `DecisionModel`/`NarrativeModel` boundaries.
- [System Requirements & Specifications](./requirements.md) — Hardware budgets, functional requirements, and offline guarantees.
- [API Reference](./api.md) — REST endpoints, payload schemas, status codes, and example requests.
- [Database & Schema](./database.md) — PostgreSQL table definitions, indexing strategy, and Alembic migrations.
- [Security & Threat Model](./security.md) — Pre-flight SSRF protection, prompt injection defense, and input limits.
- [Deployment & Operations](./deployment.md) — Bluefin Distrobox workflow, Podman Compose orchestration, and operational runbook.
- [Developer Guide](./development.md) — Local environment setup, test suites, and contribution workflow.
