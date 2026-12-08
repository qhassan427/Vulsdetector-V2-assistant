# Manual Kaggle connection implementation

- Added `VulsDetector: Connect to Running Kaggle Session` using the existing authenticated health adapter and SecretStorage token.
- Validates notebook identity in the adapter plus model/manifest/service version, 4096 context, 1000 output cap, thinking disabled, ready state and Tesla T4 x2. Rejects CPU dummy services.
- Requires workspace trust and rejects Strict Privacy Mode. Does not contact CLI, push source, start a notebook, generate a prompt or adopt lifecycle ownership.
- Selects remote Ollama only after health succeeds, disables automatic startup, and records the session identity in memory. Explain re-probes and rejects changed identities. Reconnect after VS Code reload.
- Save Without Running now offers CPU or GPU inference source, enabling later web launch. Notebook preflight remains enforced; unresolved policy/account prerequisites are not overridden.
- Manual sessions must be stopped in Kaggle. Stop command explains this ownership boundary.
- Focused Kaggle suite passed, including 20 session tests, transport/preflight/acceptance integration, packaging and manual-connection rejection/success tests. TypeScript, ESLint and production bundling passed through prepublish.
- Live GPU connection remains untested because no inference session was launched. The earlier web CPU secret diagnostic is not an inference test.
