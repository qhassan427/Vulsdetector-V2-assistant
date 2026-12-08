Version 20 failed during model warm-up after 399.77 seconds. The backend incorrectly limited startup warm-up to the normal 120-second request timeout.

Changed supervisor warm_model to temporarily use the remaining 600-second startup budget and restore the request timeout in finally. Expired startup budgets reject before calling the backend.

Validation: Python suite 45 tests, one skipped; package typecheck, ESLint and production build passed. Packaged Python sources match infrastructure sources. Installed updated extension. VSIX SHA256: 2df60e7050e69d0248d688bb1bf281e32534e9c153cc0a792e1ef9e25fa63f2d.

Saved private notebook Version 21 without running, then launched Version 22 through Kaggle Save & Run All. Version 22 reached the authenticated service: public /health changed from HTTP 404 to HTTP 401 around seven minutes. The supervisor opens ngrok only after warm-up and pinned-model-loaded validation. No authenticated inference request was made by the agent in this run; reconnect through the installed extension to verify the full flow.

Model cache remains disabled and unvalidated for inference startup. This change fixes the startup timeout; it does not establish faster cached startup.
