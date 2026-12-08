# Notebook domain startup fix

Observed latest Kaggle run status ERROR; log reported supervisor failure at 0.94s, before service availability. Generated configuration passed an HTTPS origin while supervisor validates a bare hostname. This mismatch deterministically fails before any runtime setup.

Changed notebook configuration injection from endpoint.origin to endpoint.hostname. Added a regression assertion that failed with the prior implementation and passed after correction. Focused Kaggle tests passed. Updated GPU notebook saved as version 11 without running and pulled for verification. Service startup still requires a new web Save & Run All; no live GPU readiness claim is made.
