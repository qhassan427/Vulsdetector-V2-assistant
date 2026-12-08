# Kaggle runtime installation fix

Version 12 failed at runtime_setup after retrieving both secrets, detecting two Tesla T4 GPUs and validating scratch capacity. CPU probes established ngrok installed and the official Ollama URL was reachable, but the zstd executable was absent. System libzstd was available.

Added bounded streaming decompression through system libzstd when the CLI decompressor is unavailable. Archive digest/size verification still precedes decompression; output is capped at 12 GiB and decompression at 90 seconds within the startup deadline. No additional dependency or unpinned installer is used. Supervisor failure metrics now include safe exception class/status and runtime artifact identity without exception strings or credentials.

Tests: 9 local runtime/supervisor tests passed, including invalid/truncated frames, deadlines and large compressed inputs. Kaggle CPU version 17 successfully installed both pinned ngrok and Ollama with the fallback. No model weights or inference tunnel were involved in the CPU probes. GPU model startup remains unverified. The GPU inference source was restored using Save Without Running after the probe.

Evidence: `kaggle-runtime-probe-result-v17/runtime-probe.json`.
