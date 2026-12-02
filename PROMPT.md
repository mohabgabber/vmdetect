# VMDetect

Maintain this Windows-oriented Go environment diagnostics CLI. cmd/vmdetect/main.go is the entry point. The detection package evaluates local observations, and vmdetect_data.json contains the existing input data. The module targets Go 1.24.

Keep observations traceable and distinguish unavailable checks from negative results. Treat the verdict as a heuristic estimate. Verify compilation on Windows and compare diagnostic output against known environments.
