#!/usr/bin/env bash
# Offline tests for the pfSense package (Phase 3): PHP lint, XML checks, unit,
# glue (stubbed pfSense functions) and live TLS/mTLS tests. Runs in a throwaway
# container with NO network. Nothing touches your machine or any firewall.
#
# These tests do NOT prove the package installs on pfSense: that needs a
# staging pfSense (docs/STAGING_PFSENSE.md, TASK-P3-02).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PHP_IMAGE="${PHP_IMAGE:-php:8.3-cli}"
exec docker run --rm --network none -v "$ROOT":/w:ro -e REPO=/w "$PHP_IMAGE" sh /w/tests/php/run.sh
