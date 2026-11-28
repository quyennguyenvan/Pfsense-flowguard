#!/usr/bin/env bash
# Developer shortcut: run only some PHP suites, e.g. scripts/dev/pkg_test_only.sh firewall storage
# (No lint / plist checks: use scripts/pkg_test.sh for the full run.)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
exec docker run --rm --network none -v "$ROOT":/w:ro -e REPO=/w -e FG_ONLY="$*" "${PHP_IMAGE:-php:8.3-cli}" sh /w/tests/php/run.sh
