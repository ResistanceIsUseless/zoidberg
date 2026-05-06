#!/usr/bin/env bash
# jsrecon-analyze.sh — wrapper for jsRecon REST API
# Supports two modes:
#   1. URL mode:  jsrecon-analyze.sh --url https://example.com/app.js
#   2. Code mode: jsrecon-analyze.sh --file /path/to/file.js
#   3. Stdin mode: cat file.js | jsrecon-analyze.sh --stdin
#
# Environment:
#   JSRECON_HOST  — jsRecon server (default: http://localhost:37232)
#   JSRECON_API_KEY — optional auth token

set -euo pipefail

JSRECON_HOST="${JSRECON_HOST:-http://localhost:37232}"
ENDPOINT="${JSRECON_HOST}/api/analyze"
HEALTH_ENDPOINT="${JSRECON_HOST}/api/health"

# Pre-flight: verify the jsRecon API server is reachable BEFORE attempting
# analysis. Without this check, a non-running server produced cryptic curl
# errors and (in some run paths) a near-instant exit_code=0/duration=0
# tool-run record, which the agent kept retrying. Fail loudly with an
# actionable message instead.
if ! curl -sS -o /dev/null --max-time 3 --fail "${HEALTH_ENDPOINT}" 2>/dev/null; then
    # /api/health may not exist on older builds — fall back to /api/analyze
    # with a HEAD request to detect connection-level reachability.
    if ! curl -sS -o /dev/null --max-time 3 --connect-timeout 2 -X OPTIONS "${ENDPOINT}" 2>/dev/null; then
        echo "Error: jsRecon API server is not reachable at ${JSRECON_HOST}." >&2
        echo "       Start jsRecon (default port 37232) or set JSRECON_HOST to override." >&2
        echo "       jsrecon is JS-analysis-only; for crawling/JS discovery use webscope or katana." >&2
        exit 2
    fi
fi

# Build auth header if API key is set
AUTH_HEADER=""
if [ -n "${JSRECON_API_KEY:-}" ]; then
    AUTH_HEADER="-H \"Authorization: Bearer ${JSRECON_API_KEY}\""
fi

usage() {
    echo "Usage: jsrecon-analyze.sh [--url URL | --file PATH | --stdin]" >&2
    exit 1
}

MODE=""
TARGET=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --url)
            MODE="url"
            TARGET="$2"
            shift 2
            ;;
        --file)
            MODE="file"
            TARGET="$2"
            shift 2
            ;;
        --stdin)
            MODE="stdin"
            shift
            ;;
        *)
            usage
            ;;
    esac
done

if [ -z "$MODE" ]; then
    # If no flag but stdin has data, default to stdin mode
    if [ ! -t 0 ]; then
        MODE="stdin"
    else
        usage
    fi
fi

case "$MODE" in
    url)
        # URL mode: pass URL to jsRecon for it to fetch and analyze
        PAYLOAD=$(jq -n --arg url "$TARGET" '{"url": $url}')
        ;;
    file)
        if [ ! -f "$TARGET" ]; then
            echo "Error: file not found: $TARGET" >&2
            exit 1
        fi
        CODE=$(cat "$TARGET")
        PAYLOAD=$(jq -n --arg code "$CODE" '{"code": $code}')
        ;;
    stdin)
        CODE=$(cat)
        PAYLOAD=$(jq -n --arg code "$CODE" '{"code": $code}')
        ;;
esac

# POST to jsRecon analyze endpoint
exec curl -s -X POST "$ENDPOINT" \
    -H "Content-Type: application/json" \
    ${AUTH_HEADER:+$AUTH_HEADER} \
    -d "$PAYLOAD" \
    --max-time 60
