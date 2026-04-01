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
