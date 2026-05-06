#!/usr/bin/env bash
# smoke-solver-chat.sh
#
# WebSocket watcher for the chat-mode solver path. Connects to the
# zoidberg WebUI's /ws and tallies the four event types emitted by the
# solver translator (internal/channel/solverrunner.go):
#
#   tool_started   — solver invoked a tool (Bash/skill/fieldkit-mcp)
#   cost_update    — Claude Code reported running token totals
#   findings_new   — JSONL tailer saw a new finding written
#   session_done   — solver exited cleanly
#
# The translator contract is exercised live; if all four types appear,
# the chat → solver → WebUI bridge is wired correctly end-to-end.
#
# Usage (in two terminals):
#
#   1. Start zoidberg in agent mode with the WebUI listening:
#
#        ./bin/zoidberg --agent --channel discord --webui :8080
#
#      (or any Channel; the Channel only matters for the input side.)
#
#   2. Run this script. It exits 0 if all four event types appear
#      within the timeout window, non-zero otherwise.
#
#        scripts/smoke-solver-chat.sh
#
#   3. From the chat channel (Discord, etc.), send a scan request:
#
#        @zoidberg scan cbhzdev.com for low-hanging fruit
#
#      …and watch this script's stdout count events. Use cbord.com or
#      cbhzdev.com per CLAUDE.md — never example.com.
#
# Requirements: websocat (brew install websocat) + jq.

set -u

WS_URL="${WS_URL:-ws://127.0.0.1:8080/ws}"
TIMEOUT="${TIMEOUT:-300}" # seconds
EXPECTED_TYPES=(tool_started cost_update findings_new session_done)

command -v websocat >/dev/null || { echo "FAIL: websocat not on PATH (brew install websocat)" >&2; exit 2; }
command -v jq >/dev/null       || { echo "FAIL: jq not on PATH (brew install jq)" >&2; exit 2; }

declare -A seen
for t in "${EXPECTED_TYPES[@]}"; do seen[$t]=0; done

echo "[smoke] Connecting to $WS_URL (timeout ${TIMEOUT}s)"
echo "[smoke] Trigger a chat scan from your channel now, e.g.:"
echo "[smoke]   @zoidberg scan cbhzdev.com"
echo

# Read events line-by-line, stamp the type counter, exit when all four
# expected types have been seen at least once.
deadline=$(( $(date +%s) + TIMEOUT ))
while [ "$(date +%s)" -lt "$deadline" ]; do
    if ! line=$(websocat --no-close --exit-on-eof "$WS_URL" 2>/dev/null | timeout 1 cat); then
        sleep 0.5; continue
    fi
    [ -z "$line" ] && continue

    typ=$(echo "$line" | jq -r '.type // empty' 2>/dev/null)
    [ -z "$typ" ] && continue

    if [ -n "${seen[$typ]:-}" ]; then
        seen[$typ]=$(( ${seen[$typ]} + 1 ))
        printf "[smoke] %-15s count=%d\n" "$typ" "${seen[$typ]}"
    fi

    # All four types observed? Pass.
    all_seen=1
    for t in "${EXPECTED_TYPES[@]}"; do
        [ "${seen[$t]}" -eq 0 ] && all_seen=0
    done
    if [ "$all_seen" -eq 1 ]; then
        echo
        echo "[smoke] PASS — all four event types observed:"
        for t in "${EXPECTED_TYPES[@]}"; do
            printf "[smoke]   %-15s %d\n" "$t" "${seen[$t]}"
        done
        exit 0
    fi
done

echo
echo "[smoke] FAIL — timeout after ${TIMEOUT}s, missing event types:" >&2
for t in "${EXPECTED_TYPES[@]}"; do
    [ "${seen[$t]}" -eq 0 ] && echo "[smoke]   - $t" >&2
done
exit 1
