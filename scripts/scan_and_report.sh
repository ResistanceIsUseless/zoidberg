#!/bin/bash

# scan_and_report.sh - Automated network scanning and reporting with Zoidberg
# Usage: ./scan_and_report.sh <target> [mode] [output_dir]
#
# Example: ./scan_and_report.sh 192.168.0.1/24 pentest ~/reports
#
# This script automates the process of:
# 1. Running a Zoidberg scan on the target
# 2. Generating a comprehensive report
# 3. Presenting a summary of findings

set -e  # Exit on error

# Default values
MODE="pentest"
OUTPUT_DIR="./reports"

# Parse arguments
TARGET="$1"

if [ -z "$TARGET" ]; then
    echo "Error: Target is required"
    echo "Usage: $0 <target> [mode] [output_dir]"
    echo "Example: $0 192.168.0.1/24 pentest ~/reports"
    exit 1
fi

if [ -n "$2" ]; then
    MODE="$2"
fi

if [ -n "$3" ]; then
    OUTPUT_DIR="$3"
fi

# Create output directory if it doesn't exist
mkdir -p "$OUTPUT_DIR"

# Get current datetime for logging
TIMESTAMP=$(date "+%Y-%m-%d_%H-%M-%S")
LOG_FILE="$OUTPUT_DIR/zoidberg_scan_${TIMESTAMP}.log"

echo "=== Zoidberg Automated Scanning and Reporting ==="
echo "Target: $TARGET"
echo "Mode: $MODE"
echo "Output directory: $OUTPUT_DIR"
echo "Log file: $LOG_FILE"
echo "=================================================="

# Start scanning
echo "[+] Starting Zoidberg scan at $(date)"
echo "[+] Running: ./zoidberg --target $TARGET --mode $MODE"
./zoidberg --target "$TARGET" --mode "$MODE" | tee "$LOG_FILE"

# Generate report
echo "[+] Scan complete. Generating report..."
REPORT_PATH=$(./zoidberg report latest "$OUTPUT_DIR" | grep "Report written to" | awk '{print $NF}')

if [ -z "$REPORT_PATH" ]; then
    echo "[-] Error: Could not generate report"
    exit 1
fi

echo "[+] Report generated: $REPORT_PATH"

# Extract summary info from report
echo ""
echo "=== Scan Summary ==="
grep -A 10 "## Summary" "$REPORT_PATH" | tail -n +2
echo "=================="

# Optional: open the report if on macOS
if [[ "$OSTYPE" == "darwin"* ]]; then
    echo "[+] Opening report..."
    open "$REPORT_PATH"
fi

echo "[+] All operations completed successfully!"
echo "[+] Report path: $REPORT_PATH"
echo "[+] Log file: $LOG_FILE"