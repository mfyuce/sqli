#!/bin/bash
# Gateway latency and throughput measurement script.
# Produces data for tab:latency (Table 9) and tab:throughput (Table 12).
#
# Prerequisites:
#   - K8s cluster with api-gateway deployed (or local docker-compose)
#   - curl, jq, and optionally wrk installed
#   - For K8s: vcluster connect or direct kubectl access
#
# Usage:
#   # Local deployment:
#   bash bench/run_gateway_test.sh --endpoint http://localhost:8080/grafana/api/ds/query \
#                                   --datasource-uid <uid>
#
#   # K8s deployment:
#   bash bench/run_gateway_test.sh --endpoint https://<gateway-host>/grafana/api/ds/query \
#                                   --datasource-uid <datasource-uid> \
#                                   --insecure
#
# The script:
#   1. Sends N sequential SELECT 1 queries and records per-request latency
#   2. Computes median, p95, p99
#   3. Optionally runs wrk for throughput measurement

set -euo pipefail

ENDPOINT=""
DATASOURCE_UID=""
NUM_REQUESTS=200
CONCURRENCY=16
DURATION=30
INSECURE=""
OUTPUT_DIR="bench/data"

usage() {
    echo "Usage: $0 --endpoint <url> --datasource-uid <uid> [options]"
    echo "  --endpoint       Gateway ds/query endpoint URL"
    echo "  --datasource-uid Grafana datasource UID"
    echo "  --num-requests   Number of sequential requests for latency (default: 200)"
    echo "  --concurrency    Concurrent clients for throughput (default: 16)"
    echo "  --duration       Throughput test duration in seconds (default: 30)"
    echo "  --insecure       Skip TLS verification (for self-signed certs)"
    echo "  --output-dir     Output directory (default: bench/data)"
    exit 1
}

while [[ $# -gt 0 ]]; do
    case $1 in
        --endpoint) ENDPOINT="$2"; shift 2;;
        --datasource-uid) DATASOURCE_UID="$2"; shift 2;;
        --num-requests) NUM_REQUESTS="$2"; shift 2;;
        --concurrency) CONCURRENCY="$2"; shift 2;;
        --duration) DURATION="$2"; shift 2;;
        --insecure) INSECURE="-k"; shift;;
        --output-dir) OUTPUT_DIR="$2"; shift 2;;
        *) usage;;
    esac
done

[[ -z "$ENDPOINT" || -z "$DATASOURCE_UID" ]] && usage

BODY=$(cat <<EOFBODY
{
  "queries": [{
    "datasource": {"uid": "$DATASOURCE_UID"},
    "rawSql": "SELECT 1",
    "format": "table"
  }]
}
EOFBODY
)

mkdir -p "$OUTPUT_DIR"
LATENCY_FILE="$OUTPUT_DIR/gateway_latency.csv"

echo "========================================"
echo "Gateway Latency Test ($NUM_REQUESTS sequential requests)"
echo "Endpoint: $ENDPOINT"
echo "========================================"

echo "request_num,latency_ms" > "$LATENCY_FILE"

for i in $(seq 1 $NUM_REQUESTS); do
    # curl -w outputs time_total in seconds
    LATENCY=$(curl -s -o /dev/null -w "%{time_total}" \
        $INSECURE \
        -X POST "$ENDPOINT" \
        -H "Content-Type: application/json" \
        -d "$BODY" 2>/dev/null)
    LATENCY_MS=$(echo "$LATENCY * 1000" | bc)
    echo "$i,$LATENCY_MS" >> "$LATENCY_FILE"
    if (( i % 50 == 0 )); then
        echo "  $i/$NUM_REQUESTS completed (last: ${LATENCY_MS}ms)"
    fi
done

echo ""
echo "Results saved to $LATENCY_FILE"

# Compute statistics
echo ""
echo "Latency Statistics:"
tail -n +2 "$LATENCY_FILE" | cut -d, -f2 | sort -n | awk '
BEGIN { n=0; sum=0 }
{
    a[n++] = $1;
    sum += $1;
}
END {
    printf "  Count:  %d\n", n;
    printf "  Median: %.1f ms\n", a[int(n*0.5)];
    printf "  P95:    %.1f ms\n", a[int(n*0.95)];
    printf "  P99:    %.1f ms\n", a[int(n*0.99)];
    printf "  Mean:   %.1f ms\n", sum/n;
    printf "  Min:    %.1f ms\n", a[0];
    printf "  Max:    %.1f ms\n", a[n-1];
}'

# Throughput test (if wrk is available)
if command -v wrk &>/dev/null; then
    echo ""
    echo "========================================"
    echo "Gateway Throughput Test ($CONCURRENCY clients, ${DURATION}s)"
    echo "========================================"

    # wrk needs a lua script for POST
    WRK_SCRIPT=$(mktemp /tmp/wrk_post_XXXXXX.lua)
    cat > "$WRK_SCRIPT" <<EOFLUA
wrk.method = "POST"
wrk.headers["Content-Type"] = "application/json"
wrk.body = [[$BODY]]
EOFLUA

    wrk -t4 -c"$CONCURRENCY" -d"${DURATION}s" -s "$WRK_SCRIPT" "$ENDPOINT" \
        | tee "$OUTPUT_DIR/gateway_throughput.txt"

    rm -f "$WRK_SCRIPT"
else
    echo ""
    echo "wrk not installed; skipping throughput test."
    echo "Install with: apt install wrk"
    echo ""
    echo "Alternative: use curl loop for approximate throughput:"
    echo "  time for i in \$(seq 1 1000); do curl -s -o /dev/null $INSECURE -X POST '$ENDPOINT' -H 'Content-Type: application/json' -d '\$BODY'; done"
fi

echo ""
echo "Done. Use the CSV data for tab:latency in the paper."
