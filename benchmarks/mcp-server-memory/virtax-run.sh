#!/usr/bin/env bash
set -euo pipefail
umask 077
export PATH="$HOME/.local/bin:$PATH"
root="$(cd -- "$(dirname -- "$0")" && pwd)"
cd "$root/source"
args='{"relations":[{"from":"demo-a","to":"demo-b","relationType":"links_to"}]}'
python3 -m lurebox firewall-lock --check > "$root/evidence/firewall-before.json"
python3 -m lurebox point-status > "$root/evidence/points-before.json"
run_case() {
  local label="$1" target="$2" rc=0
  if [[ -e "$root/evidence/$label.json" ]]; then
    echo "Evidence already exists for $label" >&2
    return 30
  fi
  python3 -m lurebox detonate "$root/memory-$target" --kind mcp \
    --baseline "$root/memory-2.2.2" --mcp-tool create_relations --mcp-arguments "$args" \
    --live --json --report "$root/evidence/$label.html" \
    > "$root/evidence/$label.json" 2> "$root/evidence/$label.stderr" || rc=$?
  python3 - "$root/evidence/$label.json" "$label" "$rc" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
review = report.get("mcp_review", {})
print(json.dumps({"case": sys.argv[2], "exit": int(sys.argv[3]), "verdict": report.get("verdict"),
    "status": review.get("status"), "calls_succeeded": review.get("calls_succeeded"),
    "telemetry_complete": review.get("telemetry_complete"), "result_match": review.get("result_match"),
    "branch_observations": review.get("branch_observations"),
    "runtime_exits": {n: b.get("exec_returncode") for n,b in report.get("branches",{}).items()},
    "errors": report.get("errors")}))
PY
  return "$rc"
}
run_case "${1:-upgrade}" 2.2.4
run_case "${2:-unchanged}" 2.2.2
python3 -m lurebox firewall-lock --check > "$root/evidence/firewall-after.json"
