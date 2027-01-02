#!/bin/bash
# Download into DIR the results of the newest nightly run on main, older than
# this one, that has complete results. Prints one Markdown line naming that run.
#
# Usage: runc_previous_results.sh DIR
#
# Environment: GH_TOKEN for gh, GITHUB_REPOSITORY and GITHUB_RUN_ID.
set -euo pipefail

WORKFLOW=runc_integration_tests.yaml
# The name the workflow uploads the results under.
ARTIFACT=runc-test-results
# How many completed nightly runs to look back.
LIMIT=30

dir=${1:?usage: runc_previous_results.sh DIR}
repo=${GITHUB_REPOSITORY:?}
current=${GITHUB_RUN_ID:?}
report=$(dirname "$0")/runc_test_report.sh

fail() {
  echo "Could not get earlier results: $1."
  exit 1
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Only scheduled runs on main: nothing from a pull request or a fork.
runs=$(gh run list --repo "$repo" --workflow "$WORKFLOW" --branch main --event schedule \
  --status completed --limit "$LIMIT" --json databaseId,headSha,url) || fail "cannot list the runs"
# Run ids grow with time. A rerun keeps its id, so later runs stay out.
older=$(jq -r --argjson current "$current" \
  'sort_by(-.databaseId)[] | select(.databaseId < $current) | "\(.databaseId) \(.headSha) \(.url)"' <<<"$runs")
readarray -t candidates <<<"$older"

for candidate in "${candidates[@]}"; do
  [[ -n $candidate ]] || continue
  read -r id sha url <<<"$candidate"
  found=$(gh api "repos/$repo/actions/runs/$id/artifacts?name=$ARTIFACT" \
    --jq '[.artifacts[] | select(.expired | not)] | length') || fail "cannot list the artifacts of run $id"
  if ((found == 0)); then
    echo "run $id: no results artifact" >&2
    continue
  fi
  gh run download "$id" --repo "$repo" --name "$ARTIFACT" --dir "$tmp/$id" ||
    fail "cannot download the results of run $id"
  if problem=$("$report" --check "$tmp/$id"); then
    mkdir -p "$dir"
    cp "$tmp/$id/pattern" "$tmp/$id/results.tsv" "$dir/"
    echo "Earlier results: [run $id]($url), commit \`$sha\`."
    exit 0
  fi
  echo "run $id: $problem" >&2
done

echo "No nightly run with complete results among the last $LIMIT."
