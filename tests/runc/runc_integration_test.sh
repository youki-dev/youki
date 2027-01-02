#!/bin/bash
set -euo pipefail

RUNTIME=${1:-./youki}
ROOT=$(git rev-parse --show-toplevel)
RUNC_DIR="${ROOT}/tests/runc/src/github.com/opencontainers/runc"
PATTERN_FILE="${ROOT}/${2:-tests/runc/runc_test_pattern}"
TEST_TIMEOUT=${RUNC_TEST_TIMEOUT:-60s}
# Optional directory for the results, which runc_test_report.sh reads.
RESULTS_DIR=${RUNC_TEST_RESULTS:-}

# Start the results before anything can fail, so that none are left over from an
# earlier run. Make the path absolute: the script changes directory below.
if [[ -n $RESULTS_DIR ]]; then
  mkdir -p -- "$RESULTS_DIR"
  RESULTS_DIR=$(realpath -- "$RESULTS_DIR")
  : >"$RESULTS_DIR/results.tsv"
  cp -- "$PATTERN_FILE" "$RESULTS_DIR/pattern"
  # Run from the copy, so that the results always fit it.
  PATTERN_FILE=$RESULTS_DIR/pattern
fi

# record <pass|fail|self-skip> <entry>
record() {
  [[ -z $RESULTS_DIR ]] || printf '%s\t%s\n' "$1" "${2%% # *}" >>"$RESULTS_DIR/results.tsv"
}

# The value is passed through script's shell command, so accept durations only.
if [[ ! $TEST_TIMEOUT =~ ^[0-9]+([.][0-9]+)?[smhd]?$ ]] ||
  [[ ! $TEST_TIMEOUT =~ [1-9] ]]; then
  echo "error: RUNC_TEST_TIMEOUT must be a positive timeout duration" >&2
  exit 1
fi

if [[ ! -f "$RUNC_DIR/Makefile" ]]; then
  echo "error: Makefile not found under: $RUNC_DIR" >&2
  echo "please run: git submodule update --init --recursive" >&2
  exit 1
fi

if [[ ! -x "$RUNTIME" ]]; then
  echo "$RUNTIME binary not found"
  exit 1
fi
cp "$RUNTIME" "$RUNC_DIR/runc"
chmod +x "$RUNC_DIR/runc"

cd "$RUNC_DIR"

sudo make test-binaries

readarray -t ENTRIES < "$PATTERN_FILE"

log_dir=$(mktemp -d)
log="$log_dir/log"

# script(1) reacts to EOF on its stdin, which CI gives it, by writing a
# character into the PTY. Tests that run a container with a terminal read it
# back as "^@" in the output and fail, with runc too. Keep stdin open instead.
exec {stdin_keeper}< <(exec sleep infinity)
stdin_keeper_pid=$!
trap 'kill "$stdin_keeper_pid" 2>/dev/null || true; rm -rf "$log_dir"' EXIT

failed=0
for entry in "${ENTRIES[@]}"; do
  if [[ $entry =~ ^\[skip\] ]]; then
    echo "skip: $entry"
    continue
  fi

  echo "$entry"
  if [[ ! $entry =~ ^([A-Za-z0-9_.-]+\.bats):\ (.+)$ ]]; then
    echo "FAIL: $entry (expected \"<file>.bats: <test name>\")" >&2
    failed=$((failed + 1))
    record fail "$entry"
    continue
  fi
  file=${BASH_REMATCH[1]}
  # bats -f takes a regular expression, so escape the name.
  filter="^$(sed 's/[][\\.|$(){}?+*^]/\\&/g' <<<"${BASH_REMATCH[2]}")\$"

  # Create the log here: script runs as root and could make it unreadable.
  : >"$log"
  status=0
  # script runs its command in the shell from $SHELL, so pass the file and the
  # filter as variables instead of quoting them into the command.
  # Run timeout inside the PTY so it can terminate bats and its process group,
  # including helpers holding the console socket open. Escalate if TERM hangs.
  sudo -E PATH="$PATH" RUNC_TEST_FILE="tests/integration/$file" RUNC_TEST_FILTER="$filter" \
    script -q -e -c "timeout --kill-after=10s $TEST_TIMEOUT bats -f \"\$RUNC_TEST_FILTER\" -t \"\$RUNC_TEST_FILE\"" "$log" \
    <&"$stdin_keeper" || status=$?

  # Bats before 1.14 exits 0 when the filter matches nothing, so check the plan
  # it prints before the first test.
  plan=$(grep -a -m 1 -oE $'^1\\.\\.[0-9]+\r?$' "$log" | tr -d '\r' || true)
  if [[ $plan != 1..1 ]]; then
    echo "FAIL: $entry (expected exactly one test, bats planned ${plan:-none}, exit status $status)" >&2
    failed=$((failed + 1))
    record fail "$entry"
  elif ((status != 0)); then
    echo "FAIL: $entry (exit status $status)" >&2
    failed=$((failed + 1))
    record fail "$entry"
  elif [[ -n $RESULTS_DIR ]] && grep -a -q -E $'^ok 1 .* # skip( |\r?$)' "$log"; then
    record self-skip "$entry"
  else
    record pass "$entry"
  fi
done

echo "Failed tests: $failed"
if (( failed > 0 )); then
  exit 1
fi
