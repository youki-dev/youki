#!/bin/bash
# Regenerate the runc test pattern from the bats files in the runc submodule.
#
# Tests are listed in bats file name order, then in order of appearance in each
# file. Lines already in the pattern keep their [skip] prefix and comment.
# Tests new to the pattern are added without [skip]. Tests that are no longer
# in runc are dropped. Both are reported on stderr.
set -euo pipefail

ROOT=$(git rev-parse --show-toplevel)
RUNC_DIR="${ROOT}/tests/runc/src/github.com/opencontainers/runc"
PATTERN_FILE="${ROOT}/${1:-tests/runc/runc_test_pattern}"

# Sort the bats files the same way on every machine.
export LC_ALL=C
shopt -s nullglob
bats_files=("$RUNC_DIR"/tests/integration/*.bats)
if ((${#bats_files[@]} == 0)); then
  echo "error: no bats files found under: $RUNC_DIR/tests/integration" >&2
  echo "please run: git submodule update --init --recursive" >&2
  exit 1
fi

if [[ ! -f "$PATTERN_FILE" ]]; then
  echo "error: pattern file not found: $PATTERN_FILE" >&2
  exit 1
fi

# The name of a pattern line, without the [skip] prefix and the comment.
pattern_name() {
  local name=${1#\[skip\]}
  echo "${name%% # *}"
}

declare -A old_lines=()
readarray -t pattern_lines <"$PATTERN_FILE"
for line in "${pattern_lines[@]}"; do
  [[ -z $line ]] && continue
  name=$(pattern_name "$line")
  old_lines[$name]=$line
done

tmp=$(mktemp "${PATTERN_FILE}.XXXXXX")
trap 'rm -f "$tmp"' EXIT

# Extract into a file, not a process substitution, so that set -e catches a
# failing sed. Leave the pattern file untouched on any error below.
sed -n 's/^@test "\(.*\)" {$/\1/p' "${bats_files[@]}" >"$tmp"
readarray -t test_names <"$tmp"

# Every @test line must have been parsed: a test in another format would
# otherwise be dropped from the pattern, or all of them would.
test_lines=$(cat "${bats_files[@]}" | grep -c '^[[:space:]]*@test' || true)
if ((${#test_names[@]} == 0 || ${#test_names[@]} != test_lines)); then
  echo "error: parsed ${#test_names[@]} of $test_lines @test lines; the pattern file is not changed" >&2
  grep -Hn '^[[:space:]]*@test' "${bats_files[@]}" | grep -v ':@test ".*" {$' >&2 || true
  exit 1
fi

declare -A new_names=()
added=()
for name in "${test_names[@]}"; do
  new_names[$name]=1
  if [[ -n ${old_lines[$name]+x} ]]; then
    echo "${old_lines[$name]}"
  else
    echo "$name"
    added+=("$name")
  fi
done >"$tmp"

removed=()
for line in "${pattern_lines[@]}"; do
  [[ -z $line ]] && continue
  name=$(pattern_name "$line")
  [[ -n ${new_names[$name]+x} ]] || removed+=("$line")
done

# Write back in place to keep the file mode.
cat "$tmp" >"$PATTERN_FILE"

for name in "${added[@]}"; do
  echo "added: $name" >&2
done
for line in "${removed[@]}"; do
  echo "removed: $line" >&2
done
echo "${#test_names[@]} tests, ${#added[@]} added, ${#removed[@]} removed" >&2
