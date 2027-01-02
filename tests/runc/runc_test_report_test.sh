#!/bin/bash
# Test runc_test_report.sh on small made-up results.
set -euo pipefail

report=$(dirname "$(realpath "$0")")/runc_test_report.sh
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cd "$dir"
failed=0

# results DIR PATTERN RESULTS
results() {
  mkdir -p "$1"
  printf '%b' "$2" >"$1/pattern"
  printf '%b' "$3" >"$1/results.tsv"
}

# expect NAME LINES ARG...: LINES are the report without its headings
expect() {
  local name=$1 want=$2 got
  shift 2
  got=$("$report" "$@" | sed -E '/^$|^## |^\| (passed|---)/d') || got+=" (exit status $?)"
  if [[ $got == "$want" ]]; then
    echo "ok: $name"
  else
    printf 'not ok: %s\n--- expected\n%s\n--- got\n%s\n' "$name" "$want" "$got"
    failed=1
  fi
}

results old 'a.bats: x\na.bats: y\na.bats: z\n[skip]a.bats: s # why\na.bats: gone\n' \
  'self-skip\ta.bats: x\nfail\ta.bats: y\nfail\ta.bats: z\npass\ta.bats: gone\n'
results new 'a.bats: x\na.bats: y\na.bats: z\na.bats: s\na.bats: added\n' \
  'fail\ta.bats: x\npass\ta.bats: y\nfail\ta.bats: z\npass\ta.bats: s\npass\ta.bats: added\n'
expect "changes" '| 3 | 2 | 0 | 0 | 0 | 5 |
### Newly failing (1)
- `a.bats: x` (was self-skip)
### Newly passing (1)
- `a.bats: y`
### Still failing (1)
- `a.bats: z`
### Other changes (3)
- `a.bats: s`: skip before, pass now
- `a.bats: added`: new, pass
- `a.bats: gone`: removed' new old

# The same tests as in old, with another skip reason, cut off in the second line.
results cut 'a.bats: x\na.bats: y\na.bats: z\n[skip]a.bats: s # because\na.bats: gone\n' \
  'self-skip\ta.bats: x\npass\ta.bats: y'
expect "a run that was cut off" '**Incomplete run:** enabled tests without a result: 3.
| 0 | 0 | 1 | 1 | 3 | 5 |
No changes among the tests with a result.' cut old
expect "not compared with a run that was cut off" \
  '| 3 | 2 | 0 | 0 | 0 | 5 |
Not compared: the earlier run is incomplete, enabled tests without a result: 3.
### Failing (2)
- `a.bats: x`
- `a.bats: z`' new cut
expect "check of a complete run" '' --check old
expect "check of a run that was cut off" \
  'the earlier run is incomplete, enabled tests without a result: 3 (exit status 1)' --check cut

results both 'a.bats: y\n' 'pass\ta.bats: y\nfail\ta.bats: y\n'
expect "two results for one test" \
  '**Invalid results:** a name has two results, or a skipped test has one. See the log of the run.' both old
expect "no earlier results" '| 3 | 2 | 0 | 0 | 0 | 5 |
Not compared: there are no earlier results.
### Failing (2)
- `a.bats: x`
- `a.bats: z`' new missing

exit "$failed"
