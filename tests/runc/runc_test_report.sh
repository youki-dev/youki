#!/bin/bash
# Markdown report of one run of runc_integration_test.sh, compared with an
# earlier one.
#
# Usage: runc_test_report.sh NEW [OLD]
#        runc_test_report.sh --check DIR
#
# NEW, OLD and DIR are results directories, as the runner writes them:
#   pattern      the pattern file of that run
#   results.tsv  "<pass|fail|self-skip><TAB><name>" for each finished test
# --check exits 0 if DIR can be compared with, else it prints why not.
set -euo pipefail

note() {
  invalid=${invalid:-$1}
}

# load DIR NAMES STATES fills the array NAMES with the names of the pattern, in
# order, and STATES with "=<name>" to skip, pass, fail, self-skip or
# "no result". The "=" is there because bash does not allow an empty key.
# It also sets invalid (why the files contradict themselves), ran (tests with a
# result) and missing (enabled tests without one). A last line without a newline
# is from a run that was cut off, so its test counts as missing.
load() {
  local dir=$1 line="" name result
  local -n names=$2 states=$3
  invalid="" ran=0 missing=0

  if [[ -f $dir/pattern ]]; then
    while IFS= read -r line || [[ -n $line ]]; do
      # The same name as pattern_name in update_runc_test_pattern.sh.
      name=${line#\[skip\]}
      name=${name%% # *}
      [[ -z ${states[=$name]+x} ]] || note "a name is listed twice in the pattern"
      names+=("$name")
      if [[ $line == "[skip]"* ]]; then
        states[=$name]=skip
      else
        states[=$name]="no result"
      fi
    done <"$dir/pattern"
  fi

  if [[ -f $dir/results.tsv ]]; then
    while IFS= read -r line; do
      result=${line%%$'\t'*}
      name=${line#*$'\t'}
      if [[ $line != *$'\t'* ]]; then
        note "a result line has no tab"
      elif [[ ! $result =~ ^(pass|fail|self-skip)$ ]]; then
        note "a result line has an unknown result"
      elif [[ -z ${states[=$name]+x} ]]; then
        note "a result is for a name that is not in the pattern"
      elif [[ ${states[=$name]} != "no result" ]]; then
        note "a name has two results, or a skipped test has one"
      else
        states[=$name]=$result
        ran=$((ran + 1))
      fi
    done <"$dir/results.tsv"
  fi

  for name in "${names[@]}"; do
    [[ ${states[=$name]} != "no result" ]] || missing=$((missing + 1))
  done
  # line is what read left of an unfinished last line. No test can own it now.
  if [[ -n $line ]] && ((missing == 0)); then
    note "there is a line after the last result"
  fi
}

# Why DIR cannot be compared with, nothing if it can. Call load on DIR first.
baseline_problem() {
  local dir=$1
  if [[ -z $dir || ! -f $dir/pattern || ! -f $dir/results.tsv ]]; then
    echo "there are no earlier results"
  elif [[ ! -s $dir/pattern || ! -s $dir/results.tsv ]]; then
    echo "the earlier results are empty"
  elif [[ -n $invalid ]]; then
    echo "the earlier results are not valid: $invalid"
  elif ((missing > 0)); then
    echo "the earlier run is incomplete, enabled tests without a result: $missing"
  fi
}

# section TITLE ITEM...: print a list, or nothing without items.
# The items hold names in code spans. A name with a backtick would break its
# span; no test of runc has one today.
section() {
  local title=$1
  shift
  (($#)) || return 0
  printf '\n### %s (%d)\n\n' "$title" $#
  printf -- '- %s\n' "$@"
}

if (($# < 1 || $# > 2)); then
  echo "usage: $0 NEW [OLD] or $0 --check DIR" >&2
  exit 2
fi

declare -A new_states=() old_states=()
new_names=() old_names=()

if [[ $1 == --check ]]; then
  load "${2:?--check needs a directory}" old_names old_states
  problem=$(baseline_problem "$2")
  [[ -z $problem ]] || { echo "$problem"; exit 1; }
  exit 0
fi

new=$1
old=${2:-}
load "$new" new_names new_states
new_missing=$missing

echo "## runc test suite"
if [[ -n $invalid ]]; then
  printf '\n**Invalid results:** %s. See the log of the run.\n' "$invalid"
  exit 0
fi
if ((ran == 0)); then
  printf '\n**No test ran:** this run has no result.\n'
elif ((missing > 0)); then
  printf '\n**Incomplete run:** enabled tests without a result: %d.\n' "$missing"
fi

declare -A count=([pass]=0 [fail]=0 [skip]=0 [self-skip]=0 ["no result"]=0)
for name in "${new_names[@]}"; do
  state=${new_states[=$name]}
  count[$state]=$((${count[$state]} + 1))
done
printf '\n| passed | failed | skipped | skipped itself | no result | total |\n'
printf '| --- | --- | --- | --- | --- | --- |\n'
printf '| %d | %d | %d | %d | %d | %d |\n' "${count[pass]}" "${count[fail]}" \
  "${count[skip]}" "${count[self-skip]}" "${count["no result"]}" "${#new_names[@]}"

# Without a result there is nothing to compare.
((ran > 0)) || exit 0

[[ -z $old ]] || load "$old" old_names old_states
problem=$(baseline_problem "$old")
if [[ -n $problem ]]; then
  printf '\nNot compared: %s.\n' "$problem"
  failing=()
  for name in "${new_names[@]}"; do
    [[ ${new_states[=$name]} != fail ]] || failing+=("\`$name\`")
  done
  section "Failing" "${failing[@]}"
  exit 0
fi

newly_failing=() newly_passing=() still_failing=() other=()
for name in "${new_names[@]}"; do
  state=${new_states[=$name]}
  before=${old_states[=$name]:-new}
  item="\`$name\`"
  if [[ $state == fail && $before == fail ]]; then
    still_failing+=("$item")
  elif [[ $state == fail ]]; then
    case $before in
      pass) newly_failing+=("$item") ;;
      new) newly_failing+=("$item (new)") ;;
      *) newly_failing+=("$item (was $before)") ;;
    esac
  elif [[ $state == pass && $before == fail ]]; then
    newly_passing+=("$item")
  elif [[ $before == new ]]; then
    other+=("$item: new, $state")
  # A result that is only missing now is left to the incomplete line.
  elif [[ $state != "$before" && ($state != "no result" || $before == skip) ]]; then
    other+=("$item: $before before, $state now")
  fi
done
for name in "${old_names[@]}"; do
  [[ -n ${new_states[=$name]+x} ]] || other+=("\`$name\`: removed")
done

if ((${#newly_failing[@]} + ${#newly_passing[@]} + ${#still_failing[@]} + ${#other[@]} == 0)); then
  since="since the earlier run"
  ((new_missing == 0)) || since="among the tests with a result"
  printf '\nNo changes %s.\n' "$since"
fi
section "Newly failing" "${newly_failing[@]}"
section "Newly passing" "${newly_passing[@]}"
section "Still failing" "${still_failing[@]}"
section "Other changes" "${other[@]}"
