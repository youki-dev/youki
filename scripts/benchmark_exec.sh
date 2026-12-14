#!/usr/bin/env bash
# Benchmark `run` + `delete -f` of one or more OCI runtimes.
#
# Usage: benchmark_exec.sh [-s <scenario>]... <workdir> <name>=<runtime> [<name>=<runtime>...]
#
# Must run as root. Each -s becomes one table comparing every runtime on that
# scenario (default: -s default). Writes into <workdir>:
#   result-<scenario>.md  the hyperfine table of each scenario
#   report.md             every table, under the scenario name when there are
#                         several, for the PR comment
#
# A scenario is a name under scripts/benchmark/scenarios or a path to a file in
# the same format. The file is sourced and must set `filter`, a jq filter
# applied to the `spec` config.json of the first runtime.
#
# Environment:
#   ROOTFS_DIR        reuse an existing rootfs instead of exporting busybox
#   CONTAINER_ENGINE  engine used to export busybox (default: docker)
#   MIN_RUNS          hyperfine --min-runs (default: 100)
#   WARMUP            hyperfine --warmup (default: 10)
set -euo pipefail
shopt -s inherit_errexit

scenario_dir=$(dirname "$(realpath "$0")")/benchmark/scenarios

usage() {
    echo "usage: $0 [-s <scenario>]... <workdir> <name>=<runtime> [<name>=<runtime>...]" >&2
    exit 1
}

# Names end up in container ids, shell commands and file names. A leading
# "-" would make the container id look like an option.
check_name() {
    [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "invalid $2 name: '$1'" >&2; exit 1; }
}

# Quotes $1 for the POSIX sh that hyperfine runs the commands with.
sh_quote() {
    printf "'%s'" "${1//\'/\'\\\'\'}"
}

scenarios=()
while getopts s:h opt; do
    case $opt in
        s) scenarios+=("$OPTARG") ;;
        *) usage ;;
    esac
done
shift $((OPTIND - 1))
[[ ${#scenarios[@]} -gt 0 ]] || scenarios=(default)

[[ $# -ge 2 ]] || usage
[[ $EUID -eq 0 ]] || { echo "$0 must run as root" >&2; exit 1; }

workdir=$(realpath -m "$1")
shift

names=()
declare -A runtime
for arg in "$@"; do
    [[ $arg == *=* ]] || usage
    name=${arg%%=*}
    check_name "$name" runtime
    [[ -z ${runtime[$name]:-} ]] || { echo "duplicate runtime name: $name" >&2; exit 1; }
    runtime[$name]=$(realpath "${arg#*=}")
    names+=("$name")
done

# Resolve the paths given relative to the invocation directory before moving
# to the workdir. A scenario is named after the file as given, not after a
# symlink target, and the name must be unique since it names the bundle and
# the result file.
scenario_names=()
declare -A seen
for i in "${!scenarios[@]}"; do
    file=${scenarios[i]}
    [[ $file == */* ]] || file=$scenario_dir/$file.sh
    [[ -f $file ]] || { echo "unknown scenario: ${scenarios[i]}" >&2; exit 1; }
    scenario=$(basename -s .sh "$file")
    check_name "$scenario" scenario
    [[ -z ${seen[$scenario]:-} ]] || { echo "duplicate scenario name: $scenario" >&2; exit 1; }
    seen[$scenario]=1
    scenario_names+=("$scenario")
    scenarios[i]=$(realpath "$file")
done
rootfs=$workdir/rootfs
if [[ -n ${ROOTFS_DIR:-} ]]; then
    rootfs=$(realpath "$ROOTFS_DIR")
fi

mkdir -p "$workdir"
cd "$workdir"

if [[ -z ${ROOTFS_DIR:-} ]]; then
    rm -rf "$rootfs"
    mkdir -p "$rootfs"
    engine=${CONTAINER_ENGINE:-docker}
    cid=$("$engine" create busybox:1.37)
    "$engine" export "$cid" | tar -C "$rootfs" -xf -
    "$engine" rm "$cid" >/dev/null
fi
rootfs=$(realpath "$rootfs")

# Creates bundle-<scenario> from a scenario file. Bundles share the rootfs
# through an absolute root.path.
prepare() {
    local file=$1 scenario=$2

    unset filter
    # shellcheck source=/dev/null
    source "$file"
    [[ -n ${filter:-} ]] || { echo "$file: filter is not set" >&2; exit 1; }

    rm -rf "bundle-$scenario"
    mkdir -p "bundle-$scenario"
    (cd "bundle-$scenario" && "${runtime[${names[0]}]}" spec)
    jq --arg rootfs "$rootfs" \
        '.root.path = $rootfs | .process.terminal = false | '"$filter" \
        "bundle-$scenario/config.json" >"bundle-$scenario/config.json.new"
    mv "bundle-$scenario/config.json.new" "bundle-$scenario/config.json"
}

rm -f report.md
for i in "${!scenarios[@]}"; do
    scenario=${scenario_names[i]}
    prepare "${scenarios[i]}" "$scenario"

    args=()
    for name in "${names[@]}"; do
        # The script's pid keeps the ids apart from containers of another run
        # or of anything else using the same runtime.
        id=$name-$scenario-$$
        rt=$(sh_quote "${runtime[$name]}")

        # Smoke test.
        "${runtime[$name]}" run -b "bundle-$scenario" "$id"
        "${runtime[$name]}" delete -f "$id"

        args+=(--command-name "$name" "$rt run -b bundle-$scenario $id && $rt delete -f $id")
    done

    hyperfine \
        --shell=default \
        --output=pipe \
        --warmup "${WARMUP:-10}" \
        --min-runs "${MIN_RUNS:-100}" \
        --export-markdown "result-$scenario.md" \
        "${args[@]}"

    {
        [[ ${#scenarios[@]} -eq 1 ]] || printf '#### %s\n\n' "$scenario"
        cat "result-$scenario.md"
        echo
    } >>report.md
done
