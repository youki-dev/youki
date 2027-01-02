#! /bin/sh -eu

ROOT=$(git rev-parse --show-toplevel)
RUNTIME=$1
shift

if [ "$RUNTIME" = "" ]; then
    echo "please specify runtime"
    exit 1
fi

if [ ! -e $RUNTIME ]; then
  if ! which $RUNTIME ; then
    echo "$RUNTIME not found"
    exit 1
  fi
fi

LOGFILE="${ROOT}/test.log"

# Pick arch-specific bundle when available.
# Fall back to bundle.tar.gz (x86_64) if there is no
# arch-specific tarball.
if [ ! -f ${ROOT}/bundle.tar.gz ]; then
    ARCH=$(uname -m)
    ARCH_BUNDLE="${ROOT}/tests/contest/contest/bundle-${ARCH}.tar.gz"
    DEFAULT_BUNDLE="${ROOT}/tests/contest/contest/bundle.tar.gz"
    if [ -f "${ARCH_BUNDLE}" ]; then
        cp "${ARCH_BUNDLE}" "${ROOT}/bundle.tar.gz"
    else
        echo "WARN: no bundle for ${ARCH}, falling back to default"
        cp "${DEFAULT_BUNDLE}" "${ROOT}/bundle.tar.gz"
    fi
fi
# a root-owned log left by a sudo run would stop a rootless run, so start a new one
rm -f "${LOGFILE}"

if [ $# -gt 0 ]; then
    { ${ROOT}/contest run ${ROOTLESS:+--rootless} --runtime "$RUNTIME" --runtimetest "${ROOT}/runtimetest" -t "$@" || echo "not ok - contest exited with status $?"; } 2>&1 | tee "$LOGFILE"
else
    { ${ROOT}/contest run ${ROOTLESS:+--rootless} --runtime "$RUNTIME" --runtimetest "${ROOT}/runtimetest" || echo "not ok - contest exited with status $?"; } 2>&1 | tee "$LOGFILE"
fi

if [ 0 -ne $(grep "not ok" $LOGFILE | wc -l ) ]; then
    exit 1
fi

# In rootless mode most tests are skipped, so a run where nothing passed is a failure too
if [ -n "${ROOTLESS:-}" ] && ! grep -q " : ok$" $LOGFILE; then
    echo "no test passed in rootless mode"
    exit 1
fi

echo "Validation successful for runtime $RUNTIME"
exit 0


