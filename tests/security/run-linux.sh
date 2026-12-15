#!/bin/sh
# Runs the security suite inside a Linux container. Usage (from the repo root):
#
#   docker build -t fleetrune-sectest:local - < tests/security/Dockerfile
#   docker run --rm --cap-add=SYS_PTRACE --cap-add=SYS_ADMIN \
#     -v "$PWD":/src:ro -v "$SCRATCH":/scratch -w /src \
#     -e FLEETRUNE_SLOW=1 fleetrune-sectest:local sh tests/security/run-linux.sh
#
# The repository is mounted read-only; build caches and logs go to /scratch.
# Set FLEETRUNE_SLOW=1 to add the -tags security tests and FLEETRUNE_RACE_SECONDS to change the race-loop length (default 30 s).
set -eu
# TMPDIR stays on the container filesystem: mknod and bind mounts fail on
# a host-shared (virtiofs) directory.
export GOCACHE=/scratch/gocache-linux GOPATH=/scratch/gopath-linux TMPDIR=/tmp/fr-sectest GOFLAGS=-buildvcs=false
mkdir -p "$TMPDIR"
status=0
echo "== go test ./tests/security (fast) as $(id -un)"
go test ./tests/security -count=1 -v -timeout 20m >/scratch/linux-fast.log 2>&1 || status=1
grep -E '^(--- FAIL|FAIL|ok|PASS)|KNOWN DEFECT|RESIDUAL|peak RSS|exit [0-9]' /scratch/linux-fast.log | cut -c1-220 || true
if [ "${FLEETRUNE_SLOW:-}" = 1 ]; then
  echo "== go test -tags security (slow)"
  go test -tags security ./tests/security -count=1 -v -timeout 60m \
    -run 'TestRaceSwap|TestDatasetFIFOSwap|TestManyEntries|TestSIGINT|TestLimitSized' >/scratch/linux-slow.log 2>&1 || status=1
  grep -E '^(--- FAIL|FAIL|ok|PASS)|KNOWN DEFECT|scans|runs|200k|MiB' /scratch/linux-slow.log | cut -c1-220 || true
fi
echo "== strace-test.sh"
sh tests/security/strace-test.sh >/scratch/linux-strace.log 2>&1 || status=1
tail -15 /scratch/linux-strace.log
exit $status
