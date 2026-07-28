#!/bin/sh
set -eu

lab_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

sh "$lab_dir/scripts/verify-incremental-evidence-ledger.sh"
sh "$lab_dir/scripts/verify-incremental-evidence-ledger-crash-matrix.sh"

echo "incremental evidence ledger complete gate passed: W1–W8 with fresh reopen and process-crash recovery"
