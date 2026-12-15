#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/src:$PWD"
unset PYTHONOPTIMIZE
python3 -m unittest discover -s tests -p test_investigator.py -v
for test in auth case_ai details group history pipeline; do
  python3 "tests/test_$test.py"
done
