#!/usr/bin/env bash
# Prepare per-profile venvs and run the offline e2e for each.
#
#   main   = kasa_klap_fix on kasa 0.10.2   -> e2e_results/klapfix_main_e2e.json
#   noxor  = kasa_klap_fix on kasa 0.11.0.1 -> e2e_results/klapfix_noxor_e2e.json
#
# (The fork ships one component; the profiles differ only in the pinned
# python-kasa, whose v1->v2 retry and lack of any XOR path the noxor
# profile exercises.)
#
# Safe to re-run: venvs are created only if missing, packages only if absent.
# The venv python must be >= 3.11 for the pinned python-kasa; on machines
# where `python3` is older, re-run with PYTHON=python3.12 (or similar).

set -uo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

PYTHON="${PYTHON:-python3}"

profile_main() {
    local venv="$REPO_ROOT/.venv-e2e"
    local kasa="0.10.2"
    if [ ! -x "$venv/bin/python" ]; then
        "$PYTHON" -m venv "$venv"
    fi
    if ! "$venv/bin/python" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
        echo "venv python is too old for python-kasa $kasa; delete $venv and re-run with PYTHON=python3.12" >&2
        return 1
    fi
    "$venv/bin/python" -m pip install -q --upgrade pip >/dev/null 2>&1 || true
    # python-kasa pulls in cryptography; ecdsa is needed by the vendored tpap crypto.
    "$venv/bin/python" -m pip install -q "python-kasa==$kasa" aiohttp ecdsa 2>&1 | grep -v "already satisfied" || true
    "$venv/bin/python" tests/e2e.py --profile main --out "$REPO_ROOT/e2e_results/klapfix_main_e2e.json"
    local rc=$?
    echo "main exit: $rc"
    return $rc
}

profile_noxor() {
    local venv="$REPO_ROOT/.venv-noxor"
    local kasa="0.11.0.1"
    if [ ! -x "$venv/bin/python" ]; then
        "$PYTHON" -m venv "$venv"
    fi
    if ! "$venv/bin/python" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
        echo "venv python is too old for python-kasa $kasa; delete $venv and re-run with PYTHON=python3.12" >&2
        return 1
    fi
    "$venv/bin/python" -m pip install -q --upgrade pip >/dev/null 2>&1 || true
    "$venv/bin/python" -m pip install -q "python-kasa==$kasa" aiohttp ecdsa 2>&1 | grep -v "already satisfied" || true
    "$venv/bin/python" tests/e2e.py --profile noxor --out "$REPO_ROOT/e2e_results/klapfix_noxor_e2e.json"
    local rc=$?
    echo "noxor exit: $rc"
    return $rc
}

overall=0
case "${1:-all}" in
    main) profile_main || overall=1 ;;
    noxor) profile_noxor || overall=1 ;;
    all)
        profile_main || overall=1
        profile_noxor || overall=1
        ;;
    *) echo "usage: $0 [main|noxor|all]" >&2; exit 2 ;;
esac
exit $overall
