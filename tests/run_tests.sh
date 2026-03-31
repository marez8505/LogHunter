#!/usr/bin/env bash
# =============================================================================
# run_tests.sh - LogHunter Test Runner
# =============================================================================
# Executes all test suites and reports aggregate pass/fail results.
# Exit code: 0 = all suites passed, 1 = one or more suites failed
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOGHUNTER_DIR="$(dirname "$SCRIPT_DIR")"

# ---------------------------------------------------------------------------
# COLOR SETUP (inline, no dependency on utils.sh at this level)
# ---------------------------------------------------------------------------

if [[ -t 1 ]]; then
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[1;33m'
    CYAN='\033[0;36m'
    BOLD='\033[1m'
    DIM='\033[2m'
    RESET='\033[0m'
else
    RED='' GREEN='' YELLOW='' CYAN='' BOLD='' DIM='' RESET=''
fi

# ---------------------------------------------------------------------------
# HELPERS
# ---------------------------------------------------------------------------

header() {
    local width=70
    local line
    line=$(printf '%*s' "$width" '' | tr ' ' '═')
    printf "\n${CYAN}${BOLD}%s${RESET}\n" "$line"
    printf "${CYAN}${BOLD}  %-$((width-2))s${RESET}\n" "$1"
    printf "${CYAN}${BOLD}%s${RESET}\n\n" "$line"
}

# ---------------------------------------------------------------------------
# PREREQUISITE CHECKS
# ---------------------------------------------------------------------------

header "LogHunter Test Runner"

printf "${BOLD}Checking prerequisites...${RESET}\n"

# Required tools
for tool in bash awk grep sed sort uniq; do
    if command -v "$tool" &>/dev/null; then
        printf "  ${GREEN}✓${RESET} %s\n" "$tool"
    else
        printf "  ${RED}✗${RESET} %s ${RED}(MISSING - required)${RESET}\n" "$tool"
        exit 1
    fi
done

# Required directories
if [[ ! -d "${LOGHUNTER_DIR}/sample_logs" ]]; then
    printf "\n${RED}ERROR:${RESET} sample_logs directory not found at %s\n" \
        "${LOGHUNTER_DIR}/sample_logs"
    exit 1
fi

# Required sample logs
for log in auth.log.sample syslog.sample access.log.sample firewall.log.sample; do
    if [[ -f "${LOGHUNTER_DIR}/sample_logs/$log" ]]; then
        printf "  ${GREEN}✓${RESET} sample_logs/%s\n" "$log"
    else
        printf "  ${RED}✗${RESET} sample_logs/%s ${RED}(MISSING)${RESET}\n" "$log"
        exit 1
    fi
done

printf "\n${GREEN}All prerequisites satisfied.${RESET}\n"

# ---------------------------------------------------------------------------
# DISCOVER TEST FILES
# ---------------------------------------------------------------------------

SUITES=()
for f in "${SCRIPT_DIR}"/test_*.sh; do
    [[ -f "$f" ]] && SUITES+=("$f")
done

if [[ ${#SUITES[@]} -eq 0 ]]; then
    printf "\n${YELLOW}No test files found matching tests/test_*.sh${RESET}\n"
    exit 0
fi

printf "\n${BOLD}Found %d test suite(s):${RESET}\n" "${#SUITES[@]}"
for suite in "${SUITES[@]}"; do
    printf "  ${DIM}• %s${RESET}\n" "$(basename "$suite")"
done

# ---------------------------------------------------------------------------
# RUN SUITES
# ---------------------------------------------------------------------------

SUITE_PASS=0
SUITE_FAIL=0
SUITE_RESULTS=()

# Disable errexit so one failing suite doesn't abort the runner
set +e

for suite in "${SUITES[@]}"; do
    suite_name="$(basename "$suite")"
    printf "\n"
    header "Suite: $suite_name"

    bash "$suite"
    exit_code=$?

    if [[ "$exit_code" -eq 0 ]]; then
        SUITE_RESULTS+=("${GREEN}PASS${RESET}  $suite_name")
        (( SUITE_PASS++ )) || true
    else
        SUITE_RESULTS+=("${RED}FAIL${RESET}  $suite_name (exit code: $exit_code)")
        (( SUITE_FAIL++ )) || true
    fi
done

set -e

# ---------------------------------------------------------------------------
# AGGREGATE RESULTS
# ---------------------------------------------------------------------------

printf "\n"
header "Final Results"

for result in "${SUITE_RESULTS[@]}"; do
    printf "  %b\n" "$result"
done

printf "\n"
printf "  Suites run:    %d\n" "$(( SUITE_PASS + SUITE_FAIL ))"
printf "  ${GREEN}Suites passed: %d${RESET}\n" "$SUITE_PASS"
printf "  ${RED}Suites failed: %d${RESET}\n" "$SUITE_FAIL"
printf "\n"

# ---------------------------------------------------------------------------
# QUICK SMOKE TEST: loghunter.sh --demo
# ---------------------------------------------------------------------------

printf "${BOLD}Running smoke test: loghunter.sh --demo (no-color)...${RESET}\n"

NO_COLOR=true bash "${LOGHUNTER_DIR}/loghunter.sh" --demo > /tmp/loghunter_smoke.txt 2>&1
smoke_exit=$?

if [[ "$smoke_exit" -eq 0 ]]; then
    printf "  ${GREEN}✓ Demo mode completed successfully${RESET}\n"

    # Check output contains expected section headers
    for keyword in "BRUTE FORCE" "REVERSE SHELL" "SQL injection" "PORT SCAN"; do
        if grep -qi "$keyword" /tmp/loghunter_smoke.txt; then
            printf "  ${GREEN}✓ Output contains '%s'${RESET}\n" "$keyword"
        else
            printf "  ${RED}✗ Output missing '%s'${RESET}\n" "$keyword"
            (( SUITE_FAIL++ )) || true
        fi
    done
else
    printf "  ${RED}✗ Demo mode failed (exit code %d)${RESET}\n" "$smoke_exit"
    (( SUITE_FAIL++ )) || true
fi

rm -f /tmp/loghunter_smoke.txt

printf "\n"

# Final exit code
if [[ "$SUITE_FAIL" -gt 0 ]]; then
    printf "${RED}${BOLD}RESULT: FAILED (%d suite(s) failed)${RESET}\n\n" "$SUITE_FAIL"
    exit 1
else
    printf "${GREEN}${BOLD}RESULT: ALL TESTS PASSED${RESET}\n\n"
    exit 0
fi
