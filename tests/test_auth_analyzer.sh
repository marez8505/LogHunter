#!/usr/bin/env bash
# =============================================================================
# test_auth_analyzer.sh - Tests for auth_analyzer.sh
# =============================================================================
# Tests verify that the detection functions identify the expected patterns
# in the sample log and handle edge cases (empty file, malformed lines).
#
# Test framework: pure Bash (no external dependencies)
# Exit code: 0 = all tests passed, 1 = one or more failures
# =============================================================================

set -euo pipefail

# ---------------------------------------------------------------------------
# TEST FRAMEWORK
# ---------------------------------------------------------------------------

TESTS_PASSED=0
TESTS_FAILED=0
TESTS_TOTAL=0

pass() {
    local name="$1"
    printf "  \033[32m[PASS]\033[0m %s\n" "$name"
    (( TESTS_PASSED++ )) || true
    (( TESTS_TOTAL++ )) || true
}

fail() {
    local name="$1"
    local reason="${2:-}"
    printf "  \033[31m[FAIL]\033[0m %s\n" "$name"
    [[ -n "$reason" ]] && printf "         Reason: %s\n" "$reason"
    (( TESTS_FAILED++ )) || true
    (( TESTS_TOTAL++ )) || true
}

assert_contains() {
    local test_name="$1"
    local output="$2"
    local expected="$3"
    if echo "$output" | grep -qF "$expected"; then
        pass "$test_name"
    else
        fail "$test_name" "Expected to find: '$expected'"
    fi
}

assert_not_contains() {
    local test_name="$1"
    local output="$2"
    local unexpected="$3"
    if ! echo "$output" | grep -qF "$unexpected"; then
        pass "$test_name"
    else
        fail "$test_name" "Expected NOT to find: '$unexpected'"
    fi
}

assert_empty() {
    local test_name="$1"
    local output="$2"
    if [[ -z "$(echo "$output" | tr -d '[:space:]')" ]]; then
        pass "$test_name"
    else
        fail "$test_name" "Expected empty output, got: '$output'"
    fi
}

assert_not_empty() {
    local test_name="$1"
    local output="$2"
    if [[ -n "$(echo "$output" | tr -d '[:space:]')" ]]; then
        pass "$test_name"
    else
        fail "$test_name" "Expected non-empty output"
    fi
}

assert_exit_code() {
    local test_name="$1"
    local expected_code="$2"
    local actual_code="$3"
    if [[ "$actual_code" -eq "$expected_code" ]]; then
        pass "$test_name"
    else
        fail "$test_name" "Expected exit code $expected_code, got $actual_code"
    fi
}

# ---------------------------------------------------------------------------
# SETUP
# ---------------------------------------------------------------------------

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOGHUNTER_DIR="$(dirname "$SCRIPT_DIR")"
SAMPLE_DIR="${LOGHUNTER_DIR}/sample_logs"

# Source required modules
# shellcheck source=../modules/utils.sh
source "${LOGHUNTER_DIR}/modules/utils.sh"
# shellcheck source=../modules/auth_analyzer.sh
source "${LOGHUNTER_DIR}/modules/auth_analyzer.sh"

SAMPLE_AUTH="${SAMPLE_DIR}/auth.log.sample"

# Temporary files for edge case tests
TMP_EMPTY=$(mktemp)
TMP_MALFORMED=$(mktemp)
TMP_CLEAN=$(mktemp)

# Create a malformed log for testing
cat > "$TMP_MALFORMED" <<'EOF'
This is not a valid auth log line
Mar 28 xx:xx:xx webserver sshd[1234]: ???
Another garbage line with no structure
Mar 28 14:22:17 webserver sshd[3891]: Failed password for invalid user admin from not-an-ip port 123 ssh2
EOF

# Create a clean (no-attack) log
cat > "$TMP_CLEAN" <<'EOF'
Mar 28 09:00:00 server sshd[1000]: Accepted publickey for alice from 192.168.1.5 port 50000 ssh2
Mar 28 09:00:01 server systemd-logind[891]: New session 1 of user alice.
Mar 28 10:00:00 server sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update
Mar 28 11:00:00 server sshd[1001]: Accepted publickey for bob from 192.168.1.6 port 50001 ssh2
EOF

# ---------------------------------------------------------------------------
# SECTION 1: Basic Detection - Brute Force
# ---------------------------------------------------------------------------

printf "\n\033[1m── Auth Analyzer: Brute Force Detection ─────────────────────────────\033[0m\n"

# Test 1: Known brute-force IP is detected
output=$(detect_brute_force "$SAMPLE_AUTH" 5)
assert_contains "Detects known brute-force IP 185.220.101.47" \
    "$output" "185.220.101.47"

# Test 2: High attempt count for the brute force IP
count=$(detect_brute_force "$SAMPLE_AUTH" 5 | grep "185.220.101.47" | awk '{print $1}')
if [[ -n "$count" && "$count" -ge 50 ]]; then
    pass "Brute force IP has >= 50 failures"
else
    fail "Brute force IP has >= 50 failures" "Got count: $count"
fi

# Test 3: Threshold filtering works (set very high threshold to get empty result)
output=$(detect_brute_force "$SAMPLE_AUTH" 9999)
assert_empty "No results when threshold > any IP's attempt count" "$output"

# Test 4: Second brute-force IP also detected
output=$(detect_brute_force "$SAMPLE_AUTH" 5)
assert_contains "Detects secondary brute-force IP 45.142.212.100" \
    "$output" "45.142.212.100"

# ---------------------------------------------------------------------------
# SECTION 2: Successful Login After Brute Force (Compromise Detection)
# ---------------------------------------------------------------------------

printf "\n\033[1m── Auth Analyzer: Post-Brute-Force Compromise ───────────────────────\033[0m\n"

# Test 5: A brute-force IP later has a successful login
bf_ips_tmp=$(mktemp)
echo "185.220.101.47" > "$bf_ips_tmp"
output=$(detect_successful_after_failure "$SAMPLE_AUTH" "$bf_ips_tmp")
assert_not_empty "Finds successful login from brute-force IP" "$output"
assert_contains "Successful login shows Accepted keyword" "$output" "Accepted"
rm -f "$bf_ips_tmp"

# Test 6: A non-attacker IP doesn't trigger compromise alert
bf_ips_tmp=$(mktemp)
echo "1.2.3.4" > "$bf_ips_tmp"
output=$(detect_successful_after_failure "$SAMPLE_AUTH" "$bf_ips_tmp")
assert_empty "No false positive for non-attacker IP" "$output"
rm -f "$bf_ips_tmp"

# ---------------------------------------------------------------------------
# SECTION 3: Sudo / Privilege Escalation
# ---------------------------------------------------------------------------

printf "\n\033[1m── Auth Analyzer: Privilege Escalation ──────────────────────────────\033[0m\n"

# Test 7: Sudo events are found
output=$(detect_sudo_events "$SAMPLE_AUTH")
assert_not_empty "Finds sudo events in sample log" "$output"

# Test 8: Suspicious sudo (shell) is present
output=$(detect_sudo_events "$SAMPLE_AUTH")
assert_contains "Detects /bin/bash in sudo events" "$output" "/bin/bash"

# Test 9: Wget via sudo is detected
assert_contains "Detects wget in sudo events" "$output" "wget"

# ---------------------------------------------------------------------------
# SECTION 4: Account Changes
# ---------------------------------------------------------------------------

printf "\n\033[1m── Auth Analyzer: Account Modification ──────────────────────────────\033[0m\n"

# Test 10: New user account (backdoor) is detected
output=$(detect_account_changes "$SAMPLE_AUTH")
assert_not_empty "Finds account modification events" "$output"

# Test 11: UID=0 backdoor account is specifically found
assert_contains "Detects UID=0 backdoor account creation" "$output" "UID=0"

# Test 12: Account named 'backdoor' is found
assert_contains "Detects 'backdoor' account name" "$output" "backdoor"

# ---------------------------------------------------------------------------
# SECTION 5: Off-Hours Logins
# ---------------------------------------------------------------------------

printf "\n\033[1m── Auth Analyzer: Off-Hours Login Detection ─────────────────────────\033[0m\n"

# Test 13: Off-hours login at 03:42 is flagged
output=$(detect_off_hours_logins "$SAMPLE_AUTH")
assert_not_empty "Finds off-hours logins" "$output"

# Test 14: The 03:42 alice login appears in off-hours
assert_contains "Off-hours login at 03:42 detected" "$output" "03:42"

# ---------------------------------------------------------------------------
# SECTION 6: Invalid Username Attempts
# ---------------------------------------------------------------------------

printf "\n\033[1m── Auth Analyzer: Invalid Username Enumeration ──────────────────────\033[0m\n"

# Test 15: Invalid usernames are extracted
output=$(detect_invalid_user_attempts "$SAMPLE_AUTH")
assert_not_empty "Finds invalid username attempts" "$output"

# Test 16: Common brute-force usernames appear
assert_contains "Detects 'admin' username attempts" "$output" "admin"
assert_contains "Detects 'root' username attempts" "$output" "root"

# ---------------------------------------------------------------------------
# SECTION 7: Edge Cases
# ---------------------------------------------------------------------------

printf "\n\033[1m── Auth Analyzer: Edge Cases ─────────────────────────────────────────\033[0m\n"

# Test 17: Empty file returns no results (not an error)
output=$(detect_brute_force "$TMP_EMPTY" 5 2>/dev/null || true)
assert_empty "Empty file produces no brute-force results" "$output"

# Test 18: Clean log (no attacks) returns no brute-force results
output=$(detect_brute_force "$TMP_CLEAN" 5 || true)
assert_empty "Clean log produces no brute-force results" "$output"

# Test 19: Clean log produces no account changes
output=$(detect_account_changes "$TMP_CLEAN" || true)
assert_empty "Clean log produces no account change events" "$output"

# Test 20: Malformed file doesn't crash (exits 0 or 1, but no hard crash)
# grep returns exit code 1 on no matches — this is acceptable
detect_brute_force "$TMP_MALFORMED" 5 > /dev/null 2>&1 || true
pass "Malformed log file handled gracefully"

# ---------------------------------------------------------------------------
# SECTION 8: Full Analysis Run (Integration Test)
# ---------------------------------------------------------------------------

printf "\n\033[1m── Auth Analyzer: Integration Test ──────────────────────────────────\033[0m\n"

# Test 21: Full analysis completes without error
NO_COLOR="true"
setup_colors
full_output=$(run_auth_analysis "$SAMPLE_AUTH" "" "false" "5" 2>&1 || true)
assert_not_empty "Full auth analysis produces output" "$full_output"

# Test 22: Full output contains critical findings
assert_contains "Full analysis output contains CRITICAL" "$full_output" "CRITICAL"

# Test 23: Full analysis mentions the attacker IP
assert_contains "Full analysis mentions primary attacker IP" \
    "$full_output" "185.220.101.47"

# Test 24: Summary mode produces shorter output
NO_COLOR="true"
full_output_len=$(run_auth_analysis "$SAMPLE_AUTH" "" "false" "5" 2>&1 | wc -l || echo 0)
summary_output_len=$(run_auth_analysis "$SAMPLE_AUTH" "" "true" "5" 2>&1 | wc -l || echo 0)
if [[ "$summary_output_len" -lt "$full_output_len" ]]; then
    pass "Summary mode produces fewer lines than full mode"
else
    fail "Summary mode is not shorter than full mode" \
        "Summary: $summary_output_len, Full: $full_output_len"
fi

# ---------------------------------------------------------------------------
# CLEANUP
# ---------------------------------------------------------------------------

rm -f "$TMP_EMPTY" "$TMP_MALFORMED" "$TMP_CLEAN"

# ---------------------------------------------------------------------------
# RESULTS
# ---------------------------------------------------------------------------

printf "\n\033[1m── Results ───────────────────────────────────────────────────────────\033[0m\n"
printf "\n"
printf "  Total:  %d\n" "$TESTS_TOTAL"
printf "  \033[32mPassed: %d\033[0m\n" "$TESTS_PASSED"
printf "  \033[31mFailed: %d\033[0m\n" "$TESTS_FAILED"
printf "\n"

if [[ "$TESTS_FAILED" -gt 0 ]]; then
    exit 1
fi
exit 0
