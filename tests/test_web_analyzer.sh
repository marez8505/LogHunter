#!/usr/bin/env bash
# =============================================================================
# test_web_analyzer.sh - Tests for web_analyzer.sh
# =============================================================================
# Tests verify detection of SQL injection, directory traversal, malicious
# user agents, and directory enumeration in the sample access log.
# =============================================================================

set -euo pipefail

# ---------------------------------------------------------------------------
# TEST FRAMEWORK (duplicated for standalone execution)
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

# shellcheck source=../modules/utils.sh
source "${LOGHUNTER_DIR}/modules/utils.sh"
# shellcheck source=../modules/web_analyzer.sh
source "${LOGHUNTER_DIR}/modules/web_analyzer.sh"

SAMPLE_WEB="${SAMPLE_DIR}/access.log.sample"

# Create a minimal clean access log (no attacks)
TMP_CLEAN=$(mktemp)
cat > "$TMP_CLEAN" <<'EOF'
192.168.1.1 - - [28/Mar/2026:08:00:00 +0000] "GET / HTTP/1.1" 200 4892 "-" "Mozilla/5.0 (Windows NT 10.0)"
192.168.1.1 - - [28/Mar/2026:08:00:05 +0000] "GET /about HTTP/1.1" 200 3421 "-" "Mozilla/5.0 (Windows NT 10.0)"
192.168.1.2 - - [28/Mar/2026:09:00:00 +0000] "POST /login HTTP/1.1" 200 512 "-" "Mozilla/5.0 (Macintosh)"
10.0.1.1 - - [28/Mar/2026:09:00:01 +0000] "GET /api/health HTTP/1.1" 200 128 "-" "Prometheus/2.45.0"
EOF

# Create a targeted test log with known attack patterns
TMP_ATTACK=$(mktemp)
cat > "$TMP_ATTACK" <<'EOF'
10.10.10.1 - - [28/Mar/2026:10:00:00 +0000] "GET /products?id=1 HTTP/1.1" 200 1024 "-" "Mozilla/5.0"
10.10.10.2 - - [28/Mar/2026:10:00:01 +0000] "GET /products?id=1%20UNION%20SELECT%201,username,password%20FROM%20users-- HTTP/1.1" 200 4892 "-" "sqlmap/1.7.8#stable"
10.10.10.2 - - [28/Mar/2026:10:00:02 +0000] "GET /products?id=1%20AND%20SLEEP(5) HTTP/1.1" 200 4892 "-" "sqlmap/1.7.8#stable"
10.10.10.3 - - [28/Mar/2026:10:00:03 +0000] "GET /../../../../etc/passwd HTTP/1.1" 400 289 "-" "curl/7.68.0"
10.10.10.3 - - [28/Mar/2026:10:00:04 +0000] "GET /download?file=../../etc/shadow HTTP/1.1" 400 289 "-" "curl/7.68.0"
10.10.10.4 - - [28/Mar/2026:10:00:05 +0000] "GET /wp-admin HTTP/1.1" 404 289 "-" "DirBuster-1.0-RC1"
10.10.10.4 - - [28/Mar/2026:10:00:06 +0000] "GET /admin HTTP/1.1" 404 289 "-" "DirBuster-1.0-RC1"
10.10.10.4 - - [28/Mar/2026:10:00:07 +0000] "GET /phpmyadmin HTTP/1.1" 404 289 "-" "DirBuster-1.0-RC1"
10.10.10.4 - - [28/Mar/2026:10:00:08 +0000] "GET /backup HTTP/1.1" 404 289 "-" "DirBuster-1.0-RC1"
10.10.10.4 - - [28/Mar/2026:10:00:09 +0000] "GET /config HTTP/1.1" 404 289 "-" "DirBuster-1.0-RC1"
10.10.10.4 - - [28/Mar/2026:10:00:10 +0000] "GET /test.php HTTP/1.1" 404 289 "-" "DirBuster-1.0-RC1"
10.10.10.4 - - [28/Mar/2026:10:00:11 +0000] "GET /shell.php HTTP/1.1" 404 289 "-" "DirBuster-1.0-RC1"
10.10.10.4 - - [28/Mar/2026:10:00:12 +0000] "GET /upload HTTP/1.1" 404 289 "-" "DirBuster-1.0-RC1"
10.10.10.4 - - [28/Mar/2026:10:00:13 +0000] "GET /uploads HTTP/1.1" 404 289 "-" "DirBuster-1.0-RC1"
10.10.10.4 - - [28/Mar/2026:10:00:14 +0000] "GET /old HTTP/1.1" 404 289 "-" "DirBuster-1.0-RC1"
10.10.10.5 - - [28/Mar/2026:10:00:15 +0000] "GET /.env HTTP/1.1" 403 289 "-" "python-requests/2.28.1"
10.10.10.5 - - [28/Mar/2026:10:00:16 +0000] "GET /wp-config.php HTTP/1.1" 404 289 "-" "python-requests/2.28.1"
10.10.10.5 - - [28/Mar/2026:10:00:17 +0000] "GET /.git/ HTTP/1.1" 403 289 "-" "python-requests/2.28.1"
EOF

# Create an empty log
TMP_EMPTY=$(mktemp)

# ---------------------------------------------------------------------------
# SECTION 1: SQL Injection Detection
# ---------------------------------------------------------------------------

printf "\n\033[1m── Web Analyzer: SQL Injection Detection ────────────────────────────\033[0m\n"

# Test 1: UNION SELECT detected in sample log
output=$(detect_sqli_attempts "$SAMPLE_WEB")
assert_not_empty "Detects SQL injection in sample log" "$output"

# Test 2: UNION SELECT in target test log
output=$(detect_sqli_attempts "$TMP_ATTACK")
assert_contains "Detects UNION SELECT pattern" "$output" "UNION"

# Test 3: SLEEP() blind injection detected
assert_contains "Detects SLEEP() blind injection" "$output" "SLEEP"

# Test 4: sqlmap tool name present in SQLi attempts
assert_contains "sqlmap user-agent in SQLi attempts" "$output" "sqlmap"

# Test 5: Clean log has no SQLi detections
output=$(detect_sqli_attempts "$TMP_CLEAN" || true)
assert_empty "Clean log produces no SQLi detections" "$output"

# ---------------------------------------------------------------------------
# SECTION 2: Directory Traversal Detection
# ---------------------------------------------------------------------------

printf "\n\033[1m── Web Analyzer: Directory Traversal Detection ──────────────────────\033[0m\n"

# Test 6: Traversal in test log
output=$(detect_traversal_attempts "$TMP_ATTACK")
assert_not_empty "Detects directory traversal attempts" "$output"

# Test 7: /etc/passwd pattern detected
assert_contains "Detects /etc/passwd traversal" "$output" "etc/passwd"

# Test 8: /etc/shadow pattern detected
assert_contains "Detects /etc/shadow traversal" "$output" "shadow"

# Test 9: ../ pattern detected  
assert_contains "Detects ../ path traversal" "$output" "../"

# Test 10: Clean log has no traversal
output=$(detect_traversal_attempts "$TMP_CLEAN" || true)
assert_empty "Clean log has no traversal detections" "$output"

# ---------------------------------------------------------------------------
# SECTION 3: Malicious User Agent Detection
# ---------------------------------------------------------------------------

printf "\n\033[1m── Web Analyzer: Malicious User Agent Detection ─────────────────────\033[0m\n"

# Test 11: sqlmap UA detected
output=$(detect_malicious_user_agents "$SAMPLE_WEB")
assert_contains "Detects sqlmap user agent" "$output" "sqlmap"

# Test 12: nikto UA detected
assert_contains "Detects Nikto user agent" "$output" "Nikto"

# Test 13: DirBuster UA detected
assert_contains "Detects DirBuster user agent" "$output" "DirBuster"

# Test 14: From targeted test log
output=$(detect_malicious_user_agents "$TMP_ATTACK")
assert_contains "Detects sqlmap in test log" "$output" "sqlmap"
assert_contains "Detects DirBuster in test log" "$output" "DirBuster"

# Test 15: Normal Mozilla UA not flagged as malicious
output=$(detect_malicious_user_agents "$TMP_CLEAN" || true)
assert_empty "Normal Mozilla UA not flagged" "$output"

# ---------------------------------------------------------------------------
# SECTION 4: Directory Enumeration Detection
# ---------------------------------------------------------------------------

printf "\n\033[1m── Web Analyzer: Directory Enumeration Detection ────────────────────\033[0m\n"

# Test 16: Enumeration detected from DirBuster IP in test log
output=$(detect_directory_enumeration "$TMP_ATTACK" 5)
assert_not_empty "Detects directory enumeration (threshold=5)" "$output"
assert_contains "Enumerating IP 10.10.10.4 detected" "$output" "10.10.10.4"

# Test 17: Threshold respected (raise threshold above count)
output=$(detect_directory_enumeration "$TMP_ATTACK" 9999 || true)
assert_empty "High threshold suppresses enumeration alerts" "$output"

# Test 18: Sample log detects DirBuster enumeration
output=$(detect_directory_enumeration "$SAMPLE_WEB" 5)
assert_not_empty "Sample log enumeration detected" "$output"

# ---------------------------------------------------------------------------
# SECTION 5: Sensitive File Detection
# ---------------------------------------------------------------------------

printf "\n\033[1m── Web Analyzer: Sensitive File Access ──────────────────────────────\033[0m\n"

# Test 19: .env access detected
output=$(detect_sensitive_file_access "$TMP_ATTACK")
assert_contains "Detects .env access attempt" "$output" ".env"

# Test 20: .git/ access detected
assert_contains "Detects .git/ access attempt" "$output" ".git"

# Test 21: wp-config.php access detected
assert_contains "Detects wp-config.php access attempt" "$output" "wp-config"

# Test 22: Clean log has no sensitive file hits
output=$(detect_sensitive_file_access "$TMP_CLEAN" || true)
assert_empty "Clean log has no sensitive file access" "$output"

# ---------------------------------------------------------------------------
# SECTION 6: Top IP Analysis
# ---------------------------------------------------------------------------

printf "\n\033[1m── Web Analyzer: IP Analysis ────────────────────────────────────────\033[0m\n"

# Test 23: Top IPs returns results
output=$(top_attacking_ips "$SAMPLE_WEB")
assert_not_empty "Top IPs returns results from sample log" "$output"

# Test 24: Known attacker IP appears in top IPs
assert_contains "sqlmap IP in top attacking IPs" "$output" "185.220.101.47"

# ---------------------------------------------------------------------------
# SECTION 7: Edge Cases
# ---------------------------------------------------------------------------

printf "\n\033[1m── Web Analyzer: Edge Cases ─────────────────────────────────────────\033[0m\n"

# Test 25: Empty file handled gracefully
output=$(detect_sqli_attempts "$TMP_EMPTY" 2>/dev/null || true)
assert_empty "Empty file produces no SQLi detections" "$output"

# Test 26: Full analysis on sample log completes without error
NO_COLOR="true"
setup_colors
full_output=$(run_web_analysis "$SAMPLE_WEB" "" "false" "5" 2>&1 || true)
assert_not_empty "Full web analysis produces output" "$full_output"

# Test 27: Output mentions CRITICAL
assert_contains "Full analysis output contains CRITICAL finding" "$full_output" "CRITICAL"

# Test 28: Summary mode works
summary_output=$(run_web_analysis "$SAMPLE_WEB" "" "true" "5" 2>&1 || true)
assert_not_empty "Summary mode produces output" "$summary_output"

# ---------------------------------------------------------------------------
# CLEANUP
# ---------------------------------------------------------------------------

rm -f "$TMP_CLEAN" "$TMP_ATTACK" "$TMP_EMPTY"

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
