#!/usr/bin/env bash
# =============================================================================
# auth_analyzer.sh - SSH and Authentication Log Analyzer
# =============================================================================
# Analyzes /var/log/auth.log (Debian/Ubuntu) or /var/log/secure (RHEL/CentOS)
# for the following threat categories:
#   - SSH brute force attacks (multiple failures from same IP)
#   - Successful logins after repeated failures (likely credential compromise)
#   - Privilege escalation via sudo and su
#   - Unusual login times (outside business hours)
#   - Account creation and deletion events
# =============================================================================

# Source shared utilities if not already loaded
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=modules/utils.sh
source "${SCRIPT_DIR}/utils.sh"

# =============================================================================
# CONSTANTS
# =============================================================================

# Number of failures from a single IP before it is considered a brute force
readonly BRUTE_FORCE_THRESHOLD=5

# Hour range considered "business hours" (24h clock: 8=08:00, 18=18:00)
readonly BUSINESS_HOURS_START=8
readonly BUSINESS_HOURS_END=18

# =============================================================================
# HELP
# =============================================================================

auth_help() {
    cat <<'EOF'
auth_analyzer.sh - SSH & Authentication Log Analyzer

USAGE:
  loghunter.sh --auth <log_file> [--output <dir>] [--summary] [--threshold N]

OPTIONS:
  --threshold N   Override brute force threshold (default: 5 failures)
  --summary       Print concise summary only
  --output DIR    Write findings to DIR/auth_report.txt

DETECTIONS:
  - Brute force SSH attempts (>= threshold failures from same source IP)
  - Successful logins following brute force (credential compromise indicator)
  - Privilege escalation: sudo and su events
  - New user account creation and deletion
  - Logins outside business hours (08:00-18:00)
  - Invalid user login attempts

EXAMPLE:
  ./loghunter.sh --auth /var/log/auth.log --threshold 10
  ./loghunter.sh --auth sample_logs/auth.log.sample
EOF
}

# =============================================================================
# DETECTION FUNCTIONS
# =============================================================================

# detect_brute_force <log_file> <threshold>
# Extracts IPs with >= threshold failed SSH login attempts.
# Outputs: count IP
detect_brute_force() {
    local log_file="$1"
    local threshold="${2:-$BRUTE_FORCE_THRESHOLD}"

    grep -E "Failed password|Invalid user" "$log_file" \
        | grep -oE "from [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+" \
        | awk '{print $2}' \
        | sort \
        | uniq -c \
        | sort -rn \
        | awk -v t="$threshold" '$1 >= t {print $1, $2}'
}

# detect_successful_after_failure <log_file> <brute_force_ips_file>
# Cross-references brute force IPs with successful logins.
# Argument brute_force_ips_file is a file containing one IP per line.
detect_successful_after_failure() {
    local log_file="$1"
    local bf_ips_file="$2"

    # For each known brute-force IP, check if there is a subsequent success
    while IFS= read -r ip; do
        local success
        success=$(grep "Accepted" "$log_file" | grep "$ip")
        if [[ -n "$success" ]]; then
            echo "$ip"
            echo "$success" | head -3
        fi
    done < "$bf_ips_file"
}

# detect_sudo_events <log_file>
# Extracts all sudo command executions, highlighting unusual ones.
# Prints: timestamp user command
detect_sudo_events() {
    local log_file="$1"

    grep "sudo:" "$log_file" \
        | grep "COMMAND=" \
        | awk '{
            # Extract key fields from the sudo log format:
            # "Month Day HH:MM:SS host sudo: user : ... COMMAND=/path"
            timestamp = $1" "$2" "$3
            # Find the user field (before the colon before PWD=)
            for (i=1; i<=NF; i++) {
                if ($i ~ /^[A-Za-z0-9_-]+$/ && $(i+1) == ":") {
                    user = $i
                }
                if ($i ~ /^COMMAND=/) {
                    cmd = substr($i, 9)
                    # Append remaining args
                    for (j=i+1; j<=NF; j++) cmd = cmd" "$j
                }
            }
            print timestamp" | user="user" | cmd="cmd
        }'
}

# detect_su_events <log_file>
# Extracts successful su (switch user) events.
detect_su_events() {
    local log_file="$1"

    grep -E "su\[" "$log_file" \
        | grep -E "Successful su|pam_unix\(su" \
        | grep -v "session opened\|session closed" \
        | head -50
}

# detect_off_hours_logins <log_file>
# Flags successful SSH logins outside BUSINESS_HOURS_START..BUSINESS_HOURS_END.
detect_off_hours_logins() {
    local log_file="$1"

    grep "Accepted" "$log_file" | while IFS= read -r line; do
        # Extract hour from timestamp "Mar 28 HH:MM:SS"
        local hour
        hour=$(echo "$line" | awk '{split($3,t,":"); print t[1]+0}')
        if [[ "$hour" -lt "$BUSINESS_HOURS_START" || "$hour" -ge "$BUSINESS_HOURS_END" ]]; then
            echo "$line"
        fi
    done
}

# detect_account_changes <log_file>
# Finds user account creation and deletion events.
detect_account_changes() {
    local log_file="$1"

    grep -E "useradd|userdel|usermod|new user:|delete user" "$log_file"
}

# detect_invalid_user_attempts <log_file>
# Lists usernames attempted that do not exist on the system.
# Returns top 20 by frequency.
detect_invalid_user_attempts() {
    local log_file="$1"

    grep "Invalid user" "$log_file" \
        | grep -oE "Invalid user [^ ]+ " \
        | awk '{print $3}' \
        | sort \
        | uniq -c \
        | sort -rn \
        | head -20
}

# count_failed_by_ip <log_file>
# Returns all IPs with any failed attempts, sorted by count desc.
count_failed_by_ip() {
    local log_file="$1"

    grep -E "Failed password|Invalid user" "$log_file" \
        | grep -oE "from [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+" \
        | awk '{print $2}' \
        | sort \
        | uniq -c \
        | sort -rn \
        | head -20
}

# =============================================================================
# REPORT GENERATION
# =============================================================================

# run_auth_analysis <log_file> [output_dir] [summary_only] [threshold]
# Main entry point for auth log analysis. Prints findings to stdout
# and optionally writes a plain-text report.
run_auth_analysis() {
    local log_file="$1"
    local output_dir="${2:-}"
    local summary_only="${3:-false}"
    local threshold="${4:-$BRUTE_FORCE_THRESHOLD}"

    # Validate the log file before proceeding
    validate_log_file "$log_file" || return 1

    local total_lines
    total_lines=$(wc -l < "$log_file")

    print_header "AUTH LOG ANALYSIS  ·  $(basename "$log_file")"
    printf "  ${DIM}File: %s${RESET}\n" "$log_file"
    printf "  ${DIM}Lines: %s  |  Brute-force threshold: %d failures${RESET}\n\n" \
        "$(format_number "$total_lines")" "$threshold"

    # ------------------------------------------------------------------
    # Section 1: Brute Force Detection
    # ------------------------------------------------------------------
    print_section "SSH Brute Force Detection"

    local tmp_bf_ips
    tmp_bf_ips=$(mktemp)
    local bf_results
    bf_results=$(detect_brute_force "$log_file" "$threshold" || true)

    if [[ -z "$bf_results" ]]; then
        print_finding "OK" "No brute force attempts detected (threshold: $threshold)"
    else
        local attacker_count=0
        print_table_header "Source IP" "Attempts" "Private?"
        while IFS=' ' read -r count ip; do
            local private_flag=""
            is_private_ip "$ip" && private_flag="${GREEN}(internal)${RESET}" || private_flag="${RED}(external)${RESET}"
            printf "  ${RED}%-25s${RESET} %-20s %b\n" "$ip" "$count" "$private_flag"
            echo "$ip" >> "$tmp_bf_ips"
            (( attacker_count++ )) || true
            increment_critical
        done <<< "$bf_results"
        printf "\n"
        print_finding "CRITICAL" "Brute force detected from $attacker_count unique IP(s)"
    fi

    # ------------------------------------------------------------------
    # Section 2: Successful Logins After Brute Force
    # ------------------------------------------------------------------
    print_section "Post-Brute-Force Successful Logins"

    if [[ ! -s "$tmp_bf_ips" ]]; then
        print_finding "OK" "No brute force IPs to cross-reference"
    else
        local compromise_found=false
        while IFS= read -r ip; do
            local success_lines
            success_lines=$(grep "Accepted" "$log_file" | grep "$ip" || true)
            if [[ -n "$success_lines" ]]; then
                compromise_found=true
                print_finding "CRITICAL" "POSSIBLE COMPROMISE: Successful login from known brute-force IP: $ip"
                echo "$success_lines" | while IFS= read -r sline; do
                    printf "    ${DIM}%s${RESET}\n" "$sline"
                done
                increment_critical
            fi
        done < "$tmp_bf_ips"
        if [[ "$compromise_found" == "false" ]]; then
            print_finding "OK" "No successful logins from brute-force IPs"
        fi
    fi
    rm -f "$tmp_bf_ips"

    # ------------------------------------------------------------------
    # Section 3: All Failed Login IPs (top 20)
    # ------------------------------------------------------------------
    if [[ "$summary_only" != "true" ]]; then
        print_section "Top Failed Login Sources"
        local failed_summary
        failed_summary=$(count_failed_by_ip "$log_file" || true)
        if [[ -z "$failed_summary" ]]; then
            print_finding "OK" "No failed logins recorded"
        else
            print_table_header "Source IP" "Failures" ""
            while IFS=' ' read -r count ip; do
                printf "  %-25s %s\n" "$ip" "$count"
            done <<< "$failed_summary"
        fi
    fi

    # ------------------------------------------------------------------
    # Section 4: Sudo / Privilege Escalation Events
    # ------------------------------------------------------------------
    print_section "Privilege Escalation (sudo/su)"

    local sudo_events
    sudo_events=$(detect_sudo_events "$log_file" || true)
    if [[ -z "$sudo_events" ]]; then
        print_finding "INFO" "No sudo events found"
    else
        local sudo_count
        sudo_count=$(echo "$sudo_events" | wc -l)
        print_finding "INFO" "Found $sudo_count sudo execution(s)"

        # Flag suspicious sudo commands (shell, wget, curl, nc)
        local suspicious_sudo
        suspicious_sudo=$(echo "$sudo_events" | grep -E "/bin/bash|/bin/sh|wget|curl|nc |ncat|python|perl|ruby" || true)
        if [[ -n "$suspicious_sudo" ]]; then
            print_finding "CRITICAL" "Suspicious sudo command(s) detected:"
            echo "$suspicious_sudo" | while IFS= read -r sline; do
                printf "    ${RED}%s${RESET}\n" "$sline"
            done
            increment_critical
        fi

        if [[ "$summary_only" != "true" ]]; then
            printf "\n"
            echo "$sudo_events" | head -20 | while IFS= read -r sline; do
                printf "    ${DIM}%s${RESET}\n" "$sline"
            done
        fi
    fi

    # su events
    local su_events
    su_events=$(detect_su_events "$log_file" || true)
    if [[ -n "$su_events" ]]; then
        local su_count
        su_count=$(echo "$su_events" | wc -l)
        print_finding "WARNING" "Found $su_count su (switch user) event(s)"
        if [[ "$summary_only" != "true" ]]; then
            echo "$su_events" | head -10 | while IFS= read -r sline; do
                printf "    ${DIM}%s${RESET}\n" "$sline"
            done
        fi
        increment_warning
    fi

    # ------------------------------------------------------------------
    # Section 5: Account Creation / Deletion
    # ------------------------------------------------------------------
    print_section "Account Modification Events"

    local account_events
    account_events=$(detect_account_changes "$log_file" || true)
    if [[ -z "$account_events" ]]; then
        print_finding "OK" "No account creation or deletion events"
    else
        local acct_count
        acct_count=$(echo "$account_events" | wc -l)
        print_finding "WARNING" "$acct_count account modification event(s) detected"
        echo "$account_events" | while IFS= read -r aline; do
            # UID=0 in useradd is suspicious (backdoor account at root)
            if echo "$aline" | grep -q "UID=0"; then
                printf "    $(label_critical) ${RED}%s${RESET}\n" "$aline"
                increment_critical
            else
                printf "    ${DIM}%s${RESET}\n" "$aline"
                increment_warning
            fi
        done
    fi

    # ------------------------------------------------------------------
    # Section 6: Off-Hours Logins
    # ------------------------------------------------------------------
    print_section "After-Hours Login Activity (outside 08:00-18:00)"

    local offhours
    offhours=$(detect_off_hours_logins "$log_file" || true)
    if [[ -z "$offhours" ]]; then
        print_finding "OK" "No after-hours logins detected"
    else
        local oh_count
        oh_count=$(echo "$offhours" | wc -l)
        print_finding "WARNING" "$oh_count login(s) outside business hours"
        if [[ "$summary_only" != "true" ]]; then
            echo "$offhours" | while IFS= read -r ohline; do
                printf "    ${YELLOW}%s${RESET}\n" "$ohline"
            done
        fi
        increment_warning
    fi

    # ------------------------------------------------------------------
    # Section 7: Invalid Username Attempts
    # ------------------------------------------------------------------
    if [[ "$summary_only" != "true" ]]; then
        print_section "Top Invalid Usernames Attempted"
        local inv_users
        inv_users=$(detect_invalid_user_attempts "$log_file" || true)
        if [[ -z "$inv_users" ]]; then
            print_finding "OK" "No invalid user attempts found"
        else
            print_table_header "Username" "Attempts" ""
            while IFS=' ' read -r count user; do
                printf "  %-25s %s\n" "$user" "$count"
            done <<< "$inv_users"
        fi
    fi

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------
    print_summary_counts

    # ------------------------------------------------------------------
    # Optional: write report to file
    # ------------------------------------------------------------------
    if [[ -n "$output_dir" ]]; then
        validate_output_dir "$output_dir" || return 1
        local report_file="${output_dir}/auth_report.txt"
        {
            write_report_header "$report_file" "Auth Log Analyzer"
            echo "Log file: $log_file"
            echo "Total lines: $total_lines"
            echo ""
            echo "=== BRUTE FORCE IPs ==="
            detect_brute_force "$log_file" "$threshold" || echo "None detected"
            echo ""
            echo "=== ACCOUNT CHANGES ==="
            detect_account_changes "$log_file" || echo "None detected"
            echo ""
            echo "=== SUDO EVENTS ==="
            detect_sudo_events "$log_file" || echo "None detected"
            echo ""
            echo "=== OFF-HOURS LOGINS ==="
            detect_off_hours_logins "$log_file" || echo "None detected"
        } > "$report_file"
        printf "\n  ${GREEN}Report written to: %s${RESET}\n" "$report_file"
    fi
}

# Allow this module to be run directly
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    if [[ "$1" == "--help" || "$1" == "-h" ]]; then
        auth_help
        exit 0
    fi
    if [[ -z "$1" ]]; then
        auth_help
        exit 1
    fi
    run_auth_analysis "$1" "${2:-}" "${3:-false}" "${4:-$BRUTE_FORCE_THRESHOLD}"
fi
