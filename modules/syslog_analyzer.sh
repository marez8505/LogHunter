#!/usr/bin/env bash
# =============================================================================
# syslog_analyzer.sh - System Log Analyzer
# =============================================================================
# Parses /var/log/syslog (Debian/Ubuntu) or /var/log/messages (RHEL/CentOS)
# for the following threat categories:
#   - Malicious or unexpected cron job additions
#   - Reverse shell indicators in cron commands
#   - USB device connections (potential data exfiltration vector)
#   - Kernel security events (OOM kills, segfaults, audit denials)
#   - Suspicious service start/stop anomalies
#   - Outbound connection attempts in cron entries
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=modules/utils.sh
source "${SCRIPT_DIR}/utils.sh"

# =============================================================================
# CONSTANTS
# =============================================================================

# Patterns that indicate reverse shell or command-and-control in cron
readonly REVERSE_SHELL_PATTERNS='(/dev/tcp|/dev/udp|bash -i|nc |ncat |socat |python.*socket|perl.*socket|mkfifo|0>&1|>&[0-9])'

# USB vendor IDs associated with common removable storage (informational)
readonly USB_STORAGE_KEYWORDS='Mass Storage|USB device|usb-storage|sd[a-z]: sd[a-z][0-9]'

# =============================================================================
# HELP
# =============================================================================

syslog_help() {
    cat <<'EOF'
syslog_analyzer.sh - System Log Analyzer

USAGE:
  loghunter.sh --syslog <log_file> [--output <dir>] [--summary]

OPTIONS:
  --summary     Print concise summary only
  --output DIR  Write findings to DIR/syslog_report.txt

DETECTIONS:
  - Cron job modifications (crontab edits with BEGIN/REPLACE/END EDIT)
  - Reverse shell patterns in cron commands (/dev/tcp, bash -i, nc, etc.)
  - USB device connections (potential data exfiltration)
  - OOM Killer activations (possible resource exhaustion attack)
  - Kernel segfaults (potential exploitation attempts)
  - AppArmor/SELinux denial events
  - Suspicious service restarts

EXAMPLE:
  ./loghunter.sh --syslog /var/log/syslog
  ./loghunter.sh --syslog sample_logs/syslog.sample --output ./reports
EOF
}

# =============================================================================
# DETECTION FUNCTIONS
# =============================================================================

# detect_cron_modifications <log_file>
# Finds crontab EDIT events indicating someone modified root or user cron jobs.
detect_cron_modifications() {
    local log_file="$1"

    grep -E "crontab\[" "$log_file" \
        | grep -E "BEGIN EDIT|REPLACE|END EDIT"
}

# detect_reverse_shell_cron <log_file>
# Searches executed CRON commands for reverse shell indicators.
detect_reverse_shell_cron() {
    local log_file="$1"

    grep -E "^.* CRON\[" "$log_file" \
        | grep "CMD" \
        | grep -E "$REVERSE_SHELL_PATTERNS"
}

# detect_usb_connections <log_file>
# Identifies USB device plug-in events from kernel messages.
detect_usb_connections() {
    local log_file="$1"

    grep -E "kernel:.*usb [0-9]+-[0-9]+: (new|New USB device|USB disconnect)" "$log_file" \
        | grep -v "disconnect" \
        | head -50
}

# detect_usb_storage <log_file>
# Specifically detects USB mass storage devices being attached.
detect_usb_storage() {
    local log_file="$1"

    grep -E "kernel:.*(usb-storage|Mass Storage|USB Mass Storage)" "$log_file" \
        | head -20
}

# detect_oom_kills <log_file>
# Finds Out-of-Memory killer events. Repeated OOM kills can indicate
# a resource exhaustion or denial-of-service condition.
detect_oom_kills() {
    local log_file="$1"

    grep -E "kernel:.*Out of memory:|kernel:.*Killed process" "$log_file"
}

# detect_kernel_segfaults <log_file>
# Extracts segfault entries. May indicate exploitation attempts.
detect_kernel_segfaults() {
    local log_file="$1"

    grep -E "kernel:.*segfault at" "$log_file" | head -20
}

# detect_apparmor_denials <log_file>
# Finds AppArmor DENIED entries, which may indicate containment of an attack.
detect_apparmor_denials() {
    local log_file="$1"

    grep -E 'kernel:.*apparmor="DENIED"' "$log_file" | head -20
}

# detect_service_anomalies <log_file>
# Looks for unexpected service stops, failures, and rapid restarts.
detect_service_anomalies() {
    local log_file="$1"

    grep -E "systemd\[1\]:.*\.(service|mount|socket):.*(failed|Failed|Stopped unexpectedly|exit-code)" \
        "$log_file" | head -20
}

# summarize_cron_executions <log_file>
# Counts unique cron commands and shows frequency. Helps identify newly added jobs.
summarize_cron_executions() {
    local log_file="$1"

    grep -E "CRON\[.*\]: \(" "$log_file" \
        | grep "CMD" \
        | sed 's/.*CMD (\(.*\))/\1/' \
        | sort \
        | uniq -c \
        | sort -rn \
        | head -20
}

# =============================================================================
# REPORT GENERATION
# =============================================================================

# run_syslog_analysis <log_file> [output_dir] [summary_only]
run_syslog_analysis() {
    local log_file="$1"
    local output_dir="${2:-}"
    local summary_only="${3:-false}"

    validate_log_file "$log_file" || return 1

    local total_lines
    total_lines=$(wc -l < "$log_file")

    print_header "SYSLOG ANALYSIS  ·  $(basename "$log_file")"
    printf "  ${DIM}File: %s${RESET}\n" "$log_file"
    printf "  ${DIM}Lines: %s${RESET}\n\n" "$(format_number "$total_lines")"

    # ------------------------------------------------------------------
    # Section 1: Cron Modifications
    # ------------------------------------------------------------------
    print_section "Cron Job Modifications"

    local cron_mods
    cron_mods=$(detect_cron_modifications "$log_file" || true)
    if [[ -z "$cron_mods" ]]; then
        print_finding "OK" "No cron modification events detected"
    else
        local mod_count
        mod_count=$(echo "$cron_mods" | wc -l)
        print_finding "WARNING" "$mod_count cron modification event(s) detected"
        echo "$cron_mods" | while IFS= read -r mline; do
            printf "    ${YELLOW}%s${RESET}\n" "$mline"
        done
        increment_warning
    fi

    # ------------------------------------------------------------------
    # Section 2: Reverse Shell in Cron
    # ------------------------------------------------------------------
    print_section "Reverse Shell / C2 Indicators in Cron"

    local rev_shell
    rev_shell=$(detect_reverse_shell_cron "$log_file" || true)
    if [[ -z "$rev_shell" ]]; then
        print_finding "OK" "No reverse shell patterns found in cron commands"
    else
        local rs_count
        rs_count=$(echo "$rev_shell" | wc -l)
        print_finding "CRITICAL" "$rs_count reverse shell execution(s) detected in cron!"
        echo "$rev_shell" | while IFS= read -r rsline; do
            printf "    ${RED}${BOLD}%s${RESET}\n" "$rsline"
        done
        increment_critical
    fi

    # ------------------------------------------------------------------
    # Section 3: USB Device Activity
    # ------------------------------------------------------------------
    print_section "USB Device Connections"

    local usb_connections
    usb_connections=$(detect_usb_connections "$log_file" || true)
    local usb_storage
    usb_storage=$(detect_usb_storage "$log_file" || true)

    if [[ -z "$usb_connections" && -z "$usb_storage" ]]; then
        print_finding "OK" "No USB device connections detected"
    else
        if [[ -n "$usb_connections" ]]; then
            local usb_count
            usb_count=$(echo "$usb_connections" | wc -l)
            print_finding "WARNING" "$usb_count USB device plug-in event(s) detected (possible data exfiltration vector)"
            if [[ "$summary_only" != "true" ]]; then
                echo "$usb_connections" | head -5 | while IFS= read -r uline; do
                    printf "    ${YELLOW}%s${RESET}\n" "$uline"
                done
            fi
            increment_warning
        fi
        if [[ -n "$usb_storage" ]]; then
            print_finding "WARNING" "USB mass storage device detected — review file transfer activity"
            if [[ "$summary_only" != "true" ]]; then
                echo "$usb_storage" | head -3 | while IFS= read -r usline; do
                    printf "    ${YELLOW}%s${RESET}\n" "$usline"
                done
            fi
        fi
    fi

    # ------------------------------------------------------------------
    # Section 4: OOM Killer Events
    # ------------------------------------------------------------------
    print_section "Out-of-Memory Killer Events"

    local oom_events
    oom_events=$(detect_oom_kills "$log_file" || true)
    if [[ -z "$oom_events" ]]; then
        print_finding "OK" "No OOM killer events"
    else
        local oom_count
        oom_count=$(echo "$oom_events" | wc -l)
        print_finding "WARNING" "$oom_count OOM kill event(s) — possible resource exhaustion"
        if [[ "$summary_only" != "true" ]]; then
            echo "$oom_events" | while IFS= read -r ooline; do
                printf "    ${YELLOW}%s${RESET}\n" "$ooline"
            done
        fi
        increment_warning
    fi

    # ------------------------------------------------------------------
    # Section 5: Kernel Segfaults
    # ------------------------------------------------------------------
    print_section "Kernel Segfaults"

    local segfaults
    segfaults=$(detect_kernel_segfaults "$log_file" || true)
    if [[ -z "$segfaults" ]]; then
        print_finding "OK" "No kernel segfaults detected"
    else
        local sf_count
        sf_count=$(echo "$segfaults" | wc -l)
        print_finding "WARNING" "$sf_count segfault(s) detected — may indicate exploitation attempts"
        if [[ "$summary_only" != "true" ]]; then
            echo "$segfaults" | while IFS= read -r sfline; do
                printf "    ${DIM}%s${RESET}\n" "$sfline"
            done
        fi
        increment_warning
    fi

    # ------------------------------------------------------------------
    # Section 6: AppArmor / SELinux Denials
    # ------------------------------------------------------------------
    print_section "MAC Security Framework Denials"

    local aa_denials
    aa_denials=$(detect_apparmor_denials "$log_file" || true)
    if [[ -z "$aa_denials" ]]; then
        print_finding "INFO" "No AppArmor DENIED events"
    else
        local aa_count
        aa_count=$(echo "$aa_denials" | wc -l)
        print_finding "INFO" "$aa_count AppArmor denial(s) — containment may be working"
        if [[ "$summary_only" != "true" ]]; then
            echo "$aa_denials" | head -5 | while IFS= read -r aaline; do
                printf "    ${DIM}%s${RESET}\n" "$aaline"
            done
        fi
        increment_info
    fi

    # ------------------------------------------------------------------
    # Section 7: Service Anomalies
    # ------------------------------------------------------------------
    print_section "Service Failure Events"

    local svc_anom
    svc_anom=$(detect_service_anomalies "$log_file" || true)
    if [[ -z "$svc_anom" ]]; then
        print_finding "OK" "No unexpected service failures"
    else
        local svc_count
        svc_count=$(echo "$svc_anom" | wc -l)
        print_finding "WARNING" "$svc_count service failure event(s)"
        if [[ "$summary_only" != "true" ]]; then
            echo "$svc_anom" | while IFS= read -r svline; do
                printf "    ${DIM}%s${RESET}\n" "$svline"
            done
        fi
        increment_warning
    fi

    # ------------------------------------------------------------------
    # Section 8: Cron Command Summary
    # ------------------------------------------------------------------
    if [[ "$summary_only" != "true" ]]; then
        print_section "Cron Command Execution Summary"
        local cron_summary
        cron_summary=$(summarize_cron_executions "$log_file" || true)
        if [[ -z "$cron_summary" ]]; then
            print_finding "INFO" "No cron executions found"
        else
            print_table_header "Executions" "Command" ""
            while IFS=' ' read -r count cmd; do
                printf "  %-10s %s\n" "$count" "$cmd"
            done <<< "$cron_summary"
        fi
    fi

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------
    print_summary_counts

    # Optional file output
    if [[ -n "$output_dir" ]]; then
        validate_output_dir "$output_dir" || return 1
        local report_file="${output_dir}/syslog_report.txt"
        {
            write_report_header "$report_file" "Syslog Analyzer"
            echo "Log file: $log_file"
            echo ""
            echo "=== CRON MODIFICATIONS ==="
            detect_cron_modifications "$log_file" || echo "None"
            echo ""
            echo "=== REVERSE SHELL IN CRON ==="
            detect_reverse_shell_cron "$log_file" || echo "None"
            echo ""
            echo "=== USB CONNECTIONS ==="
            detect_usb_connections "$log_file" || echo "None"
            echo ""
            echo "=== OOM EVENTS ==="
            detect_oom_kills "$log_file" || echo "None"
        } > "$report_file"
        printf "\n  ${GREEN}Report written to: %s${RESET}\n" "$report_file"
    fi
}

# Direct execution support
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    if [[ "$1" == "--help" || "$1" == "-h" ]]; then
        syslog_help
        exit 0
    fi
    if [[ -z "$1" ]]; then
        syslog_help
        exit 1
    fi
    run_syslog_analysis "$1" "${2:-}" "${3:-false}"
fi
