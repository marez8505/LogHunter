#!/usr/bin/env bash
# =============================================================================
#  _                _   _             _
# | |    ___   __ _| | | |_   _ _ __ | |_ ___ _ __
# | |   / _ \ / _` | |_| | | | | '_ \| __/ _ \ '__|
# | |__| (_) | (_| |  _  | |_| | | | | ||  __/ |
# |_____\___/ \__, |_| |_|\__,_|_| |_|\__\___|_|
#             |___/
#
# LogHunter - Linux Security Log Analysis Toolkit
# Version: 1.0.0
# Author:  github.com/yourusername
# License: MIT
#
# A comprehensive Bash toolkit for detecting suspicious activity in Linux
# security logs. Designed for incident response, forensic timeline
# reconstruction, and log auditing.
# =============================================================================

set -euo pipefail

# Resolve the true directory of this script (handles symlinks)
LOGHUNTER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly LOGHUNTER_DIR

# Source shared utilities
# shellcheck source=modules/utils.sh
source "${LOGHUNTER_DIR}/modules/utils.sh"

# Source all analyzer modules
# shellcheck source=modules/auth_analyzer.sh
source "${LOGHUNTER_DIR}/modules/auth_analyzer.sh"
# shellcheck source=modules/syslog_analyzer.sh
source "${LOGHUNTER_DIR}/modules/syslog_analyzer.sh"
# shellcheck source=modules/web_analyzer.sh
source "${LOGHUNTER_DIR}/modules/web_analyzer.sh"
# shellcheck source=modules/firewall_analyzer.sh
source "${LOGHUNTER_DIR}/modules/firewall_analyzer.sh"
# shellcheck source=modules/timeline_generator.sh
source "${LOGHUNTER_DIR}/modules/timeline_generator.sh"

# =============================================================================
# VERSION AND BANNER
# =============================================================================

readonly VERSION="1.0.0"

print_banner() {
    printf "${CYAN}${BOLD}"
    cat <<'BANNER'
  _                _   _             _
 | |    ___   __ _| | | |_   _ _ __ | |_ ___ _ __
 | |   / _ \ / _` | |_| | | | | '_ \| __/ _ \ '__|
 | |__| (_) | (_| |  _  | |_| | | | | ||  __/ |
 |_____\___/ \__, |_| |_|\__,_|_| |_|\__\___|_|
             |___/
BANNER
    printf "${RESET}"
    printf "  ${WHITE}Linux Security Log Analysis Toolkit  ${DIM}v%s${RESET}\n" "$VERSION"
    printf "  ${DIM}────────────────────────────────────────────────────${RESET}\n\n"
}

# =============================================================================
# HELP TEXT
# =============================================================================

print_help() {
    print_banner
    cat <<EOF
${BOLD}USAGE:${RESET}
  ./loghunter.sh [OPTIONS] [LOG_FILE]

${BOLD}ANALYSIS MODES:${RESET}
  --auth     <file>     Analyze SSH/auth log for brute force and privilege abuse
  --syslog   <file>     Analyze system log for cron abuse, USB events, kernel alerts
  --web      <file>     Analyze Apache/Nginx access log for web attacks
  --firewall <file>     Analyze UFW/iptables log for port scans
  --timeline            Generate unified incident timeline (use with --logdir or specify each)
  --all                 Run all analyzers (use with --logdir)
  --demo                Run all modules against the bundled sample logs

${BOLD}OPTIONS:${RESET}
  --logdir   <dir>      Directory to auto-discover log files (default: /var/log)
  --output   <dir>      Directory for report output files (default: ./output)
  --summary             Print brief summary instead of full analysis
  --no-color            Disable ANSI color codes
  --threshold <n>       Brute force threshold for auth analysis (default: 5)
  --enum-threshold <n>  404-error threshold for directory enumeration (default: 10)
  --scan-threshold <n>  Unique ports for port scan detection (default: 10)
  --csv                 Export timeline to CSV
  --severity <level>    Filter timeline to: CRITICAL | WARNING | INFO
  --version             Show version
  --help, -h            Show this help

${BOLD}EXAMPLES:${RESET}
  # Interactive menu mode
  ./loghunter.sh

  # Demo mode (uses bundled sample logs)
  ./loghunter.sh --demo

  # Analyze a specific log type
  ./loghunter.sh --auth /var/log/auth.log
  ./loghunter.sh --web /var/log/apache2/access.log --output ./reports
  ./loghunter.sh --firewall /var/log/ufw.log --scan-threshold 5

  # Full analysis of a log directory
  ./loghunter.sh --all --logdir /var/log/ --output ./investigation_$(date +%Y%m%d)

  # Generate timeline only, export CSV
  ./loghunter.sh --timeline --logdir /var/log/ --csv --output ./reports

  # Quick scan with summary
  ./loghunter.sh --auth /var/log/auth.log --summary

  # No-color mode for piping to files
  ./loghunter.sh --all --no-color --logdir /var/log > report.txt

${BOLD}LOG FILE FORMATS:${RESET}
  auth.log:     Debian/Ubuntu (/var/log/auth.log) or RHEL (/var/log/secure)
  syslog:       Debian/Ubuntu (/var/log/syslog) or RHEL (/var/log/messages)
  access.log:   Apache/Nginx Combined Log Format
  firewall.log: UFW (/var/log/ufw.log) or iptables syslog output

${BOLD}SAMPLE LOGS:${RESET}
  Bundled sample logs are in: ${LOGHUNTER_DIR}/sample_logs/
  These contain realistic attack patterns for testing and demonstration.

EOF
}

# =============================================================================
# INTERACTIVE MENU
# =============================================================================

interactive_menu() {
    print_banner

    while true; do
        printf "${BOLD}Select analysis module:${RESET}\n\n"
        printf "  ${CYAN}[1]${RESET} Auth Log Analysis     (SSH brute force, sudo abuse)\n"
        printf "  ${CYAN}[2]${RESET} Syslog Analysis       (cron abuse, USB, kernel events)\n"
        printf "  ${CYAN}[3]${RESET} Web Log Analysis      (SQLi, traversal, scanner detection)\n"
        printf "  ${CYAN}[4]${RESET} Firewall Analysis     (port scans, blocked IPs)\n"
        printf "  ${CYAN}[5]${RESET} Timeline Generator    (unified incident timeline)\n"
        printf "  ${CYAN}[6]${RESET} Full Analysis         (all modules)\n"
        printf "  ${CYAN}[7]${RESET} Demo Mode             (sample logs)\n"
        printf "  ${CYAN}[q]${RESET} Quit\n\n"
        printf "  Enter choice: "
        read -r choice

        case "$choice" in
            1)
                printf "  Auth log path [/var/log/auth.log]: "
                read -r log_path
                log_path="${log_path:-/var/log/auth.log}"
                run_auth_analysis "$log_path"
                ;;
            2)
                printf "  Syslog path [/var/log/syslog]: "
                read -r log_path
                log_path="${log_path:-/var/log/syslog}"
                run_syslog_analysis "$log_path"
                ;;
            3)
                printf "  Web access log path [/var/log/apache2/access.log]: "
                read -r log_path
                log_path="${log_path:-/var/log/apache2/access.log}"
                run_web_analysis "$log_path"
                ;;
            4)
                printf "  Firewall log path [/var/log/ufw.log]: "
                read -r log_path
                log_path="${log_path:-/var/log/ufw.log}"
                run_firewall_analysis "$log_path"
                ;;
            5)
                printf "  Log directory [/var/log/]: "
                read -r log_dir
                log_dir="${log_dir:-/var/log/}"
                local a_log="" s_log="" w_log="" f_log=""
                AUTH_LOG="" SYSLOG_LOG="" WEB_LOG="" FIREWALL_LOG=""
                discover_log_files "$log_dir"
                run_timeline "${AUTH_LOG:-}" "${SYSLOG_LOG:-}" \
                             "${WEB_LOG:-}" "${FIREWALL_LOG:-}"
                ;;
            6)
                printf "  Log directory [/var/log/]: "
                read -r log_dir
                log_dir="${log_dir:-/var/log/}"
                AUTH_LOG="" SYSLOG_LOG="" WEB_LOG="" FIREWALL_LOG=""
                discover_log_files "$log_dir"
                run_full_analysis
                ;;
            7)
                run_demo_mode
                ;;
            q|Q)
                printf "\n  ${DIM}Goodbye.${RESET}\n\n"
                exit 0
                ;;
            *)
                printf "\n  ${RED}Invalid choice.${RESET}\n\n"
                ;;
        esac

        printf "\n"
        printf "  ${DIM}Press ENTER to return to menu...${RESET}"
        read -r
        printf "\n"
    done
}

# =============================================================================
# DEMO MODE
# =============================================================================

run_demo_mode() {
    local sample_dir="${LOGHUNTER_DIR}/sample_logs"

    if [[ ! -d "$sample_dir" ]]; then
        die "Sample logs directory not found: $sample_dir"
    fi

    # Disable errexit for analysis functions — they handle their own errors
    # and use grep/awk pipelines that naturally exit non-zero on no matches
    set +e

    print_header "LOGHUNTER DEMO MODE"
    printf "  ${DIM}Using bundled sample logs from: %s${RESET}\n\n" "$sample_dir"
    printf "  ${YELLOW}These logs contain simulated attack patterns including:${RESET}\n"
    printf "  • SSH brute force (50+ attempts) followed by successful compromise\n"
    printf "  • Reverse shell backdoor installed via cron\n"
    printf "  • USB exfiltration device attached\n"
    printf "  • SQL injection and directory scanning via sqlmap/dirbuster\n"
    printf "  • Port scan of 23 unique ports from a single attacker IP\n\n"

    AUTH_LOG="${sample_dir}/auth.log.sample"
    SYSLOG_LOG="${sample_dir}/syslog.sample"
    WEB_LOG="${sample_dir}/access.log.sample"
    FIREWALL_LOG="${sample_dir}/firewall.log.sample"

    run_full_analysis

    # Also generate timeline
    printf "\n"
    run_timeline "$AUTH_LOG" "$SYSLOG_LOG" "$WEB_LOG" "$FIREWALL_LOG"
}

# =============================================================================
# FULL ANALYSIS
# =============================================================================

# run_full_analysis
# Runs all four analyzers against AUTH_LOG, SYSLOG_LOG, WEB_LOG, FIREWALL_LOG
# globals (must be set before calling).
run_full_analysis() {
    # Detection functions use grep pipelines that may exit non-zero on no match
    set +e
    local output_dir="${OUTPUT_DIR:-}"
    local summary="${SUMMARY_MODE:-false}"
    local bf_thresh="${BRUTE_FORCE_THRESHOLD:-5}"
    local enum_thresh="${ENUM_THRESHOLD:-10}"
    local scan_thresh="${PORT_SCAN_THRESHOLD:-10}"

    local ran_any=false

    if [[ -n "${AUTH_LOG:-}" && -f "${AUTH_LOG}" ]]; then
        run_auth_analysis "$AUTH_LOG" "$output_dir" "$summary" "$bf_thresh"
        ran_any=true
    else
        printf "  ${DIM}Skipping auth analysis (no log file found)${RESET}\n"
    fi

    if [[ -n "${SYSLOG_LOG:-}" && -f "${SYSLOG_LOG}" ]]; then
        run_syslog_analysis "$SYSLOG_LOG" "$output_dir" "$summary"
        ran_any=true
    else
        printf "  ${DIM}Skipping syslog analysis (no log file found)${RESET}\n"
    fi

    if [[ -n "${WEB_LOG:-}" && -f "${WEB_LOG}" ]]; then
        run_web_analysis "$WEB_LOG" "$output_dir" "$summary" "$enum_thresh"
        ran_any=true
    else
        printf "  ${DIM}Skipping web analysis (no log file found)${RESET}\n"
    fi

    if [[ -n "${FIREWALL_LOG:-}" && -f "${FIREWALL_LOG}" ]]; then
        run_firewall_analysis "$FIREWALL_LOG" "$output_dir" "$summary" "$scan_thresh"
        ran_any=true
    else
        printf "  ${DIM}Skipping firewall analysis (no log file found)${RESET}\n"
    fi

    if [[ "$ran_any" == "false" ]]; then
        die "No log files found. Check --logdir path or specify individual files."
    fi
}

# =============================================================================
# ARGUMENT PARSING
# =============================================================================

# Globals with defaults
AUTH_LOG=""
SYSLOG_LOG=""
WEB_LOG=""
FIREWALL_LOG=""
OUTPUT_DIR="./output"
SUMMARY_MODE="false"
DEMO_MODE="false"
TIMELINE_MODE="false"
ALL_MODE="false"
LOG_DIR=""
EXPORT_CSV="false"
SEVERITY_FILTER=""
OVERRIDE_BF_THRESH=""
OVERRIDE_ENUM_THRESH=""
OVERRIDE_SCAN_THRESH=""

parse_args() {
    local mode_set=false

    if [[ $# -eq 0 ]]; then
        # No arguments: enter interactive menu
        interactive_menu
        exit 0
    fi

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --auth)
                AUTH_LOG="${2:?'--auth requires a file path'}"
                mode_set=true
                shift 2
                ;;
            --syslog)
                SYSLOG_LOG="${2:?'--syslog requires a file path'}"
                mode_set=true
                shift 2
                ;;
            --web)
                WEB_LOG="${2:?'--web requires a file path'}"
                mode_set=true
                shift 2
                ;;
            --firewall)
                FIREWALL_LOG="${2:?'--firewall requires a file path'}"
                mode_set=true
                shift 2
                ;;
            --timeline)
                TIMELINE_MODE="true"
                mode_set=true
                shift
                ;;
            --all)
                ALL_MODE="true"
                mode_set=true
                shift
                ;;
            --demo)
                DEMO_MODE="true"
                mode_set=true
                shift
                ;;
            --logdir)
                LOG_DIR="${2:?'--logdir requires a directory path'}"
                shift 2
                ;;
            --output)
                OUTPUT_DIR="${2:?'--output requires a directory path'}"
                shift 2
                ;;
            --summary)
                SUMMARY_MODE="true"
                shift
                ;;
            --no-color)
                NO_COLOR="true"
                setup_colors  # Re-initialize with no-color
                shift
                ;;
            --threshold)
                OVERRIDE_BF_THRESH="${2:?'--threshold requires a number'}"
                shift 2
                ;;
            --enum-threshold)
                OVERRIDE_ENUM_THRESH="${2:?'--enum-threshold requires a number'}"
                shift 2
                ;;
            --scan-threshold)
                OVERRIDE_SCAN_THRESH="${2:?'--scan-threshold requires a number'}"
                shift 2
                ;;
            --csv)
                EXPORT_CSV="true"
                shift
                ;;
            --severity)
                SEVERITY_FILTER="${2:?'--severity requires CRITICAL|WARNING|INFO'}"
                shift 2
                ;;
            --version)
                printf "LogHunter v%s\n" "$VERSION"
                exit 0
                ;;
            --help|-h)
                print_help
                exit 0
                ;;
            *)
                printf "${RED}Unknown option: %s${RESET}\n" "$1" >&2
                printf "Run './loghunter.sh --help' for usage.\n" >&2
                exit 1
                ;;
        esac
    done

    # Apply threshold overrides if provided
    [[ -n "$OVERRIDE_BF_THRESH"   ]] && BRUTE_FORCE_THRESHOLD="$OVERRIDE_BF_THRESH"
    [[ -n "$OVERRIDE_ENUM_THRESH" ]] && ENUM_THRESHOLD="$OVERRIDE_ENUM_THRESH"
    [[ -n "$OVERRIDE_SCAN_THRESH" ]] && PORT_SCAN_THRESHOLD="$OVERRIDE_SCAN_THRESH"

    # If --logdir provided, discover log files
    if [[ -n "$LOG_DIR" ]]; then
        if [[ ! -d "$LOG_DIR" ]]; then
            die "Log directory not found: $LOG_DIR"
        fi
        discover_log_files "$LOG_DIR"
    fi

    # Execute based on parsed flags
    if [[ "$DEMO_MODE" == "true" ]]; then
        run_demo_mode
        exit 0
    fi

    if [[ "$ALL_MODE" == "true" ]]; then
        print_banner
        run_full_analysis
        # Also generate timeline in --all mode
        printf "\n"
        run_timeline "${AUTH_LOG:-}" "${SYSLOG_LOG:-}" \
                     "${WEB_LOG:-}" "${FIREWALL_LOG:-}" \
                     "$OUTPUT_DIR" "$EXPORT_CSV" "$SEVERITY_FILTER"
        exit 0
    fi

    if [[ "$TIMELINE_MODE" == "true" ]]; then
        print_banner
        run_timeline "${AUTH_LOG:-}" "${SYSLOG_LOG:-}" \
                     "${WEB_LOG:-}" "${FIREWALL_LOG:-}" \
                     "$OUTPUT_DIR" "$EXPORT_CSV" "$SEVERITY_FILTER"
        exit 0
    fi

    # Individual module execution
    print_banner

    local ran=false

    if [[ -n "$AUTH_LOG" ]]; then
        run_auth_analysis "$AUTH_LOG" "$OUTPUT_DIR" "$SUMMARY_MODE" \
            "${BRUTE_FORCE_THRESHOLD:-5}"
        ran=true
    fi

    if [[ -n "$SYSLOG_LOG" ]]; then
        run_syslog_analysis "$SYSLOG_LOG" "$OUTPUT_DIR" "$SUMMARY_MODE"
        ran=true
    fi

    if [[ -n "$WEB_LOG" ]]; then
        run_web_analysis "$WEB_LOG" "$OUTPUT_DIR" "$SUMMARY_MODE" \
            "${ENUM_THRESHOLD:-10}"
        ran=true
    fi

    if [[ -n "$FIREWALL_LOG" ]]; then
        run_firewall_analysis "$FIREWALL_LOG" "$OUTPUT_DIR" "$SUMMARY_MODE" \
            "${PORT_SCAN_THRESHOLD:-10}"
        ran=true
    fi

    if [[ "$ran" == "false" ]]; then
        # No specific module selected but args were present (e.g., just --output)
        interactive_menu
    fi
}

# =============================================================================
# ENTRYPOINT
# =============================================================================

main() {
    parse_args "$@"
}

main "$@"
