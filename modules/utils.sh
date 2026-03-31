#!/usr/bin/env bash
# =============================================================================
# utils.sh - Shared utilities for LogHunter
# =============================================================================
# Provides: color output, logging, validation, formatting helpers
# All other modules source this file first.
# =============================================================================

# Guard against double-sourcing
[[ -n "${_LOGHUNTER_UTILS_LOADED:-}" ]] && return 0
_LOGHUNTER_UTILS_LOADED=1

# =============================================================================
# COLOR DEFINITIONS
# =============================================================================
# These are conditionally set based on NO_COLOR flag or non-TTY output.

setup_colors() {
    if [[ "${NO_COLOR:-false}" == "true" ]] || [[ ! -t 1 ]]; then
        # No color mode: all codes are empty strings
        RED=''
        GREEN=''
        YELLOW=''
        BLUE=''
        MAGENTA=''
        CYAN=''
        WHITE=''
        BOLD=''
        DIM=''
        RESET=''
        BG_RED=''
        BG_YELLOW=''
        BG_GREEN=''
    else
        RED='\033[0;31m'
        GREEN='\033[0;32m'
        YELLOW='\033[1;33m'
        BLUE='\033[0;34m'
        MAGENTA='\033[0;35m'
        CYAN='\033[0;36m'
        WHITE='\033[1;37m'
        BOLD='\033[1m'
        DIM='\033[2m'
        RESET='\033[0m'
        BG_RED='\033[41m'
        BG_YELLOW='\033[43m'
        BG_GREEN='\033[42m'
    fi
    export RED GREEN YELLOW BLUE MAGENTA CYAN WHITE BOLD DIM RESET BG_RED BG_YELLOW BG_GREEN
}

# Initialize colors on source
setup_colors

# =============================================================================
# SEVERITY LABELS
# =============================================================================

label_critical() { printf "${BG_RED}${WHITE}${BOLD} CRITICAL ${RESET}"; }
label_warning()  { printf "${YELLOW}${BOLD}[WARNING]${RESET}"; }
label_info()     { printf "${CYAN}[INFO]${RESET}"; }
label_ok()       { printf "${GREEN}[OK]${RESET}"; }

# =============================================================================
# PRINT HELPERS
# =============================================================================

# print_header <title>
# Prints a decorated section header
print_header() {
    local title="$1"
    local width=70
    local line
    line=$(printf '%*s' "$width" '' | tr ' ' '═')
    printf "\n${CYAN}${BOLD}%s${RESET}\n" "$line"
    printf "${CYAN}${BOLD}  %-$((width-2))s${RESET}\n" "$title"
    printf "${CYAN}${BOLD}%s${RESET}\n\n" "$line"
}

# print_section <title>
# Prints a subsection header
print_section() {
    local title="$1"
    printf "\n${BLUE}${BOLD}── %s ${RESET}${DIM}%s${RESET}\n" "$title" \
        "$(printf '%*s' "$((60 - ${#title}))" '' | tr ' ' '─')"
}

# print_finding <severity> <message>
# severity: CRITICAL | WARNING | INFO | OK
print_finding() {
    local severity="$1"
    local message="$2"
    case "$severity" in
        CRITICAL) printf "  $(label_critical) ${RED}%s${RESET}\n" "$message" ;;
        WARNING)  printf "  $(label_warning) ${YELLOW}%s${RESET}\n" "$message" ;;
        INFO)     printf "  $(label_info) %s\n" "$message" ;;
        OK)       printf "  $(label_ok) ${GREEN}%s${RESET}\n" "$message" ;;
    esac
}

# print_table_row <col1> <col2> <col3>
# Simple two-column table row with fixed widths
print_table_row() {
    printf "  ${WHITE}%-25s${RESET} %-20s %s\n" "$1" "$2" "$3"
}

# print_table_header <col1> <col2> <col3>
print_table_header() {
    printf "  ${BOLD}%-25s %-20s %s${RESET}\n" "$1" "$2" "$3"
    printf "  %s\n" "$(printf '%*s' 65 '' | tr ' ' '-')"
}

# =============================================================================
# LOGGING
# =============================================================================

# Internal log function
# Usage: _log <level> <message>
_log() {
    local level="$1"
    local message="$2"
    local timestamp
    timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    printf "[%s] [%-8s] %s\n" "$timestamp" "$level" "$message" >&2
}

log_info()    { _log "INFO"    "$1"; }
log_warn()    { _log "WARNING" "$1"; }
log_error()   { _log "ERROR"   "$1"; }
log_debug()   { [[ "${DEBUG:-false}" == "true" ]] && _log "DEBUG" "$1"; }

# die <message> [exit_code]
# Print error message and exit
die() {
    local message="$1"
    local code="${2:-1}"
    printf "${RED}${BOLD}[ERROR]${RESET} %s\n" "$message" >&2
    exit "$code"
}

# =============================================================================
# FILE VALIDATION
# =============================================================================

# validate_log_file <path>
# Returns 0 if file exists, is readable, and is non-empty
validate_log_file() {
    local path="$1"
    if [[ -z "$path" ]]; then
        log_error "No log file path provided"
        return 1
    fi
    if [[ ! -f "$path" ]]; then
        log_error "File not found: $path"
        return 1
    fi
    if [[ ! -r "$path" ]]; then
        log_error "File not readable: $path (check permissions)"
        return 1
    fi
    if [[ ! -s "$path" ]]; then
        log_warn "File is empty: $path"
        return 1
    fi
    return 0
}

# validate_output_dir <path>
# Ensures output directory exists, creating it if necessary
validate_output_dir() {
    local dir="$1"
    if [[ -z "$dir" ]]; then
        log_error "No output directory specified"
        return 1
    fi
    if [[ ! -d "$dir" ]]; then
        mkdir -p "$dir" || { log_error "Cannot create output directory: $dir"; return 1; }
        log_info "Created output directory: $dir"
    fi
    if [[ ! -w "$dir" ]]; then
        log_error "Output directory not writable: $dir"
        return 1
    fi
    return 0
}

# =============================================================================
# FORMATTING UTILITIES
# =============================================================================

# format_number <number>
# Adds comma separators to large numbers
format_number() {
    printf "%d" "$1" | sed ':a;s/\B[0-9]\{3\}\>/,&/;ta'
}

# format_timestamp <epoch>
# Converts epoch seconds to human-readable datetime
format_timestamp() {
    date -d "@$1" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || \
    date -r  "$1" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || \
    echo "$1"
}

# get_timestamp
# Returns current timestamp for log entries
get_timestamp() {
    date '+%Y-%m-%d %H:%M:%S'
}

# percent <part> <total>
# Computes percentage, returns "0.0" on division by zero
percent() {
    local part="$1"
    local total="$2"
    if [[ "$total" -eq 0 ]]; then
        echo "0.0"
    else
        awk "BEGIN { printf \"%.1f\", ($part/$total)*100 }"
    fi
}

# bar_chart <value> <max> <width>
# Returns an ASCII bar chart segment
bar_chart() {
    local value="$1"
    local max="$2"
    local width="${3:-30}"
    local filled=0
    if [[ "$max" -gt 0 ]]; then
        filled=$(( value * width / max ))
    fi
    local bar
    bar=$(printf '%*s' "$filled" '' | tr ' ' '█')
    local empty
    empty=$(printf '%*s' "$((width - filled))" '' | tr ' ' '░')
    printf "${GREEN}%s${DIM}%s${RESET}" "$bar" "$empty"
}

# =============================================================================
# REPORT OUTPUT HELPERS
# =============================================================================

# write_report_header <output_file> <title>
# Writes a plain-text report header to a file
write_report_header() {
    local output_file="$1"
    local title="$2"
    local timestamp
    timestamp=$(get_timestamp)
    cat >> "$output_file" <<EOF
================================================================================
  LogHunter Security Analysis Report
  Module: $title
  Generated: $timestamp
  Host: $(hostname)
================================================================================

EOF
}

# append_finding_to_report <output_file> <severity> <message>
append_finding_to_report() {
    local output_file="$1"
    local severity="$2"
    local message="$3"
    printf "[%-8s] %s\n" "$severity" "$message" >> "$output_file"
}

# =============================================================================
# PROGRESS INDICATOR
# =============================================================================

# show_spinner <pid>
# Shows a spinner while a background process runs
show_spinner() {
    local pid="$1"
    local delay=0.1
    local spinstr='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'
    local i=0
    while kill -0 "$pid" 2>/dev/null; do
        local char="${spinstr:$i:1}"
        printf " ${CYAN}%s${RESET} Analyzing..." "$char"
        sleep "$delay"
        printf "\r"
        i=$(( (i + 1) % ${#spinstr} ))
    done
    printf "   \r"
}

# =============================================================================
# IP ADDRESS UTILITIES
# =============================================================================

# is_private_ip <ip>
# Returns 0 if IP is in RFC1918 private range
is_private_ip() {
    local ip="$1"
    local IFS='.'
    read -ra octets <<< "$ip"
    if [[ ${#octets[@]} -ne 4 ]]; then
        return 1
    fi
    local a="${octets[0]}" b="${octets[1]}"
    # 10.0.0.0/8
    [[ "$a" -eq 10 ]] && return 0
    # 172.16.0.0/12
    [[ "$a" -eq 172 && "$b" -ge 16 && "$b" -le 31 ]] && return 0
    # 192.168.0.0/16
    [[ "$a" -eq 192 && "$b" -eq 168 ]] && return 0
    return 1
}

# is_valid_ip <ip>
# Returns 0 if the string looks like a valid IPv4 address
is_valid_ip() {
    local ip="$1"
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local IFS='.'
    read -ra octets <<< "$ip"
    for octet in "${octets[@]}"; do
        [[ "$octet" -ge 0 && "$octet" -le 255 ]] || return 1
    done
    return 0
}

# geoip_lookup <ip>
# Attempts to get country for an IP using ip-api.com (free tier, no key required)
geoip_lookup() {
    local ip="$1"
    if ! command -v curl &>/dev/null; then
        echo "N/A (curl not found)"
        return
    fi
    local result
    result=$(curl -s --max-time 3 "http://ip-api.com/json/${ip}?fields=country,city,isp" 2>/dev/null) || {
        echo "N/A (lookup failed)"
        return
    }
    local country city
    country=$(echo "$result" | grep -o '"country":"[^"]*"' | cut -d'"' -f4)
    city=$(echo "$result"    | grep -o '"city":"[^"]*"'    | cut -d'"' -f4)
    if [[ -n "$country" ]]; then
        echo "${city:+$city, }$country"
    else
        echo "Unknown"
    fi
}

# =============================================================================
# SUMMARY COUNTER
# =============================================================================
# Global counters for summary display
TOTAL_CRITICAL=0
TOTAL_WARNING=0
TOTAL_INFO=0

increment_critical() { (( TOTAL_CRITICAL++ )) || true; }
increment_warning()  { (( TOTAL_WARNING++  )) || true; }
increment_info()     { (( TOTAL_INFO++     )) || true; }

print_summary_counts() {
    printf "\n${BOLD}Finding Summary:${RESET}\n"
    printf "  ${RED}Critical: %d${RESET}\n"  "$TOTAL_CRITICAL"
    printf "  ${YELLOW}Warnings: %d${RESET}\n" "$TOTAL_WARNING"
    printf "  ${CYAN}Info:     %d${RESET}\n"  "$TOTAL_INFO"
}
