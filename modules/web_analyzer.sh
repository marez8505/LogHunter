#!/usr/bin/env bash
# =============================================================================
# web_analyzer.sh - Web Access Log Analyzer
# =============================================================================
# Parses Apache/Nginx access logs in Combined Log Format to detect:
#   - SQL injection attempts (UNION, SELECT, DROP, OR 1=1, sleep(), etc.)
#   - Directory traversal attacks (../, /etc/passwd, /etc/shadow)
#   - Malicious user agents (sqlmap, nikto, dirbuster, masscan, etc.)
#   - Directory enumeration (mass 404/403 responses from single IP)
#   - Top attacking IPs by request volume and error rate
#   - Sensitive file access attempts (.env, .git, wp-config.php, etc.)
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=modules/utils.sh
source "${SCRIPT_DIR}/utils.sh"

# =============================================================================
# CONSTANTS
# =============================================================================

# Minimum 4xx responses from a single IP to flag as directory enumeration
readonly ENUM_THRESHOLD=10

# SQL injection keyword patterns (URL-encoded and plain)
# Covers common SQLi signatures seen in real attack traffic
readonly SQLI_PATTERN='(UNION|union).*(SELECT|select)|SELECT.*FROM|DROP.*TABLE|INSERT.*INTO|UPDATE.*SET|OR\s+1\s*=\s*1|OR\s+%271|%27\s*OR|sleep\([0-9]+\)|SLEEP\([0-9]+\)|benchmark\(|BENCHMARK\(|WAITFOR\s+DELAY|extractvalue\(|updatexml\(|information_schema|0x[0-9a-fA-F]{4,}|CHAR\([0-9]'

# Directory traversal patterns
readonly TRAVERSAL_PATTERN='(\.\./|%2e%2e%2f|%252e%252e|\.\.\\|%2e%2e\\|/etc/passwd|/etc/shadow|/etc/hosts|/proc/self|/windows/system32|boot\.ini|win\.ini)'

# Known malicious or scanning user agents
readonly MALICIOUS_UA_PATTERN='(sqlmap|nikto|dirbuster|dirb|masscan|nmap|nuclei|gobuster|wfuzz|hydra|medusa|burpsuite|BurpSuite|ZAP|w3af|acunetix|netsparker|appscan|webinspect|vega|openvas|metasploit|havij|pangolin|python-requests/[0-2]\.[0-9]\.|Go-http-client|zgrab|shodan|censys|python-urllib|libwww-perl|wget/|curl/[0-7]\.[0-9]|scanner|crawl|spider)'

# Sensitive files that should never be publicly accessible
readonly SENSITIVE_FILES='(\.env|\.git/|\.htaccess|\.htpasswd|wp-config\.php|config\.php|database\.yml|secrets\.yml|id_rsa|\.pem|\.key|backup\.sql|dump\.sql|phpinfo\.php|web\.config|\.DS_Store|Thumbs\.db|\.svn/|\.hg/)'

# =============================================================================
# HELP
# =============================================================================

web_help() {
    cat <<'EOF'
web_analyzer.sh - Apache/Nginx Access Log Analyzer

USAGE:
  loghunter.sh --web <log_file> [--output <dir>] [--summary] [--enum-threshold N]

OPTIONS:
  --enum-threshold N   Min 4xx responses to flag directory enumeration (default: 10)
  --summary            Print concise summary only
  --output DIR         Write findings to DIR/web_report.txt

LOG FORMAT:
  Combined Log Format (Apache/Nginx default):
  IP - - [date] "METHOD /path HTTP/1.x" status bytes "referer" "user-agent"

DETECTIONS:
  - SQL injection attempts (UNION SELECT, sleep(), OR 1=1, etc.)
  - Directory traversal (../, /etc/passwd, /etc/shadow)
  - Malicious scanner user agents (sqlmap, nikto, dirbuster, etc.)
  - Directory/file enumeration (mass 404s from single IP)
  - Sensitive file access attempts (.env, .git, wp-config.php)
  - Top attacking IP addresses

EXAMPLE:
  ./loghunter.sh --web /var/log/apache2/access.log
  ./loghunter.sh --web sample_logs/access.log.sample --enum-threshold 5
EOF
}

# =============================================================================
# PARSING HELPER
# =============================================================================

# get_field <line> <field_num>
# Splits Combined Log Format line into positional fields.
# Field layout: 1=IP 2=- 3=- 4+5=[date] 6=request 7=status 8=bytes 9=referer 10=ua
# We use awk for reliable parsing.

# extract_ip_from_log <line>
extract_ip_from_log() {
    echo "$1" | awk '{print $1}'
}

# extract_status_from_log <line>
extract_status_from_log() {
    echo "$1" | awk '{print $9}'
}

# =============================================================================
# DETECTION FUNCTIONS
# =============================================================================

# detect_sqli_attempts <log_file>
# Returns lines containing SQL injection signatures.
detect_sqli_attempts() {
    local log_file="$1"
    grep -iE "$SQLI_PATTERN" "$log_file"
}

# detect_traversal_attempts <log_file>
# Returns lines containing path traversal signatures.
detect_traversal_attempts() {
    local log_file="$1"
    grep -iE "$TRAVERSAL_PATTERN" "$log_file"
}

# detect_malicious_user_agents <log_file>
# Returns lines with known scanner / attack tool user agents.
detect_malicious_user_agents() {
    local log_file="$1"
    grep -iE "$MALICIOUS_UA_PATTERN" "$log_file"
}

# detect_sensitive_file_access <log_file>
# Returns requests targeting sensitive configuration / backup files.
detect_sensitive_file_access() {
    local log_file="$1"
    grep -iE "$SENSITIVE_FILES" "$log_file"
}

# detect_directory_enumeration <log_file> <threshold>
# Finds IPs generating >= threshold 404/403 responses (directory brute-forcing).
detect_directory_enumeration() {
    local log_file="$1"
    local threshold="${2:-$ENUM_THRESHOLD}"

    # Extract IP from lines with 404 or 403 status
    awk '$9 == "404" || $9 == "403" {print $1}' "$log_file" \
        | sort \
        | uniq -c \
        | sort -rn \
        | awk -v t="$threshold" '$1 >= t {print $1, $2}'
}

# top_attacking_ips <log_file>
# Lists the top 15 IPs by total request count (all methods/statuses).
top_attacking_ips() {
    local log_file="$1"
    awk '{print $1}' "$log_file" \
        | sort \
        | uniq -c \
        | sort -rn \
        | head -15
}

# http_status_summary <log_file>
# Aggregates HTTP response codes to reveal anomalous patterns.
http_status_summary() {
    local log_file="$1"
    awk '{print $9}' "$log_file" \
        | grep -E '^[0-9]{3}$' \
        | sort \
        | uniq -c \
        | sort -rn
}

# top_attacked_endpoints <log_file>
# Finds most frequently requested URLs (excluding normal static assets).
top_attacked_endpoints() {
    local log_file="$1"
    awk '{print $7}' "$log_file" \
        | grep -v '\.\(css\|js\|png\|jpg\|gif\|ico\|woff\|svg\)' \
        | sort \
        | uniq -c \
        | sort -rn \
        | head -20
}

# summarize_malicious_ua_tools <log_file>
# Extracts and counts unique scanner tool names from user agents.
summarize_malicious_ua_tools() {
    local log_file="$1"
    grep -iE "$MALICIOUS_UA_PATTERN" "$log_file" \
        | awk -F'"' '{print $6}' \
        | grep -oiE '(sqlmap|nikto|dirbuster|dirb|masscan|nmap|nuclei|gobuster|wfuzz|hydra|burpsuite|ZAP|acunetix|netsparker|zgrab|shodan|censys|python-requests|Go-http-client|libwww-perl|wget|curl)[^ "]*' \
        | sort \
        | uniq -c \
        | sort -rn
}

# =============================================================================
# REPORT GENERATION
# =============================================================================

# run_web_analysis <log_file> [output_dir] [summary_only] [enum_threshold]
run_web_analysis() {
    local log_file="$1"
    local output_dir="${2:-}"
    local summary_only="${3:-false}"
    local enum_threshold="${4:-$ENUM_THRESHOLD}"

    validate_log_file "$log_file" || return 1

    local total_lines
    total_lines=$(wc -l < "$log_file")
    local total_requests
    total_requests=$(grep -cE '^[0-9]' "$log_file" || echo "0")

    print_header "WEB ACCESS LOG ANALYSIS  ·  $(basename "$log_file")"
    printf "  ${DIM}File: %s${RESET}\n" "$log_file"
    printf "  ${DIM}Lines: %s  |  Requests: %s${RESET}\n\n" \
        "$(format_number "$total_lines")" "$(format_number "$total_requests")"

    # ------------------------------------------------------------------
    # Section 1: SQL Injection Attempts
    # ------------------------------------------------------------------
    print_section "SQL Injection Attempts"

    local sqli_lines
    sqli_lines=$(detect_sqli_attempts "$log_file" || true)
    if [[ -z "$sqli_lines" ]]; then
        print_finding "OK" "No SQL injection patterns detected"
    else
        local sqli_count
        sqli_count=$(echo "$sqli_lines" | wc -l)
        # Count unique source IPs
        local sqli_ips
        sqli_ips=$(echo "$sqli_lines" | awk '{print $1}' | sort -u | wc -l)
        print_finding "CRITICAL" "$sqli_count SQL injection attempt(s) from $sqli_ips unique IP(s)"
        increment_critical

        # Show unique attacking IPs with counts
        print_table_header "Source IP" "Attempts" ""
        echo "$sqli_lines" | awk '{print $1}' | sort | uniq -c | sort -rn | head -10 | \
            while IFS=' ' read -r cnt ip; do
                printf "  ${RED}%-25s${RESET} %s\n" "$ip" "$cnt"
            done

        if [[ "$summary_only" != "true" ]]; then
            printf "\n  ${DIM}Sample requests:${RESET}\n"
            echo "$sqli_lines" | head -5 | while IFS= read -r sline; do
                printf "    ${DIM}%s${RESET}\n" "$sline"
            done
        fi
    fi

    # ------------------------------------------------------------------
    # Section 2: Directory Traversal
    # ------------------------------------------------------------------
    print_section "Directory Traversal Attempts"

    local traversal_lines
    traversal_lines=$(detect_traversal_attempts "$log_file" || true)
    if [[ -z "$traversal_lines" ]]; then
        print_finding "OK" "No directory traversal patterns detected"
    else
        local trav_count
        trav_count=$(echo "$traversal_lines" | wc -l)
        local trav_ips
        trav_ips=$(echo "$traversal_lines" | awk '{print $1}' | sort -u | wc -l)
        print_finding "CRITICAL" "$trav_count traversal attempt(s) from $trav_ips unique IP(s)"
        increment_critical

        if [[ "$summary_only" != "true" ]]; then
            echo "$traversal_lines" | head -8 | while IFS= read -r tline; do
                printf "    ${RED}%s${RESET}\n" "$tline"
            done
        fi
    fi

    # ------------------------------------------------------------------
    # Section 3: Malicious User Agents
    # ------------------------------------------------------------------
    print_section "Malicious / Scanner User Agents"

    local mal_ua_lines
    mal_ua_lines=$(detect_malicious_user_agents "$log_file" || true)
    if [[ -z "$mal_ua_lines" ]]; then
        print_finding "OK" "No known malicious user agents detected"
    else
        local ua_count
        ua_count=$(echo "$mal_ua_lines" | wc -l)
        local ua_ips
        ua_ips=$(echo "$mal_ua_lines" | awk '{print $1}' | sort -u | wc -l)
        print_finding "CRITICAL" "$ua_count request(s) from scanner/attack tools across $ua_ips IP(s)"
        increment_critical

        # Show which tools were detected
        local tool_summary
        tool_summary=$(summarize_malicious_ua_tools "$log_file" || true)
        if [[ -n "$tool_summary" ]]; then
            printf "\n  ${BOLD}Detected tools:${RESET}\n"
            while IFS=' ' read -r cnt tool; do
                printf "  ${RED}%-25s${RESET} %s requests\n" "$tool" "$cnt"
            done <<< "$tool_summary"
        fi
    fi

    # ------------------------------------------------------------------
    # Section 4: Directory Enumeration (mass 4xx)
    # ------------------------------------------------------------------
    print_section "Directory/File Enumeration (Mass 404/403)"

    local enum_ips
    enum_ips=$(detect_directory_enumeration "$log_file" "$enum_threshold" || true)
    if [[ -z "$enum_ips" ]]; then
        print_finding "OK" "No directory enumeration detected (threshold: $enum_threshold errors)"
    else
        print_finding "WARNING" "Directory enumeration detected from the following IPs:"
        print_table_header "Source IP" "4xx Count" ""
        while IFS=' ' read -r cnt ip; do
            printf "  ${YELLOW}%-25s${RESET} %s\n" "$ip" "$cnt"
        done <<< "$enum_ips"
        increment_warning
    fi

    # ------------------------------------------------------------------
    # Section 5: Sensitive File Access
    # ------------------------------------------------------------------
    print_section "Sensitive File Access Attempts"

    local sens_lines
    sens_lines=$(detect_sensitive_file_access "$log_file" || true)
    if [[ -z "$sens_lines" ]]; then
        print_finding "OK" "No sensitive file access attempts"
    else
        local sens_count
        sens_count=$(echo "$sens_lines" | wc -l)
        print_finding "WARNING" "$sens_count sensitive file request(s) detected"
        increment_warning

        if [[ "$summary_only" != "true" ]]; then
            # Show the requested paths grouped
            echo "$sens_lines" | awk '{print $7}' | sort | uniq -c | sort -rn | head -10 | \
                while IFS=' ' read -r cnt path; do
                    printf "  ${YELLOW}%-5s${RESET} %s\n" "$cnt" "$path"
                done
        fi
    fi

    # ------------------------------------------------------------------
    # Section 6: HTTP Status Summary
    # ------------------------------------------------------------------
    if [[ "$summary_only" != "true" ]]; then
        print_section "HTTP Response Code Distribution"
        local status_sum
        status_sum=$(http_status_summary "$log_file" || true)
        if [[ -n "$status_sum" ]]; then
            local max_count
            max_count=$(echo "$status_sum" | head -1 | awk '{print $1}')
            while IFS=' ' read -r cnt code; do
                local bar
                bar=$(bar_chart "$cnt" "$max_count" 25)
                printf "  %s  %-6s  %s\n" "$bar" "$code" "$cnt"
            done <<< "$status_sum"
        fi
    fi

    # ------------------------------------------------------------------
    # Section 7: Top IPs
    # ------------------------------------------------------------------
    print_section "Top IP Addresses by Request Volume"

    local top_ips
    top_ips=$(top_attacking_ips "$log_file" || true)
    if [[ -n "$top_ips" ]]; then
        print_table_header "Source IP" "Requests" ""
        local max_req
        max_req=$(echo "$top_ips" | head -1 | awk '{print $1}')
        while IFS=' ' read -r cnt ip; do
            local bar
            bar=$(bar_chart "$cnt" "$max_req" 15)
            printf "  %-25s %-8s %b\n" "$ip" "$cnt" "$bar"
        done <<< "$top_ips"
    fi

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------
    print_summary_counts

    # Optional file output
    if [[ -n "$output_dir" ]]; then
        validate_output_dir "$output_dir" || return 1
        local report_file="${output_dir}/web_report.txt"
        {
            write_report_header "$report_file" "Web Access Log Analyzer"
            echo "Log file: $log_file"
            echo "Total lines: $total_lines"
            echo ""
            echo "=== SQL INJECTION ATTEMPTS ==="
            detect_sqli_attempts "$log_file" || echo "None"
            echo ""
            echo "=== DIRECTORY TRAVERSAL ==="
            detect_traversal_attempts "$log_file" || echo "None"
            echo ""
            echo "=== MALICIOUS USER AGENTS ==="
            detect_malicious_user_agents "$log_file" | head -20 || echo "None"
            echo ""
            echo "=== SENSITIVE FILE ACCESS ==="
            detect_sensitive_file_access "$log_file" || echo "None"
        } > "$report_file"
        printf "\n  ${GREEN}Report written to: %s${RESET}\n" "$report_file"
    fi
}

# Direct execution support
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    if [[ "$1" == "--help" || "$1" == "-h" ]]; then
        web_help
        exit 0
    fi
    if [[ -z "$1" ]]; then
        web_help
        exit 1
    fi
    run_web_analysis "$1" "${2:-}" "${3:-false}" "${4:-$ENUM_THRESHOLD}"
fi
