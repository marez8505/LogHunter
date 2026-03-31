#!/usr/bin/env bash
# =============================================================================
# timeline_generator.sh - Unified Incident Timeline Generator
# =============================================================================
# Merges security events from auth, syslog, web, and firewall logs into
# a single chronological timeline. Each event is tagged with:
#   - Timestamp (normalized to YYYY-MM-DD HH:MM:SS)
#   - Source (AUTH | SYSLOG | WEB | FIREWALL)
#   - Severity (CRITICAL | WARNING | INFO)
#   - Description
#
# Output: colored terminal display + optional CSV and text report files.
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=modules/utils.sh
source "${SCRIPT_DIR}/utils.sh"

# =============================================================================
# HELP
# =============================================================================

timeline_help() {
    cat <<'EOF'
timeline_generator.sh - Unified Incident Timeline

USAGE:
  loghunter.sh --timeline --logdir <dir> [--output <dir>] [--csv]
  loghunter.sh --timeline --auth <f> --syslog <f> --web <f> --firewall <f>

OPTIONS:
  --logdir DIR     Directory containing standard log files (auto-discovers)
  --output DIR     Write timeline to DIR/timeline.txt and DIR/timeline.csv
  --csv            Export CSV even without --output (writes to ./output/)
  --severity LVL   Filter to CRITICAL | WARNING | INFO (default: all)

AUTO-DISCOVERY:
  When --logdir is set, looks for:
    auth.log or auth.log.sample
    syslog or syslog.sample
    access.log or access.log.sample
    ufw.log, firewall.log, or firewall.log.sample

EXAMPLE:
  ./loghunter.sh --timeline --logdir /var/log/
  ./loghunter.sh --timeline --logdir sample_logs/ --output ./reports/ --csv
EOF
}

# =============================================================================
# EVENT COLLECTION
# =============================================================================
# Events are stored in a temporary file as tab-separated:
#   sortable_timestamp \t source \t severity \t description
# We use a single temp file so all sources can be merged and sorted.

# add_event <tmp_file> <timestamp> <source> <severity> <description>
add_event() {
    local tmp_file="$1"
    local timestamp="$2"
    local source="$3"
    local severity="$4"
    local description="$5"
    printf "%s\t%s\t%s\t%s\n" "$timestamp" "$source" "$severity" "$description" \
        >> "$tmp_file"
}

# normalize_syslog_timestamp <syslog_date_field>
# Converts "Mar 28 14:23:35" to "2026-03-28 14:23:35"
# We assume the current year if the log doesn't contain it.
normalize_syslog_timestamp() {
    local month_str="$1"
    local day="$2"
    local time="$3"
    local year
    year=$(date +%Y)

    # Convert month abbreviation to number
    local month_num
    case "$month_str" in
        Jan) month_num="01" ;; Feb) month_num="02" ;; Mar) month_num="03" ;;
        Apr) month_num="04" ;; May) month_num="05" ;; Jun) month_num="06" ;;
        Jul) month_num="07" ;; Aug) month_num="08" ;; Sep) month_num="09" ;;
        Oct) month_num="10" ;; Nov) month_num="11" ;; Dec) month_num="12" ;;
        *) month_num="01" ;;
    esac

    # Zero-pad day
    printf "%s-%s-%02d %s" "$year" "$month_num" "$((10#$day))" "$time"
}

# normalize_apache_timestamp <apache_date>
# Converts "28/Mar/2026:14:23:35 +0000" to "2026-03-28 14:23:35"
normalize_apache_timestamp() {
    local raw="$1"
    # raw = [28/Mar/2026:14:23:35 +0000]
    # Remove brackets
    raw="${raw//[/}"
    raw="${raw//]/}"
    local day month year time
    IFS='/:' read -r day month year time _ <<< "$raw"
    local month_num
    case "$month" in
        Jan) month_num="01" ;; Feb) month_num="02" ;; Mar) month_num="03" ;;
        Apr) month_num="04" ;; May) month_num="05" ;; Jun) month_num="06" ;;
        Jul) month_num="07" ;; Aug) month_num="08" ;; Sep) month_num="09" ;;
        Oct) month_num="10" ;; Nov) month_num="11" ;; Dec) month_num="12" ;;
        *) month_num="01" ;;
    esac
    printf "%s-%s-%02d %s" "$year" "$month_num" "$((10#$day))" "$time"
}

# =============================================================================
# AUTH LOG EVENT EXTRACTION
# =============================================================================

# extract_auth_events <log_file> <tmp_file>
# Pulls high-signal events from auth.log into the timeline.
extract_auth_events() {
    local log_file="$1"
    local tmp_file="$2"

    [[ -f "$log_file" ]] || return 0

    while IFS= read -r line; do
        local month day time ts desc severity

        # Parse syslog prefix: Month Day HH:MM:SS host process
        read -r month day time _ _ <<< "$line"
        ts=$(normalize_syslog_timestamp "$month" "$day" "$time")

        # Brute force / failed login
        if echo "$line" | grep -qE "Failed password|Invalid user"; then
            local ip
            ip=$(echo "$line" | grep -oE "from [0-9.]+" | awk '{print $2}' || true)
            local user
            user=$(echo "$line" | grep -oE "(Invalid user [^ ]+|for [^ ]+ from)" | head -1 || true)
            desc="[AUTH] Failed SSH login - $user from $ip"
            severity="WARNING"

        # Successful login
        elif echo "$line" | grep -q "Accepted"; then
            local method user ip
            method=$(echo "$line" | grep -oE "Accepted (password|publickey)" | awk '{print $2}' || true)
            user=$(echo "$line" | grep -oE "for [^ ]+" | head -1 | awk '{print $2}' || true)
            ip=$(echo "$line" | grep -oE "from [0-9.]+" | awk '{print $2}' || true)
            desc="[AUTH] Successful SSH login ($method) - user=$user from=$ip"
            severity="INFO"

        # Suspicious sudo - shell execution
        elif echo "$line" | grep -qE "sudo:.*COMMAND=" && \
             echo "$line" | grep -qE "/bin/bash|/bin/sh|wget|curl"; then
            desc="[AUTH] SUSPICIOUS sudo: $line"
            severity="CRITICAL"

        # Normal sudo
        elif echo "$line" | grep -qE "sudo:.*COMMAND="; then
            local cmd
            cmd=$(echo "$line" | grep -oE "COMMAND=.*" | head -1 || true)
            desc="[AUTH] Sudo execution: $cmd"
            severity="INFO"

        # Account creation (especially UID=0)
        elif echo "$line" | grep -qE "useradd|new user:"; then
            if echo "$line" | grep -q "UID=0"; then
                desc="[AUTH] BACKDOOR ACCOUNT CREATED with UID=0: $line"
                severity="CRITICAL"
            else
                desc="[AUTH] New user account created: $line"
                severity="WARNING"
            fi

        # Account deletion
        elif echo "$line" | grep -qE "userdel|delete user"; then
            desc="[AUTH] User account deleted: $line"
            severity="WARNING"

        # su events
        elif echo "$line" | grep -qE "su\[.*\]: Successful su"; then
            desc="[AUTH] su (switch user) event: $line"
            severity="WARNING"
        else
            continue
        fi

        add_event "$tmp_file" "$ts" "AUTH" "$severity" "$desc"

    done < "$log_file"
}

# =============================================================================
# SYSLOG EVENT EXTRACTION
# =============================================================================

extract_syslog_events() {
    local log_file="$1"
    local tmp_file="$2"

    [[ -f "$log_file" ]] || return 0

    while IFS= read -r line; do
        local month day time ts desc severity

        read -r month day time _ _ <<< "$line"
        ts=$(normalize_syslog_timestamp "$month" "$day" "$time")

        # Reverse shell in cron
        if echo "$line" | grep -qE "CRON.*CMD" && \
           echo "$line" | grep -qE '/dev/tcp|/dev/udp|bash -i|nc |0>&1'; then
            desc="[SYSLOG] REVERSE SHELL via cron: $(echo "$line" | grep -oE 'CMD \(.*\)' | head -1 || true)"
            severity="CRITICAL"

        # Cron modification
        elif echo "$line" | grep -qE "crontab\[.*\] \(root\) (BEGIN|REPLACE|END) EDIT"; then
            desc="[SYSLOG] Crontab modified by root"
            severity="WARNING"

        # USB storage attached
        elif echo "$line" | grep -qE "kernel.*usb-storage.*USB Mass Storage"; then
            desc="[SYSLOG] USB mass storage device attached (possible data exfiltration)"
            severity="WARNING"

        # OOM kill
        elif echo "$line" | grep -q "Out of memory: Kill process"; then
            local proc
            proc=$(echo "$line" | grep -oE "Kill process [0-9]+ \([^)]+\)" | head -1 || true)
            desc="[SYSLOG] OOM killer activated: $proc"
            severity="WARNING"

        # Kernel segfault
        elif echo "$line" | grep -q "segfault at"; then
            desc="[SYSLOG] Kernel segfault detected (possible exploitation attempt)"
            severity="WARNING"

        # AppArmor denial
        elif echo "$line" | grep -q 'apparmor="DENIED"'; then
            desc="[SYSLOG] AppArmor DENIED: $(echo "$line" | grep -oE 'profile="[^"]*".*name="[^"]*"' | head -1 || true)"
            severity="INFO"

        else
            continue
        fi

        add_event "$tmp_file" "$ts" "SYSLOG" "$severity" "$desc"

    done < "$log_file"
}

# =============================================================================
# WEB LOG EVENT EXTRACTION
# =============================================================================

extract_web_events() {
    local log_file="$1"
    local tmp_file="$2"

    [[ -f "$log_file" ]] || return 0

    while IFS= read -r line; do
        local ts desc severity

        # Extract Apache timestamp from field 4: [28/Mar/2026:14:23:35 +0000]
        local raw_ts
        raw_ts=$(echo "$line" | awk '{print $4}')
        ts=$(normalize_apache_timestamp "$raw_ts")

        local ip status request ua
        ip=$(echo "$line" | awk '{print $1}')
        status=$(echo "$line" | awk '{print $9}')
        request=$(echo "$line" | awk '{print $7}')
        ua=$(echo "$line" | awk -F'"' '{print $6}')

        # SQL injection
        if echo "$request" | grep -iqE 'UNION.*SELECT|OR.*1=1|sleep\(|DROP.*TABLE|%27.*OR'; then
            desc="[WEB] SQL injection attempt from $ip: $request"
            severity="CRITICAL"

        # Directory traversal
        elif echo "$request" | grep -iE '\.\./|%2e%2e|/etc/passwd|/etc/shadow|/proc/self' > /dev/null; then
            desc="[WEB] Directory traversal from $ip: $request"
            severity="CRITICAL"

        # Scanner user agent
        elif echo "$ua" | grep -iqE 'sqlmap|nikto|dirbuster|masscan|nmap|nuclei|gobuster|wfuzz'; then
            desc="[WEB] Scanner tool detected from $ip - UA: $ua"
            severity="WARNING"

        # Sensitive file access
        elif echo "$request" | grep -iqE '\.env|\.git/|wp-config|\.htaccess|phpinfo|backup\.sql|id_rsa'; then
            desc="[WEB] Sensitive file request from $ip: $request (HTTP $status)"
            severity="WARNING"

        # Mass 5xx errors (server-side exploitation success)
        elif [[ "$status" == 5* ]]; then
            desc="[WEB] Server error HTTP $status from $ip: $request"
            severity="INFO"

        else
            continue
        fi

        add_event "$tmp_file" "$ts" "WEB" "$severity" "$desc"

    done < "$log_file"
}

# =============================================================================
# FIREWALL EVENT EXTRACTION
# =============================================================================

extract_firewall_events() {
    local log_file="$1"
    local tmp_file="$2"

    [[ -f "$log_file" ]] || return 0

    # Track IPs and their port counts for scan detection
    local scan_tmp
    scan_tmp=$(mktemp)

    while IFS= read -r line; do
        local month day time ts desc severity

        read -r month day time _ _ <<< "$line"
        ts=$(normalize_syslog_timestamp "$month" "$day" "$time")

        local src dst dpt proto
        src=$(echo "$line" | grep -oE 'SRC=[0-9.]+' | cut -d= -f2 || true)
        dpt=$(echo "$line" | grep -oE 'DPT=[0-9]+' | cut -d= -f2 || true)
        proto=$(echo "$line" | grep -oE 'PROTO=[A-Z]+' | cut -d= -f2 || true)

        [[ -z "$src" || -z "$dpt" ]] && continue

        # Track for scan detection
        echo "$src $dpt" >> "$scan_tmp"

        # Flag connections to very suspicious ports
        case "$dpt" in
            4444|4445|1234|31337|12345)
                desc="[FW] Blocked connection to backdoor port $dpt from $src ($proto)"
                severity="CRITICAL"
                ;;
            3389|5900|23)
                desc="[FW] Blocked $proto to sensitive port $dpt ($(case $dpt in 3389) echo RDP;; 5900) echo VNC;; 23) echo Telnet;; esac)) from $src"
                severity="WARNING"
                ;;
            3306|5432|27017|6379|9200|1433)
                desc="[FW] Blocked database port $dpt from external IP $src"
                severity="WARNING"
                ;;
            *)
                # Only log occasionally to avoid timeline flooding
                continue
                ;;
        esac

        add_event "$tmp_file" "$ts" "FIREWALL" "$severity" "$desc"

    done < "$log_file"

    # Post-process: detect port scanners and add a single timeline event
    if [[ -s "$scan_tmp" ]]; then
        sort -u "$scan_tmp" | awk '{ip[$1]++} END {for (i in ip) if (ip[i]>=10) print ip[i], i}' \
            | sort -rn | while IFS=' ' read -r cnt ip; do
            # Get the first timestamp for this IP
            local first_ts
            first_ts=$(grep "SRC=${ip}" "$log_file" | head -1 | \
                awk '{
                    read -r month day time _ _
                    print month, day, time
                }' 2>/dev/null || echo "2026-01-01 00:00:00")
            # Just use current timestamp for the event
            local ev_ts
            ev_ts=$(date '+%Y-%m-%d %H:%M:%S')
            add_event "$tmp_file" "$ev_ts" "FIREWALL" "CRITICAL" \
                "[FW] PORT SCAN DETECTED from $ip - $cnt unique ports probed"
        done
    fi

    rm -f "$scan_tmp"
}

# =============================================================================
# TIMELINE DISPLAY
# =============================================================================

# render_timeline <events_file> [severity_filter]
# Reads sorted events and renders them with colors.
render_timeline() {
    local events_file="$1"
    local severity_filter="${2:-}"

    local event_count=0
    local critical_count=0
    local warning_count=0
    local info_count=0

    while IFS=$'\t' read -r ts source severity desc; do
        # Apply severity filter if set
        if [[ -n "$severity_filter" && "$severity" != "$severity_filter" ]]; then
            continue
        fi

        (( event_count++ )) || true

        case "$severity" in
            CRITICAL)
                printf "${RED}${BOLD}[%s]${RESET} ${BG_RED}${WHITE} %s ${RESET} ${BOLD}[%-8s]${RESET} %s\n" \
                    "$ts" "CRITICAL" "$source" "$desc"
                (( critical_count++ )) || true
                ;;
            WARNING)
                printf "${YELLOW}[%s]${RESET} ${YELLOW}${BOLD} WARNING ${RESET} ${DIM}[%-8s]${RESET} %s\n" \
                    "$ts" "$source" "$desc"
                (( warning_count++ )) || true
                ;;
            INFO)
                printf "${CYAN}[%s]${RESET} ${CYAN} INFO    ${RESET} ${DIM}[%-8s]${RESET} %s\n" \
                    "$ts" "$source" "$desc"
                (( info_count++ )) || true
                ;;
        esac
    done < "$events_file"

    printf "\n${BOLD}Timeline Summary:${RESET} %d events total  " "$event_count"
    printf "${RED}%d critical${RESET}  " "$critical_count"
    printf "${YELLOW}%d warnings${RESET}  " "$warning_count"
    printf "${CYAN}%d info${RESET}\n" "$info_count"
}

# export_csv <events_file> <csv_file>
# Writes timeline events to a CSV file for import into spreadsheets or SIEM.
export_csv() {
    local events_file="$1"
    local csv_file="$2"

    echo "timestamp,source,severity,description" > "$csv_file"
    while IFS=$'\t' read -r ts source severity desc; do
        # Escape double quotes in description
        desc="${desc//\"/\"\"}"
        printf '"%s","%s","%s","%s"\n' "$ts" "$source" "$severity" "$desc" >> "$csv_file"
    done < "$events_file"
    printf "  ${GREEN}CSV exported to: %s${RESET}\n" "$csv_file"
}

# export_text_report <events_file> <txt_file>
# Writes a plain-text timeline report.
export_text_report() {
    local events_file="$1"
    local txt_file="$2"

    {
        write_report_header "$txt_file" "Unified Incident Timeline"
        echo ""
        while IFS=$'\t' read -r ts source severity desc; do
            printf "[%s] [%-8s] [%-8s] %s\n" "$ts" "$source" "$severity" "$desc"
        done < "$events_file"
    } > "$txt_file"
    printf "  ${GREEN}Timeline report written to: %s${RESET}\n" "$txt_file"
}

# =============================================================================
# AUTO-DISCOVERY
# =============================================================================

# discover_log_files <logdir>
# Sets global variables for each discovered log path.
discover_log_files() {
    local dir="$1"

    # Auth log
    for f in "$dir/auth.log" "$dir/auth.log.sample" "$dir/secure"; do
        [[ -f "$f" ]] && { AUTH_LOG="$f"; break; }
    done

    # Syslog
    for f in "$dir/syslog" "$dir/syslog.sample" "$dir/messages"; do
        [[ -f "$f" ]] && { SYSLOG_LOG="$f"; break; }
    done

    # Web access log
    for f in "$dir/access.log" "$dir/access.log.sample" \
              "$dir/apache2/access.log" "$dir/nginx/access.log"; do
        [[ -f "$f" ]] && { WEB_LOG="$f"; break; }
    done

    # Firewall log
    for f in "$dir/ufw.log" "$dir/firewall.log" "$dir/firewall.log.sample"; do
        [[ -f "$f" ]] && { FIREWALL_LOG="$f"; break; }
    done
}

# =============================================================================
# MAIN ENTRY POINT
# =============================================================================

# run_timeline <auth_log> <syslog_log> <web_log> <fw_log> [output_dir] [csv] [severity_filter]
run_timeline() {
    local auth_log="${1:-}"
    local syslog_log="${2:-}"
    local web_log="${3:-}"
    local fw_log="${4:-}"
    local output_dir="${5:-}"
    local export_csv_flag="${6:-false}"
    local severity_filter="${7:-}"

    print_header "UNIFIED INCIDENT TIMELINE"

    # Report which logs were included
    local included=0
    printf "  ${BOLD}Log sources:${RESET}\n"
    for label_file in "Auth:$auth_log" "Syslog:$syslog_log" "Web:$web_log" "Firewall:$fw_log"; do
        local label="${label_file%%:*}"
        local lfile="${label_file#*:}"
        if [[ -n "$lfile" && -f "$lfile" ]]; then
            printf "  ${GREEN}✓${RESET} %-10s %s\n" "$label" "$lfile"
            (( included++ )) || true
        else
            printf "  ${DIM}✗ %-10s (not provided)${RESET}\n" "$label"
        fi
    done

    if [[ "$included" -eq 0 ]]; then
        die "No log files found. Provide at least one log file." 1
    fi

    printf "\n  ${DIM}Extracting events...${RESET}\n"

    # Collect all events into a temp file
    local events_tmp
    events_tmp=$(mktemp)

    [[ -n "$auth_log"    && -f "$auth_log"    ]] && extract_auth_events     "$auth_log"    "$events_tmp"
    [[ -n "$syslog_log"  && -f "$syslog_log"  ]] && extract_syslog_events   "$syslog_log"  "$events_tmp"
    [[ -n "$web_log"     && -f "$web_log"     ]] && extract_web_events      "$web_log"     "$events_tmp"
    [[ -n "$fw_log"      && -f "$fw_log"      ]] && extract_firewall_events  "$fw_log"      "$events_tmp"

    # Sort all events chronologically
    local sorted_tmp
    sorted_tmp=$(mktemp)
    sort -t$'\t' -k1,1 "$events_tmp" > "$sorted_tmp"
    rm -f "$events_tmp"

    local event_count
    event_count=$(wc -l < "$sorted_tmp")

    if [[ "$event_count" -eq 0 ]]; then
        print_finding "OK" "No security events extracted from provided logs"
        rm -f "$sorted_tmp"
        return 0
    fi

    printf "  ${GREEN}Extracted %d events. Rendering timeline...${RESET}\n\n" "$event_count"

    print_section "Chronological Event Timeline"
    render_timeline "$sorted_tmp" "$severity_filter"

    # Optional exports
    if [[ -n "$output_dir" ]]; then
        validate_output_dir "$output_dir" || { rm -f "$sorted_tmp"; return 1; }
        export_text_report "$sorted_tmp" "${output_dir}/timeline.txt"
        export_csv         "$sorted_tmp" "${output_dir}/timeline.csv"
    elif [[ "$export_csv_flag" == "true" ]]; then
        validate_output_dir "./output" || true
        export_csv "$sorted_tmp" "./output/timeline.csv"
    fi

    rm -f "$sorted_tmp"
}

# Direct execution support
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    if [[ "$1" == "--help" || "$1" == "-h" ]]; then
        timeline_help
        exit 0
    fi
    timeline_help
    exit 1
fi
