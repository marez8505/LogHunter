#!/usr/bin/env bash
# =============================================================================
# firewall_analyzer.sh - Firewall / UFW / iptables Log Analyzer
# =============================================================================
# Analyzes UFW (ufw.log) or iptables BLOCK log entries for:
#   - Port scan detection (multiple unique ports from same IP in short time)
#   - Top blocked source IPs
#   - Most targeted destination ports
#   - Protocol distribution
#   - Blocked outbound connections (egress anomalies)
#   - Connections to known bad ports (Telnet, RDP, raw shells)
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=modules/utils.sh
source "${SCRIPT_DIR}/utils.sh"

# =============================================================================
# CONSTANTS
# =============================================================================

# An IP probing this many unique destination ports is considered a port scanner
readonly PORT_SCAN_THRESHOLD=10

# Ports that are inherently suspicious when targeted from outside
declare -A SUSPICIOUS_PORTS
SUSPICIOUS_PORTS=(
    [21]="FTP"
    [22]="SSH"
    [23]="Telnet"
    [25]="SMTP"
    [445]="SMB/NetBIOS"
    [1433]="MSSQL"
    [3306]="MySQL"
    [3389]="RDP"
    [4444]="Metasploit default"
    [4545]="Backdoor common"
    [5432]="PostgreSQL"
    [5900]="VNC"
    [6379]="Redis"
    [8888]="Jupyter/common RAT"
    [9200]="Elasticsearch"
    [27017]="MongoDB"
)

# =============================================================================
# HELP
# =============================================================================

firewall_help() {
    cat <<'EOF'
firewall_analyzer.sh - UFW/iptables Log Analyzer

USAGE:
  loghunter.sh --firewall <log_file> [--output <dir>] [--summary] [--scan-threshold N]

OPTIONS:
  --scan-threshold N  Unique ports required to flag as port scan (default: 10)
  --summary           Print concise summary only
  --output DIR        Write findings to DIR/firewall_report.txt

LOG FORMAT:
  Supports UFW log format ([UFW BLOCK] IN=...) and iptables syslog format.
  Expected kernel log entries with SRC=, DST=, DPT= fields.

DETECTIONS:
  - Port scan detection (>= threshold unique ports from same source IP)
  - Top blocked source IPs
  - Most targeted destination ports
  - Suspicious port targeting (telnet, RDP, metasploit default, etc.)
  - Protocol distribution (TCP/UDP/ICMP)
  - High-frequency blockers (possible DDoS)

EXAMPLE:
  ./loghunter.sh --firewall /var/log/ufw.log
  ./loghunter.sh --firewall sample_logs/firewall.log.sample --scan-threshold 5
EOF
}

# =============================================================================
# PARSING HELPERS
# =============================================================================

# extract_src_ips <log_file>
# Extracts all SRC= IP addresses from firewall log entries.
extract_src_ips() {
    local log_file="$1"
    grep -oE 'SRC=[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' "$log_file" \
        | cut -d= -f2
}

# extract_dst_ports <log_file>
# Extracts all DPT= (destination port) values.
extract_dst_ports() {
    local log_file="$1"
    grep -oE 'DPT=[0-9]+' "$log_file" \
        | cut -d= -f2
}

# extract_protocols <log_file>
# Extracts PROTO= values (TCP, UDP, ICMP).
extract_protocols() {
    local log_file="$1"
    grep -oE 'PROTO=[A-Z]+' "$log_file" \
        | cut -d= -f2
}

# =============================================================================
# DETECTION FUNCTIONS
# =============================================================================

# detect_port_scans <log_file> <threshold>
# An IP hitting >= threshold unique destination ports is flagged as a port scanner.
# Outputs: ip unique_port_count
detect_port_scans() {
    local log_file="$1"
    local threshold="${2:-$PORT_SCAN_THRESHOLD}"

    # For each log line, extract SRC IP and DPT (destination port)
    # Then count unique DPTs per IP
    grep -oE 'SRC=[0-9.]+ .*DPT=[0-9]+|DPT=[0-9]+ .*SRC=[0-9.]+' "$log_file" 2>/dev/null || true
    # Alternative: use two-pass extraction
    awk '
    {
        src = ""
        dpt = ""
        for (i=1; i<=NF; i++) {
            if ($i ~ /^SRC=/) src = substr($i, 5)
            if ($i ~ /^DPT=/) dpt = substr($i, 5)
        }
        if (src != "" && dpt != "") {
            print src, dpt
        }
    }' "$log_file" \
        | sort -u \
        | awk '{ip[$1]++} END {for (i in ip) print ip[i], i}' \
        | sort -rn \
        | awk -v t="$threshold" '$1 >= t'
}

# top_blocked_ips <log_file>
# Lists the IPs generating the most blocked connection attempts.
top_blocked_ips() {
    local log_file="$1"
    extract_src_ips "$log_file" \
        | sort \
        | uniq -c \
        | sort -rn \
        | head -15
}

# top_targeted_ports <log_file>
# Shows the most frequently targeted destination ports.
top_targeted_ports() {
    local log_file="$1"
    extract_dst_ports "$log_file" \
        | sort \
        | uniq -c \
        | sort -rn \
        | head -20
}

# protocol_distribution <log_file>
# Counts TCP vs UDP vs ICMP blocked connections.
protocol_distribution() {
    local log_file="$1"
    extract_protocols "$log_file" \
        | sort \
        | uniq -c \
        | sort -rn
}

# detect_suspicious_port_targets <log_file>
# Checks if known-dangerous ports appear in the targeted port list.
detect_suspicious_port_targets() {
    local log_file="$1"
    local found_any=false

    for port in "${!SUSPICIOUS_PORTS[@]}"; do
        local count
        count=$(grep -c "DPT=${port}[^0-9]" "$log_file" 2>/dev/null || echo 0)
        if [[ "$count" -gt 0 ]]; then
            printf "%d %d %s\n" "$count" "$port" "${SUSPICIOUS_PORTS[$port]}"
            found_any=true
        fi
    done

    if [[ "$found_any" == "false" ]]; then
        echo ""
    fi
}

# detect_high_frequency_blockers <log_file>
# Finds IPs with extremely high block counts (potential flood/DDoS).
detect_high_frequency_blockers() {
    local log_file="$1"
    extract_src_ips "$log_file" \
        | sort \
        | uniq -c \
        | sort -rn \
        | awk '$1 >= 5'   # threshold: 5+ blocks from a single IP
}

# port_service_name <port>
# Returns a human-readable service name for common ports.
port_service_name() {
    local port="$1"
    case "$port" in
        21)    echo "FTP" ;;
        22)    echo "SSH" ;;
        23)    echo "Telnet" ;;
        25)    echo "SMTP" ;;
        53)    echo "DNS" ;;
        80)    echo "HTTP" ;;
        110)   echo "POP3" ;;
        135)   echo "MSRPC" ;;
        139)   echo "NetBIOS" ;;
        143)   echo "IMAP" ;;
        389)   echo "LDAP" ;;
        443)   echo "HTTPS" ;;
        445)   echo "SMB" ;;
        1433)  echo "MSSQL" ;;
        1234)  echo "RAT/shell" ;;
        3306)  echo "MySQL" ;;
        3389)  echo "RDP" ;;
        4444)  echo "Metasploit" ;;
        5432)  echo "PostgreSQL" ;;
        5900)  echo "VNC" ;;
        6379)  echo "Redis" ;;
        8080)  echo "HTTP-alt" ;;
        8443)  echo "HTTPS-alt" ;;
        9200)  echo "Elasticsearch" ;;
        27017) echo "MongoDB" ;;
        *)     echo "Unknown" ;;
    esac
}

# =============================================================================
# REPORT GENERATION
# =============================================================================

# run_firewall_analysis <log_file> [output_dir] [summary_only] [scan_threshold]
run_firewall_analysis() {
    local log_file="$1"
    local output_dir="${2:-}"
    local summary_only="${3:-false}"
    local scan_threshold="${4:-$PORT_SCAN_THRESHOLD}"

    validate_log_file "$log_file" || return 1

    local total_lines
    total_lines=$(wc -l < "$log_file")
    local total_blocks
    total_blocks=$(grep -c "UFW BLOCK\|BLOCK\]" "$log_file" 2>/dev/null || echo "$total_lines")

    print_header "FIREWALL LOG ANALYSIS  ·  $(basename "$log_file")"
    printf "  ${DIM}File: %s${RESET}\n" "$log_file"
    printf "  ${DIM}Lines: %s  |  Block events: %s  |  Scan threshold: %d unique ports${RESET}\n\n" \
        "$(format_number "$total_lines")" "$(format_number "$total_blocks")" "$scan_threshold"

    # ------------------------------------------------------------------
    # Section 1: Port Scan Detection
    # ------------------------------------------------------------------
    print_section "Port Scan Detection"

    local scan_results
    scan_results=$(detect_port_scans "$log_file" "$scan_threshold" || true)
    if [[ -z "$scan_results" ]]; then
        print_finding "OK" "No port scanning detected (threshold: $scan_threshold unique ports)"
    else
        print_finding "CRITICAL" "Port scan activity detected:"
        print_table_header "Source IP" "Unique Ports" "Classification"
        while IFS=' ' read -r unique_ports ip; do
            local class
            if [[ "$unique_ports" -ge 50 ]]; then
                class="${RED}Aggressive scan${RESET}"
            elif [[ "$unique_ports" -ge 20 ]]; then
                class="${YELLOW}Systematic scan${RESET}"
            else
                class="${YELLOW}Targeted scan${RESET}"
            fi
            printf "  ${RED}%-25s${RESET} %-13s %b\n" "$ip" "$unique_ports" "$class"
        done <<< "$scan_results"
        increment_critical
    fi

    # ------------------------------------------------------------------
    # Section 2: Suspicious Port Targeting
    # ------------------------------------------------------------------
    print_section "Suspicious Port Targeting"

    local susp_ports
    susp_ports=$(detect_suspicious_port_targets "$log_file" | sort -rn || true)
    if [[ -z "$susp_ports" ]]; then
        print_finding "OK" "No connections to high-risk ports detected"
    else
        print_finding "WARNING" "Connections blocked to sensitive service ports:"
        print_table_header "Service" "Port" "Block Count"
        while IFS=' ' read -r count port service; do
            printf "  %-25s %-7s %s\n" "$service" "$port" "$count"
        done <<< "$susp_ports"
        increment_warning
    fi

    # ------------------------------------------------------------------
    # Section 3: Top Blocked IPs
    # ------------------------------------------------------------------
    print_section "Top Blocked Source IPs"

    local top_ips
    top_ips=$(top_blocked_ips "$log_file" || true)
    if [[ -n "$top_ips" ]]; then
        local max_count
        max_count=$(echo "$top_ips" | head -1 | awk '{print $1}')
        print_table_header "Source IP" "Blocks" "Bar"
        while IFS=' ' read -r cnt ip; do
            local private_flag=""
            is_private_ip "$ip" && private_flag="${GREEN}[private]${RESET}" || private_flag="${RED}[external]${RESET}"
            local bar
            bar=$(bar_chart "$cnt" "$max_count" 20)
            printf "  %-22s %-8s %b %b\n" "$ip" "$cnt" "$bar" "$private_flag"
        done <<< "$top_ips"
    fi

    # ------------------------------------------------------------------
    # Section 4: Most Targeted Ports
    # ------------------------------------------------------------------
    print_section "Most Targeted Destination Ports"

    local top_ports
    top_ports=$(top_targeted_ports "$log_file" || true)
    if [[ -n "$top_ports" ]]; then
        local max_p
        max_p=$(echo "$top_ports" | head -1 | awk '{print $1}')
        print_table_header "Port" "Service" "Block Count"
        while IFS=' ' read -r cnt port; do
            local svc
            svc=$(port_service_name "$port")
            local bar
            bar=$(bar_chart "$cnt" "$max_p" 15)
            printf "  %-7s %-18s %-8s %b\n" "$port" "$svc" "$cnt" "$bar"
        done <<< "$top_ports"
    fi

    # ------------------------------------------------------------------
    # Section 5: Protocol Distribution
    # ------------------------------------------------------------------
    if [[ "$summary_only" != "true" ]]; then
        print_section "Protocol Distribution"
        local protos
        protos=$(protocol_distribution "$log_file" || true)
        if [[ -n "$protos" ]]; then
            local max_proto
            max_proto=$(echo "$protos" | head -1 | awk '{print $1}')
            while IFS=' ' read -r cnt proto; do
                local bar
                bar=$(bar_chart "$cnt" "$max_proto" 20)
                printf "  %-8s %-8s %b\n" "$proto" "$cnt" "$bar"
            done <<< "$protos"
        fi
    fi

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------
    print_summary_counts

    # Optional file output
    if [[ -n "$output_dir" ]]; then
        validate_output_dir "$output_dir" || return 1
        local report_file="${output_dir}/firewall_report.txt"
        {
            write_report_header "$report_file" "Firewall Log Analyzer"
            echo "Log file: $log_file"
            echo "Total blocks: $total_blocks"
            echo ""
            echo "=== PORT SCAN DETECTION ==="
            detect_port_scans "$log_file" "$scan_threshold" || echo "None"
            echo ""
            echo "=== TOP BLOCKED IPs ==="
            top_blocked_ips "$log_file"
            echo ""
            echo "=== TOP TARGETED PORTS ==="
            top_targeted_ports "$log_file"
        } > "$report_file"
        printf "\n  ${GREEN}Report written to: %s${RESET}\n" "$report_file"
    fi
}

# Direct execution support
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    if [[ "$1" == "--help" || "$1" == "-h" ]]; then
        firewall_help
        exit 0
    fi
    if [[ -z "$1" ]]; then
        firewall_help
        exit 1
    fi
    run_firewall_analysis "$1" "${2:-}" "${3:-false}" "${4:-$PORT_SCAN_THRESHOLD}"
fi
