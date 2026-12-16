#!/usr/bin/env bash
# ============================================================
#  recon.sh — Bug Bounty Recon Automation Framework
#  Author  : M0st8fa  (https://github.com/M0st8fa/Bugnitive)
#  Usage   : ./recon.sh [OPTIONS]
# ============================================================

set -euo pipefail

# ─────────────────────────────────────────────
# COLORS
# ─────────────────────────────────────────────
RED=$'\033[0;31m'; GREEN=$'\033[0;32m'; YELLOW=$'\033[1;33m'
CYAN=$'\033[0;36m'; BLUE=$'\033[0;34m'; MAGENTA=$'\033[0;35m'
BOLD=$'\033[1m'; RESET=$'\033[0m'

# ─────────────────────────────────────────────
# DEFAULTS
# ─────────────────────────────────────────────
DOMAIN=""
DOMAIN_LIST=""
OUTPUT_DIR="recon_$(date +%Y%m%d_%H%M%S)"
THREADS=50
RATE_LIMIT=150          # httpx requests/sec
CUSTOM_RESOLVERS=""     # optional DNS resolvers file (-R), passed to dnsx
RESOLVER_ARGS=()        # built from CUSTOM_RESOLVERS in parse_args
DEPTH=3                 # katana crawl depth
TIMEOUT=10
SKIP_WAYBACK=false
SKIP_GOSPIDER=false
SKIP_KATANA=false
SKIP_SUBFINDER=false
SKIP_HTTPX=false
SKIP_ZONE_TRANSFER=false
RUN_NUCLEI=false
RUN_SCREENSHOTS=false
RUN_GITLEAKS=false
RUN_PARAMS=false
RUN_PORTS=false
RUN_REDIRECT_TEST=false
RUN_ACTIVE_CHECKS=false
RUN_FUZZ=false
RUN_PERMUTE=false
RUN_DALFOX=false
RUN_ENRICH=false
RUN_OOB=false
RUN_LEAKS=false
INTERACTSH_SERVER=""
LEAKER_CONFIG=""        # leaker provider-config (API keys) for --leaks
NOTIFY=false
SLACK_WEBHOOK=""
DISCORD_WEBHOOK=""
VERBOSE=false
RESUME=false
WORDLIST="/opt/wordlists/dns/subdomains-top5000.txt"
WORDLIST_FALLBACKS=(
    "/opt/wordlists/dns/subdomains-top5000.txt"
    "/opt/wordlists/SecLists/Discovery/DNS/subdomains-top1million-5000.txt"
    "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"
    "/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt"
    "/usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-5000.txt"
)
NUCLEI_TEMPLATES="$HOME/nuclei-templates"
CONTENT_WORDLIST=""     # content-discovery wordlist (--fuzz); resolved from fallbacks if empty
CONTENT_WORDLIST_FALLBACKS=(
    "/opt/wordlists/SecLists/Discovery/Web-Content/raft-medium-directories.txt"
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt"
    "/usr/share/wordlists/seclists/Discovery/Web-Content/raft-medium-directories.txt"
    "/usr/share/wordlists/SecLists/Discovery/Web-Content/raft-medium-directories.txt"
    "/usr/share/wordlists/dirb/common.txt"
)
USER_AGENT="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"

# ─────────────────────────────────────────────
# BANNER
# ─────────────────────────────────────────────
banner() {
cat <<'EOF'
   ____  _____ ____ ___  _   _   ____  _   _
  |  _ \| ____/ ___/ _ \| \ | | / ___|| | | |
  | |_) |  _|| |  | | | |  \| | \___ \| |_| |
  |  _ <| |__| |__| |_| | |\  |  ___) |  _  |
  |_| \_\_____\____\___/|_| \_| |____/|_| |_|

          Bug Bounty Recon Framework v2.0
EOF
    echo -e "${CYAN}  ─────────────────────────────────────────${RESET}"
}

# ─────────────────────────────────────────────
# HELP
# ─────────────────────────────────────────────
usage() {
    banner
    cat <<EOF

${BOLD}USAGE:${RESET}
  $0 -d <domain>               Single domain
  $0 -l <domains.txt>          Multiple domains from file
  $0 -d <domain> [OPTIONS]

${BOLD}TARGET OPTIONS:${RESET}
  -d  <domain>          Single target domain (e.g. example.com)
  -l  <file>            File with one domain per line

${BOLD}OUTPUT:${RESET}
  -o  <dir>             Output directory (default: recon_TIMESTAMP)
  -v                    Verbose output

${BOLD}TUNING:${RESET}
  -t  <num>             Threads (default: 50)
  -r  <num>             httpx rate limit req/s (default: 150)
  -D  <num>             Katana crawl depth (default: 3)
  -T  <sec>             Timeout seconds (default: 10)
  -w  <wordlist>        DNS wordlist for brute-forcing
  -W  <wordlist>        Content-discovery wordlist (for --fuzz)
  -R  <resolvers.txt>   Custom DNS resolvers file

${BOLD}MODULE TOGGLES (skip):${RESET}
  --skip-subfinder      Skip subdomain enumeration
  --skip-wayback        Skip Wayback Machine URLs
  --skip-katana         Skip Katana crawler
  --skip-gospider       Skip GoSpider crawler
  --skip-httpx          Skip HTTP probing
  --skip-zone-transfer  Skip DNS zone transfer checks

${BOLD}EXTRA MODULES (opt-in):${RESET}
  --screenshots         Take screenshots with gowitness/aquatone
  --nuclei              Run Nuclei vulnerability scanner
  --gitleaks            Run gitleaks on discovered JS/config files
  --params              Guess hidden parameters per domain with arjun
  --ports               Scan top 100 ports per host with naabu
  --test-redirects      Actively verify open redirect parameters (multi-payload)
  --active-checks       CORS misconfiguration + exposed .git directory checks
  --fuzz                Content/directory discovery on live hosts (feroxbuster/ffuf)
  --permute             Subdomain permutations + resolve (gotator/dnsgen + puredns/dnsx)
  --dalfox              XSS candidate scan on reflected parameters (kxss + dalfox)
  --enrich              Host enrichment: CDN/WAF (cdncheck), TLS SANs (tlsx), ASN->CIDR (asnmap)
  --oob <server>        Use a self-hosted interactsh server for OOB nuclei checks
  --leaks               Passive credential-leak OSINT on root domains (leaker)
  --leaker-config <f>   Provider-config file with leaker API keys (for --leaks)
  --resume              Resume from existing output directory

${BOLD}NOTIFICATIONS:${RESET}
  --slack   <webhook>   Send summary to Slack
  --discord <webhook>   Send summary to Discord

${BOLD}EXAMPLES:${RESET}
  $0 -d example.com
  $0 -l targets.txt -o my_recon -t 100 --nuclei --screenshots
  $0 -d example.com --skip-wayback --skip-gospider --nuclei
  $0 -d example.com --resume -o recon_20240601_120000
  $0 -d example.com --test-redirects --active-checks --params --ports
  $0 -d example.com --permute --fuzz -W /path/to/content-wordlist.txt
  $0 -d example.com --nuclei --dalfox --enrich --fuzz -t 100 -r 200

EOF
    exit 0
}

# ─────────────────────────────────────────────
# LOGGING
# ─────────────────────────────────────────────
# Consolidated run log, capped at 1 MB. Every log line is mirrored here
# (ANSI stripped) so a run leaves one readable recon.log, while the cap keeps
# the file from growing without bound on long crawls. Rotation is in-place:
# once the file passes 1 MB we keep only its most recent 1 MB, so recon.log
# never exceeds the cap and no .1/.2 copies accumulate.
MAX_LOG_BYTES=1048576      # 1 MB
_log_sink() {
    [[ -d "$OUTPUT_DIR" ]] || return 0          # output dir not created yet
    local f="$OUTPUT_DIR/recon.log"
    printf '%s %s\n' "$(date +%H:%M:%S)" "$1" \
        | sed -r 's/\x1b\[[0-9;]*m//g' >> "$f" 2>/dev/null || return 0
    local sz; sz=$(wc -c < "$f" 2>/dev/null || echo 0)
    if (( sz > MAX_LOG_BYTES )); then
        tail -c "$MAX_LOG_BYTES" "$f" > "$f.tmp" 2>/dev/null && mv "$f.tmp" "$f" 2>/dev/null
    fi
}

log()     { echo -e "${GREEN}[+]${RESET} $*"; _log_sink "[+] $*"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*"; _log_sink "[!] $*"; }
err()     { echo -e "${RED}[-]${RESET} $*" >&2; _log_sink "[-] $*"; }
info()    { echo -e "${CYAN}[*]${RESET} $*"; _log_sink "[*] $*"; }
section() { echo -e "\n${BOLD}${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"; \
            echo -e "${BOLD}${BLUE}  $*${RESET}"; \
            echo -e "${BOLD}${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"; \
            _log_sink "=== $* ==="; }
verbose() { [[ "$VERBOSE" == true ]] && { echo -e "${MAGENTA}[v]${RESET} $*"; _log_sink "[v] $*"; } || true; }

# Streaming 1 MB capper for a per-tool log file. Route a tool's output through
# it with:  2> >(_logcap "$OUTPUT_DIR/logs/<tool>.log")  so the file on disk
# never exceeds MAX_LOG_BYTES at any instant — only the most recent 1 MB of the
# stream is kept (in a byte-bounded in-memory ring); older output is discarded,
# never written. flush() every 200 lines only bounds disk-write churn; memory
# is trimmed on every line, so the file stays <= 1 MB at all times.
_logcap() {
    awk -v cap="$MAX_LOG_BYTES" -v out="$1" '
        function flush(   i) {
            printf "" > out                 # truncate (reopened after close)
            for (i = lo; i <= hi; i++) print buf[i] > out
            close(out)
        }
        BEGIN { lo = 1; hi = 0; bytes = 0; since = 0 }
        {
            buf[++hi] = $0; bytes += length($0) + 1
            while (bytes > cap && lo < hi) { bytes -= length(buf[lo]) + 1; delete buf[lo]; lo++ }
            if (++since >= 200) { flush(); since = 0 }   # bound disk-write churn
        }
        END { flush() }
    '
}

# Line count that never leaks a shell error. `wc -l < missing_file` makes the
# shell print "No such file or directory" (the input redirection fails before
# 2>/dev/null can apply), which spams report generation for every optional
# module that wasn't run. Guard on existence first, so absent files report 0.
count_lines() { if [[ -f "$1" ]]; then wc -l < "$1" 2>/dev/null; else echo 0; fi; }

# Resolve the DNS wordlist path across known install locations.
# Prevents silent brute-force skip when recon.sh's default doesn't match
# wherever setup.sh (or the person) actually installed SecLists.
resolve_wordlist() {
    [[ -f "$WORDLIST" ]] && return 0
    local candidate
    for candidate in "${WORDLIST_FALLBACKS[@]}"; do
        if [[ -f "$candidate" ]]; then
            warn "Configured wordlist not found, using: $candidate"
            WORDLIST="$candidate"
            return 0
        fi
    done
    return 1
}

# ─────────────────────────────────────────────
# TOOL CHECK
# ─────────────────────────────────────────────
check_tools() {
    section "Checking Required Tools"
    local required=(subfinder waybackurls katana gospider httpx anew unfurl dig)
    local optional=(nuclei gowitness aquatone gitleaks dnsx amass jq naabu arjun qsreplace subzy
                    gau waymore urlfinder feroxbuster ffuf puredns gotator dnsgen dalfox kxss gf
                    cdncheck tlsx asnmap mapcidr uro interactsh-client notify leaker)
    local missing_required=() missing_optional=()

    for tool in "${required[@]}"; do
        if command -v "$tool" &>/dev/null; then
            log "$tool ✓"
        else
            err "$tool ✗ (REQUIRED)"
            missing_required+=("$tool")
        fi
    done

    for tool in "${optional[@]}"; do
        if command -v "$tool" &>/dev/null; then
            log "$tool ✓ (optional)"
        else
            warn "$tool ✗ (optional — some features disabled)"
            missing_optional+=("$tool")
        fi
    done

    if [[ ${#missing_required[@]} -gt 0 ]]; then
        err "Missing required tools: ${missing_required[*]}"
        echo -e "\n${YELLOW}Install hints:${RESET}"
        echo "  go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
        echo "  go install github.com/tomnomnom/waybackurls@latest"
        echo "  go install github.com/projectdiscovery/katana/cmd/katana@latest"
        echo "  go install github.com/jaeles-project/gospider@latest"
        echo "  go install github.com/projectdiscovery/httpx/cmd/httpx@latest"
        echo "  go install github.com/tomnomnom/anew@latest"
        echo "  go install github.com/tomnomnom/unfurl@latest"
        exit 1
    fi
}

# ─────────────────────────────────────────────
# SETUP OUTPUT DIRS
# ─────────────────────────────────────────────
setup_dirs() {
    local base="$OUTPUT_DIR"
    mkdir -p "$base"/{subdomains,urls,httpx,dns,vuln,screenshots,leaks,wordlists,logs,reports}
    log "Output directory: ${BOLD}$base${RESET}"
    # Save run config
    {
        echo "Run started : $(date)"
        echo "Domain(s)   : ${DOMAIN:-$DOMAIN_LIST}"
        echo "Threads     : $THREADS"
        echo "Rate limit  : $RATE_LIMIT"
        echo "Depth       : $DEPTH"
    } > "$base/logs/run_config.txt"
}

# ─────────────────────────────────────────────
# PREPARE DOMAIN LIST
# ─────────────────────────────────────────────
prepare_domains() {
    local alldomains="$OUTPUT_DIR/alldomains.txt"
    local roots="$OUTPUT_DIR/root_domains.txt"

    # Build the ORIGINAL scope (root domains) first. This is the source of
    # truth used later to filter out-of-scope URLs (facebook.com, youtube.com,
    # cdn providers, etc.) that crawlers pick up from external links. It is
    # rebuilt from -d/-l every run so the scope always matches the arguments.
    if [[ -n "$DOMAIN" ]]; then
        echo "$DOMAIN" > "$roots"
    elif [[ -n "$DOMAIN_LIST" ]]; then
        cp "$DOMAIN_LIST" "$roots"
    fi

    # Sanitize: strip whitespace, remove blank lines, lowercase, dedupe
    sed -i 's/^[[:space:]]*//;s/[[:space:]]*$//;/^$/d' "$roots"
    tr '[:upper:]' '[:lower:]' < "$roots" | sort -u > "${roots}.tmp"
    mv "${roots}.tmp" "$roots"

    # Working set. Subdomain enumeration appends discovered subs into
    # alldomains.txt, so on --resume keep the accumulated list instead of
    # resetting it back to the root scope.
    if [[ "$RESUME" == true && -s "$alldomains" ]]; then
        log "Resume: keeping existing $alldomains ($(wc -l < "$alldomains") entries)"
    else
        cp "$roots" "$alldomains"
    fi

    if [[ -n "$DOMAIN" ]]; then
        log "Target: $DOMAIN"
    else
        log "Loaded $(wc -l < "$roots") domains from $DOMAIN_LIST"
    fi
}

# Keep only URLs whose host is one of the root domains or a subdomain of one.
# Strips out external links (social media, CDNs, unrelated third parties)
# that Wayback/Katana/GoSpider pick up from <a href>, <script src>, etc.
filter_in_scope() {
    local infile="$1"
    local outfile="$2"
    local roots="$OUTPUT_DIR/root_domains.txt"

    [[ -f "$infile" && -f "$roots" ]] || { cp "$infile" "$outfile" 2>/dev/null || true; return; }

    awk -v rootsfile="$roots" '
        BEGIN {
            n = 0
            while ((getline line < rootsfile) > 0) {
                if (length(line) > 0) { n++; roots[n] = tolower(line) }
            }
            close(rootsfile)
        }
        {
            url = $0
            host = url
            sub(/^[a-zA-Z]+:\/\//, "", host)   # strip scheme
            sub(/\/.*/, "", host)              # strip path
            sub(/:[0-9]+$/, "", host)          # strip port
            host = tolower(host)
            keep = 0
            for (i = 1; i <= n; i++) {
                r = roots[i]
                if (host == r || host ~ ("\\." r "$")) { keep = 1; break }
            }
            if (keep) print url
        }
    ' "$infile" > "$outfile" 2>/dev/null || cp "$infile" "$outfile"
}

# ─────────────────────────────────────────────
# DNS ZONE TRANSFER CHECK
# ─────────────────────────────────────────────
zone_transfer_check() {
    [[ "$SKIP_ZONE_TRANSFER" == true ]] && return
    section "DNS Zone Transfer Check"

    if [[ "$RESUME" == true && -s "$OUTPUT_DIR/dns/nameservers.txt" ]]; then
        log "Resume: dns/nameservers.txt exists — skipping zone transfer / DNS recon"
        return
    fi

    local alldomains="$OUTPUT_DIR/alldomains.txt"
    local zt_out="$OUTPUT_DIR/dns/zone_transfers.txt"
    local ns_out="$OUTPUT_DIR/dns/nameservers.txt"
    local found=0

    > "$zt_out"; > "$ns_out"

    while IFS= read -r domain; do
        [[ -z "$domain" ]] && continue
        info "Checking NS for: $domain"

        # Get nameservers
        local nameservers
        nameservers=$(timeout 10 dig +time=5 +tries=1 NS "$domain" +short 2>/dev/null | sed 's/\.$//')

        if [[ -z "$nameservers" ]]; then
            warn "No NS records found for $domain"
            continue
        fi

        echo "=== $domain ===" >> "$ns_out"
        echo "$nameservers" >> "$ns_out"
        verbose "NS: $nameservers"

        while IFS= read -r ns; do
            [[ -z "$ns" ]] && continue
            info "  Attempting AXFR: $ns -> $domain"
            local result
            result=$(timeout 15 dig +time=5 +tries=1 axfr "@$ns" "$domain" 2>/dev/null || true)

            if echo "$result" | grep -qiE "^$domain\." ; then
                warn "  ${RED}${BOLD}ZONE TRANSFER VULNERABLE!${RESET} $domain via $ns"
                {
                    echo "=== VULNERABLE: $domain via $ns ==="
                    echo "$result"
                    echo ""
                } >> "$zt_out"
                found=$((found+1))
                # Extract subdomains from zone transfer
                echo "$result" | grep -oP "[\w.-]+\.$domain" | sort -u \
                    >> "$OUTPUT_DIR/subdomains/zone_transfer_subs.txt" 2>/dev/null || true
            else
                log "  Not vulnerable: $ns"
            fi
        done <<< "$nameservers"

        # Also check for SPF, DMARC, DKIM misconfigs
        echo "=== TXT Records: $domain ===" >> "$OUTPUT_DIR/dns/txt_records.txt"
        timeout 10 dig +time=5 +tries=1 TXT "$domain" +short >> "$OUTPUT_DIR/dns/txt_records.txt" 2>/dev/null || true
        timeout 10 dig +time=5 +tries=1 TXT "_dmarc.$domain" +short >> "$OUTPUT_DIR/dns/txt_records.txt" 2>/dev/null || true

        # DNSSEC check
        local dnssec
        dnssec=$(timeout 10 dig +time=5 +tries=1 DS "$domain" +short 2>/dev/null)
        if [[ -z "$dnssec" ]]; then
            echo "$domain: NO DNSSEC" >> "$OUTPUT_DIR/dns/dnssec_check.txt"
        else
            echo "$domain: DNSSEC enabled" >> "$OUTPUT_DIR/dns/dnssec_check.txt"
        fi

        # IPv6 (AAAA)
        timeout 10 dig +time=5 +tries=1 AAAA "$domain" +short >> "$OUTPUT_DIR/dns/ipv6.txt" 2>/dev/null || true

        # MX records (useful for email security testing)
        echo "=== MX: $domain ===" >> "$OUTPUT_DIR/dns/mx_records.txt"
        timeout 10 dig +time=5 +tries=1 MX "$domain" +short >> "$OUTPUT_DIR/dns/mx_records.txt" 2>/dev/null || true

        # CNAME record — useful for spotting third-party dependencies
        # (CDNs, SaaS platforms) and dangling-CNAME takeover candidates
        local cname
        cname=$(timeout 10 dig +time=5 +tries=1 CNAME "$domain" +short 2>/dev/null | sed 's/\.$//')
        if [[ -n "$cname" ]]; then
            echo "$domain -> $cname" >> "$OUTPUT_DIR/dns/cname_records.txt"
        else
            echo "$domain -> (no CNAME, A record only)" >> "$OUTPUT_DIR/dns/cname_records.txt"
        fi

    done < "$alldomains"

    if [[ $found -gt 0 ]]; then
        warn "${BOLD}$found zone transfer(s) found! Check: $zt_out${RESET}"
    else
        log "No zone transfers possible (good)"
    fi
}

# ─────────────────────────────────────────────
# SUBDOMAIN ENUMERATION
# ─────────────────────────────────────────────
subdomain_enum() {
    [[ "$SKIP_SUBFINDER" == true ]] && return
    section "Subdomain Enumeration"

    if [[ "$RESUME" == true && -s "$OUTPUT_DIR/subdomains/all_subdomains.txt" ]]; then
        log "Resume: subdomains/all_subdomains.txt exists — skipping subdomain enumeration"
        return
    fi

    local alldomains="$OUTPUT_DIR/alldomains.txt"
    local subfinder_out="$OUTPUT_DIR/subdomains/subfinder.txt"
    local dnsx_out="$OUTPUT_DIR/subdomains/dnsx_resolved.txt"

    # Subfinder
    info "Running subfinder (passive + all sources)..."
    subfinder -dL "$alldomains" -all --recursive \
        -o "$subfinder_out" \
        -silent 2> >(_logcap "$OUTPUT_DIR/logs/subfinder.log") || true
    log "Subfinder: $(count_lines "$subfinder_out") subdomains"

    # Optional DNS brute force if wordlist exists
    if resolve_wordlist && command -v dnsx &>/dev/null; then
        info "DNS brute-force with dnsx (wordlist: $WORDLIST)..."
        local brute_out="$OUTPUT_DIR/subdomains/brute_force.txt"
        # Generate permutations per domain
        while IFS= read -r domain; do
            awk -v d="$domain" '{print $1"."d}' "$WORDLIST" \
            | dnsx -silent -a -resp -threads "$THREADS" "${RESOLVER_ARGS[@]}" \
            >> "$brute_out" 2>/dev/null || true
        done < "$alldomains"
        log "Brute force: $(count_lines "$brute_out") results"
    else
        warn "No DNS wordlist found in any known location — skipping brute-force (see WORDLIST_FALLBACKS or pass -w)"
    fi

    # Merge all subdomains
    local merged="$OUTPUT_DIR/subdomains/all_subdomains.txt"
    cat "$OUTPUT_DIR/subdomains/"*.txt 2>/dev/null | sort -u > "$merged"

    # Resolve with dnsx if available
    if command -v dnsx &>/dev/null; then
        info "Resolving subdomains with dnsx..."
        dnsx -silent -l "$merged" -a -resp -threads "$THREADS" "${RESOLVER_ARGS[@]}" \
            -o "$dnsx_out" 2> >(_logcap "$OUTPUT_DIR/logs/dnsx.log") || true

        # Wildcard detection
        dnsx -silent -l "$merged" -wc "${RESOLVER_ARGS[@]}" 2>/dev/null \
            | tee "$OUTPUT_DIR/dns/wildcards.txt" || true

        # CNAME map across the full discovered scope — helps spot
        # subdomain takeover candidates pointing at unclaimed cloud resources
        info "Mapping CNAME records across full scope..."
        dnsx -silent -l "$merged" -cname -resp-only -threads "$THREADS" "${RESOLVER_ARGS[@]}" \
            -o "$OUTPUT_DIR/subdomains/cname_map.txt" 2> >(_logcap "$OUTPUT_DIR/logs/dnsx.log") || true
        local cname_cnt; cname_cnt=$(count_lines "$OUTPUT_DIR/subdomains/cname_map.txt")
        [[ $cname_cnt -gt 0 ]] && log "CNAME records mapped: $cname_cnt"
    fi

    # Add resolved subdomains to alldomains for further scanning
    if [[ -f "$dnsx_out" ]]; then
        awk '{print $1}' "$dnsx_out" | anew "$alldomains" > /dev/null
    else
        cat "$merged" | anew "$alldomains" > /dev/null
    fi

    log "Total domains after enumeration: $(wc -l < "$alldomains")"

    # Check for interesting subdomains
    grep -iE "(admin|dev|test|stage|internal|api|vpn|mail|ftp|ssh|backup|db|database|prod|cdn)" \
        "$merged" > "$OUTPUT_DIR/subdomains/interesting_subs.txt" 2>/dev/null || true

    # Subdomain takeover check (if subjack/subzy available)
    if command -v subzy &>/dev/null; then
        info "Checking subdomain takeover with subzy..."
        subzy run --targets "$merged" --timeout "$TIMEOUT" \
            --output "$OUTPUT_DIR/vuln/subdomain_takeover.txt" 2>/dev/null || true
    fi
}

# ─────────────────────────────────────────────
# URL COLLECTION
# ─────────────────────────────────────────────
collect_urls() {
    section "URL Collection"

    if [[ "$RESUME" == true && -s "$OUTPUT_DIR/urls/allurls.txt" ]]; then
        log "Resume: urls/allurls.txt exists — skipping URL collection"
        return
    fi

    local alldomains="$OUTPUT_DIR/alldomains.txt"
    local allurls="$OUTPUT_DIR/urls/allurls.txt"
    local tmp_urls="$OUTPUT_DIR/urls/tmp_combined.txt"

    > "$tmp_urls"

    # Waybackurls
    if [[ "$SKIP_WAYBACK" == false ]]; then
        info "Fetching Wayback Machine URLs..."
        cat "$alldomains" | waybackurls 2> >(_logcap "$OUTPUT_DIR/logs/wayback.log") \
            > "$OUTPUT_DIR/urls/waybackurls.txt" || true
        log "Wayback: $(count_lines "$OUTPUT_DIR/urls/waybackurls.txt") URLs"
        cat "$OUTPUT_DIR/urls/waybackurls.txt" >> "$tmp_urls"

        # Also try Common Crawl via gau if available
        if command -v gau &>/dev/null; then
            info "Running gau (Common Crawl + OTX)..."
            cat "$alldomains" | gau --threads "$THREADS" \
                >> "$OUTPUT_DIR/urls/gau.txt" 2>/dev/null || true
            cat "$OUTPUT_DIR/urls/gau.txt" >> "$tmp_urls" 2>/dev/null || true
            log "gau: $(count_lines "$OUTPUT_DIR/urls/gau.txt") URLs"
        fi

        # waymore — deepest passive archive source (Wayback + Common Crawl + URLScan + VT/AlienVault)
        if command -v waymore &>/dev/null; then
            info "Running waymore (deep archive URL harvest)..."
            waymore -i "$(head -1 "$alldomains")" -mode U -oU "$OUTPUT_DIR/urls/waymore.txt" \
                2> >(_logcap "$OUTPUT_DIR/logs/waymore.log") >/dev/null || true
            # multi-domain: append the rest
            if [[ $(wc -l < "$alldomains") -gt 1 ]]; then
                tail -n +2 "$alldomains" | while IFS= read -r d; do
                    [[ -z "$d" ]] && continue
                    waymore -i "$d" -mode U -oU "$OUTPUT_DIR/urls/waymore_${d}.txt" \
                        2>/dev/null >/dev/null || true
                    cat "$OUTPUT_DIR/urls/waymore_${d}.txt" >> "$OUTPUT_DIR/urls/waymore.txt" 2>/dev/null || true
                done
            fi
            cat "$OUTPUT_DIR/urls/waymore.txt" >> "$tmp_urls" 2>/dev/null || true
            log "waymore: $(count_lines "$OUTPUT_DIR/urls/waymore.txt") URLs"
        elif command -v urlfinder &>/dev/null; then
            info "Running urlfinder (passive URL discovery)..."
            urlfinder -list "$alldomains" -silent -o "$OUTPUT_DIR/urls/urlfinder.txt" \
                2> >(_logcap "$OUTPUT_DIR/logs/urlfinder.log") || true
            cat "$OUTPUT_DIR/urls/urlfinder.txt" >> "$tmp_urls" 2>/dev/null || true
            log "urlfinder: $(count_lines "$OUTPUT_DIR/urls/urlfinder.txt") URLs"
        fi
    fi

    # Katana
    if [[ "$SKIP_KATANA" == false ]]; then
        info "Running Katana crawler (depth=$DEPTH)..."
        katana -list "$alldomains" \
            -d "$DEPTH" \
            -jc \
            -kf all \
            -fsu \
            -silent \
            -c "$THREADS" \
            -o "$OUTPUT_DIR/urls/katana.txt" \
            2> >(_logcap "$OUTPUT_DIR/logs/katana.log") || true
        log "Katana: $(count_lines "$OUTPUT_DIR/urls/katana.txt") URLs"
        cat "$OUTPUT_DIR/urls/katana.txt" >> "$tmp_urls" 2>/dev/null || true
    fi

    # GoSpider
    if [[ "$SKIP_GOSPIDER" == false ]]; then
        info "Running GoSpider..."
        sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s|^|https://|' "$alldomains" \
        | gospider -S - -t "$THREADS" --depth "$DEPTH" \
            --user-agent "$USER_AGENT" \
            2> >(_logcap "$OUTPUT_DIR/logs/gospider.log") \
        | sed -n 's/.*\(https:\/\/[^ ]*\).*/\1/p' \
        >> "$OUTPUT_DIR/urls/gospider.txt" 2>/dev/null || true
        log "GoSpider: $(count_lines "$OUTPUT_DIR/urls/gospider.txt") URLs"
        cat "$OUTPUT_DIR/urls/gospider.txt" >> "$tmp_urls" 2>/dev/null || true
    fi

    # Merge & deduplicate — filter static assets
    info "Merging and deduplicating URLs..."
    # The grep -v filters exit 1 when every line is filtered out (e.g. no URLs
    # collected at all, or all crawlers skipped); with pipefail that would abort
    # the whole run under set -e, so tolerate an empty/all-filtered pipeline.
    sort -u "$tmp_urls" \
        | grep -vE '\.(css|jpg|jpeg|png|gif|svg|ico|woff|woff2|ttf|eot|otf|map)($|\?)' \
        | grep -vE '^$' \
        | anew "$OUTPUT_DIR/urls/.allurls_raw.txt" > /dev/null || true
    # Ensure the raw file always exists for the steps that read it next.
    touch "$OUTPUT_DIR/urls/.allurls_raw.txt"

    log "Total unique URLs (before scope filter): $(count_lines "$OUTPUT_DIR/urls/.allurls_raw.txt")"

    # Drop out-of-scope URLs (facebook.com, youtube.com, cdn hosts, etc.)
    # picked up from links embedded in crawled pages.
    info "Filtering to in-scope domains/subdomains only..."
    filter_in_scope "$OUTPUT_DIR/urls/.allurls_raw.txt" "$allurls"

    local raw_count in_scope_count
    raw_count=$(count_lines "$OUTPUT_DIR/urls/.allurls_raw.txt")
    in_scope_count=$(count_lines "$allurls")
    log "Total unique URLs: ${BOLD}$in_scope_count${RESET} (dropped $((raw_count - in_scope_count)) out-of-scope)"

    # Extract unique subdomains from URLs (in-scope only, since allurls is now filtered)
    cat "$allurls" | unfurl -u domains 2>/dev/null \
        | anew "$OUTPUT_DIR/subdomains/all_subdomains.txt" > /dev/null || true
}

# ─────────────────────────────────────────────
# HTTP PROBING
# ─────────────────────────────────────────────
http_probe() {
    [[ "$SKIP_HTTPX" == true ]] && return
    section "HTTP Probing"

    if [[ "$RESUME" == true && -s "$OUTPUT_DIR/httpx/httpx_all.txt" ]]; then
        log "Resume: httpx/httpx_all.txt exists — skipping HTTP probing"
        return
    fi

    local allurls="$OUTPUT_DIR/urls/allurls.txt"
    local httpx_json="$OUTPUT_DIR/httpx/httpx_all.json"
    local httpx_all="$OUTPUT_DIR/httpx/httpx_all.txt"

    info "Running httpx on $(wc -l < "$allurls") URLs..."
    cat "$allurls" | httpx \
        -json \
        -status-code \
        -title \
        -tech-detect \
        -content-length \
        -follow-redirects \
        -threads "$THREADS" \
        -rate-limit "$RATE_LIMIT" \
        -timeout "$TIMEOUT" \
        -silent \
        -o "$httpx_json" \
        2> >(_logcap "$OUTPUT_DIR/logs/httpx.log") || true

    local total
    total=$(count_lines "$httpx_json")
    log "httpx probed: $total responses"

    if [[ ! -s "$httpx_json" ]]; then
        warn "httpx returned no results"
        return
    fi

    if ! command -v jq &>/dev/null; then
        warn "jq not installed — status code split and tech summary will be skipped"
        warn "Install with: sudo apt install jq"
        cp "$httpx_json" "$httpx_all"
        return
    fi

    # Human-readable line per URL, built from exact JSON fields (not bracket-string guessing)
    jq -r 'select(.url != null) |
        "\(.url) [\(.status_code // "-")] [\(.title // "-")] [\(((.tech // .technologies // []) | join(","))) ] [\(.content_length // "-")]"' \
        "$httpx_json" > "$httpx_all" 2>/dev/null || true

    # Split by EXACT status_code field — a URL with content-length 200 can never
    # land in httpx200.txt now, unlike the old bracket-substring grep.
    local codes=(200 204 301 302 307 401 403 404 500 503)
    for code in "${codes[@]}"; do
        jq -r --argjson c "$code" 'select(.status_code == $c) | .url' "$httpx_json" \
            > "$OUTPUT_DIR/httpx/httpx${code}.txt" 2>/dev/null || true
        local cnt; cnt=$(count_lines "$OUTPUT_DIR/httpx/httpx${code}.txt")
        [[ $cnt -gt 0 ]] && log "  [$code]: $cnt URLs"
    done

    # Everything else — status codes not in our known list
    jq -r --argjson known '[200,204,301,302,307,401,403,404,500,503]' \
        'select(.status_code as $s | ($known | index($s)) == null) | .url' \
        "$httpx_json" > "$OUTPUT_DIR/httpx/httpx_other.txt" 2>/dev/null || true

    # Tech detection summary — real technology names only, no status/length noise
    jq -r '(.tech // .technologies // [])[]?' "$httpx_json" 2>/dev/null \
        | sort | uniq -c | sort -rn \
        > "$OUTPUT_DIR/httpx/tech_summary.txt" 2>/dev/null || true

    # Web server (Server header) frequency summary — quick fingerprint of the
    # stack across all live hosts. Built from httpx's existing JSON, so the
    # httpx invocation and httpx_all.txt layout are unchanged.
    jq -r '.webserver // empty' "$httpx_json" 2>/dev/null \
        | sed '/^$/d' | sort | uniq -c | sort -rn \
        > "$OUTPUT_DIR/httpx/server_summary.txt" 2>/dev/null || true

    # WordPress detection
    grep -aEoi 'https?://[^/]+/(wp-content|wp-includes|wp-admin)/?.*' \
        "$OUTPUT_DIR/httpx/httpx200.txt" \
        > "$OUTPUT_DIR/httpx/potential_wp_sites.txt" 2>/dev/null || true
}

# ─────────────────────────────────────────────
# URL CLASSIFICATION
# ─────────────────────────────────────────────
classify_urls() {
    section "URL Classification"

    local allurls="$OUTPUT_DIR/urls/allurls.txt"
    local u="$OUTPUT_DIR/urls"

    declare -A patterns=(
        ["config_js"]="config\.js"
        ["asp"]="\.asp(\?|$)"
        ["aspx"]="\.aspx(\?|$)"
        ["php"]="\.php(\?|$)"
        ["jsp"]="\.jsp(\?|$)"
        ["jspx"]="\.jspx(\?|$)"
        ["js"]="\.js(\?|$)"
        ["injection"]="="
        ["apis_all"]="api"
        ["api_docs_endpoints"]="swagger|api-docs|graphql|graphiql|/v[0-9]+/"
        ["backups"]="\.(bak|old|backup|orig|save|swp)(\?|$)"
        ["archives_dbs"]="\.(sql|zip|tar|tar\.gz|tgz|gz|rar|7z)$"
        ["secrets"]="\.(env|ini|conf|cnf|pem|key|crt|pfx|p12)$"
        ["data_configs"]="\.(json|xml|yaml|yml|toml)$"
        ["logs"]="\.(log|out|err|war)$"
        ["documents"]="\.(doc|docx|xls|xlsx|ppt|pptx|pdf|csv|odp|ods)$"
        ["dev_scripts"]="\.(py|sh|bash|rb|pl|go)$"
        ["lfi_params"]="(\?|&)(file|path|include|page|view|folder|inc|document|template)="
        ["redirect_ssrf"]="(\?|&)(url|uri|link|dest|redirect|next|return|site|callback|webhook|host|domain|port|to|out)="
        ["idor_params"]="(\?|&)(id|user|account|number|order|profile|key|token|uid|pid)="
        ["admin_panels"]="/(admin|dashboard|panel|manage|cpanel|backend|control|superuser)"
        ["dev_envs"]="(dev|test|stage|staging|uat|demo|sandbox|qa)"
        ["sensitive_keywords"]="(internal|private|secret|backup|old|tmp|temp|hidden)"
        ["ssrf_internal"]="(169\.254\.169\.254|localhost|127\.0\.0\.1|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)"
        ["xss_params"]="(\?|&)(q|s|search|query|keyword|lang|input|name|value|msg|message|error|debug|output)="
        ["sqli_params"]="(\?|&)(id|cat|catid|item|product|num|page|year|month|day|sort|order)="
        ["upload_params"]="(\?|&)(upload|file|attach|attachment|img|image|photo|avatar|thumb)="
        ["debug_endpoints"]="/(debug|trace|info|status|health|ping|test|version|server-info|phpinfo)"
        ["oauth_endpoints"]="/(oauth|callback|authorize|token|auth|login|logout|sso)"
        ["aws_s3"]="(s3\.amazonaws\.com|\.s3\.amazonaws\.com|\.s3-)"
        ["jwt_endpoints"]="(token|jwt|bearer|auth)"
    )

    for name in "${!patterns[@]}"; do
        grep -aiEo "https?://[^ ]+" "$allurls" 2>/dev/null \
            | grep -aiE "${patterns[$name]}" \
            > "$u/${name}.txt" 2>/dev/null || true
        local cnt; cnt=$(count_lines "$u/${name}.txt")
        [[ $cnt -gt 0 ]] && log "  $name: $cnt"
    done

    # Catch-all "others"
    grep -aviE 'config\.js|\.asp|\.txt|\.php|\.jspx?|\.aspx|\.js|=|api|\.bak$|\.old$|\.backup$|\.orig$|\.save$|\.swp$|\.sql$|\.zip$|\.tar(\.gz)?$|\.tgz$|\.gz$|\.rar$|\.7z$|\.env$|\.ini$|\.conf$|\.cnf$|\.pem$|\.key$|\.crt$|\.pfx$|\.p12$' \
        "$allurls" > "$u/others.txt" 2>/dev/null || true
}

# ─────────────────────────────────────────────
# NUCLEI SCANNING
# ─────────────────────────────────────────────
run_nuclei() {
    [[ "$RUN_NUCLEI" == false ]] && return
    ! command -v nuclei &>/dev/null && { warn "nuclei not installed, skipping"; return; }
    section "Nuclei Vulnerability Scanning"

    local httpx200="$OUTPUT_DIR/httpx/httpx200.txt"
    local nuclei_out="$OUTPUT_DIR/vuln/nuclei_results.txt"
    local nuclei_critical="$OUTPUT_DIR/vuln/nuclei_critical.txt"

    info "Updating nuclei templates..."
    nuclei -update-templates -silent 2>/dev/null || true

    local oob_args=()
    [[ "$RUN_OOB" == true && -n "$INTERACTSH_SERVER" ]] && oob_args=(-interactsh-server "$INTERACTSH_SERVER")

    info "Running nuclei on $(count_lines "$httpx200") live URLs..."
    nuclei -l "$httpx200" \
        -t "$NUCLEI_TEMPLATES" \
        "${oob_args[@]}" \
        -severity critical,high,medium \
        -rate-limit "$RATE_LIMIT" \
        -c "$THREADS" \
        -timeout "$TIMEOUT" \
        -silent \
        -o "$nuclei_out" \
        2> >(_logcap "$OUTPUT_DIR/logs/nuclei.log") || true

    # Separate critical/high
    grep -iE "critical|high" "$nuclei_out" > "$nuclei_critical" 2>/dev/null || true

    log "Nuclei findings: $(count_lines "$nuclei_out")"
    log "Critical/High: $(count_lines "$nuclei_critical")"

    # Run specific checks
    # CVE checks only
    nuclei -l "$httpx200" -t "$NUCLEI_TEMPLATES/cves/" \
        -silent -o "$OUTPUT_DIR/vuln/nuclei_cves.txt" 2>/dev/null || true

    # Exposed panels
    nuclei -l "$httpx200" -t "$NUCLEI_TEMPLATES/exposed-panels/" \
        -silent -o "$OUTPUT_DIR/vuln/exposed_panels.txt" 2>/dev/null || true

    # Default credentials
    nuclei -l "$httpx200" -t "$NUCLEI_TEMPLATES/default-logins/" \
        -silent -o "$OUTPUT_DIR/vuln/default_logins.txt" 2>/dev/null || true
}

# ─────────────────────────────────────────────
# SCREENSHOTS
# ─────────────────────────────────────────────
run_screenshots() {
    [[ "$RUN_SCREENSHOTS" == false ]] && return
    section "Screenshots"

    local httpx200="$OUTPUT_DIR/httpx/httpx200.txt"

    if command -v gowitness &>/dev/null; then
        info "Taking screenshots with gowitness..."
        gowitness file -f "$httpx200" \
            --screenshot-path "$OUTPUT_DIR/screenshots/" \
            --threads "$THREADS" \
            2> >(_logcap "$OUTPUT_DIR/logs/gowitness.log") || true
        log "Screenshots saved to $OUTPUT_DIR/screenshots/"
    elif command -v aquatone &>/dev/null; then
        info "Taking screenshots with aquatone..."
        cat "$httpx200" | aquatone \
            -out "$OUTPUT_DIR/screenshots/" \
            -threads "$THREADS" \
            2> >(_logcap "$OUTPUT_DIR/logs/aquatone.log") || true
    else
        warn "Neither gowitness nor aquatone installed"
    fi
}

# ─────────────────────────────────────────────
# SECRETS / GITLEAKS
# ─────────────────────────────────────────────
run_gitleaks() {
    [[ "$RUN_GITLEAKS" == false ]] && return
    ! command -v gitleaks &>/dev/null && { warn "gitleaks not installed, skipping"; return; }
    section "Secret Scanning (JS/Config files)"

    local js_urls="$OUTPUT_DIR/urls/js.txt"
    local secrets_dir="$OUTPUT_DIR/leaks"
    local download_dir="$secrets_dir/downloaded"
    mkdir -p "$download_dir"

    info "Downloading JS files for secret scanning..."
    while IFS= read -r url; do
        local filename
        filename=$(echo "$url" | md5sum | cut -d' ' -f1).js
        curl -sk --max-time 10 -A "$USER_AGENT" "$url" \
            -o "$download_dir/$filename" 2>/dev/null || true
    done < "$js_urls"

    info "Running gitleaks on downloaded files..."
    gitleaks detect --source "$download_dir" \
        --report-format json \
        --report-path "$secrets_dir/gitleaks_report.json" \
        --no-git 2> >(_logcap "$OUTPUT_DIR/logs/gitleaks.log") || true

    # Also grep for common secrets inline
    grep -rEio "(api_key|apikey|api-key|secret|password|passwd|token|access_key|private_key|bearer|auth_token)\s*[=:]\s*['\"]?[A-Za-z0-9_/+=-]{20,}" \
        "$download_dir/" > "$secrets_dir/grep_secrets.txt" 2>/dev/null || true

    log "Secrets scan done. Check: $secrets_dir/"
}

# ─────────────────────────────────────────────
# S3 / CLOUD STORAGE CHECK
# ─────────────────────────────────────────────
cloud_storage_check() {
    section "Cloud Storage Buckets"

    local alldomains="$OUTPUT_DIR/alldomains.txt"
    local allurls="$OUTPUT_DIR/urls/allurls.txt"

    # S3 buckets from DNS
    if command -v dig &>/dev/null; then
        while IFS= read -r domain; do
            dig "$domain" +short 2>/dev/null | grep -i "s3.amazon" >> "$OUTPUT_DIR/dns/s3_amazon.txt" 2>/dev/null || true
        done < "$alldomains"
    fi

    # S3 from URLs
    grep -iE "(s3\.amazonaws\.com|\.s3\.amazonaws\.com|\.s3-|storage\.googleapis\.com|\.blob\.core\.windows\.net)" \
        "$allurls" > "$OUTPUT_DIR/dns/cloud_storage_urls.txt" 2>/dev/null || true

    # Check if S3 buckets are accessible
    if [[ -s "$OUTPUT_DIR/dns/cloud_storage_urls.txt" ]]; then
        info "Checking cloud storage accessibility..."
        while IFS= read -r url; do
            local code
            code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time "$TIMEOUT" "$url" 2>/dev/null || echo "000")
            if [[ "$code" == "200" || "$code" == "403" ]]; then
                echo "[$code] $url" >> "$OUTPUT_DIR/dns/cloud_storage_results.txt"
                [[ "$code" == "200" ]] && warn "PUBLIC bucket: $url"
            fi
        done < "$OUTPUT_DIR/dns/cloud_storage_urls.txt"
    fi

    log "Cloud storage check done"
}

# ─────────────────────────────────────────────
# PARAMETER GUESSING
# ─────────────────────────────────────────────
guess_parameters() {
    [[ "$RUN_PARAMS" == false ]] && return
    ! command -v arjun &>/dev/null && { warn "arjun not installed, skipping parameter guessing"; return; }
    section "Parameter Guessing"

    local roots="$OUTPUT_DIR/root_domains.txt"
    local params_dir="$OUTPUT_DIR/params"
    mkdir -p "$params_dir"

    while IFS= read -r domain; do
        [[ -z "$domain" ]] && continue
        info "Guessing parameters: $domain"
        local outfile="$params_dir/${domain}.txt"
        timeout 180 arjun -u "https://$domain/" -t 20 -oT "$outfile" --stable \
            > >(_logcap "$OUTPUT_DIR/logs/arjun.log") 2>&1 || true
        if [[ -s "$outfile" ]]; then
            local cnt; cnt=$(wc -l < "$outfile")
            log "  $domain: $cnt parameter(s) found"
        fi
    done < "$roots"

    cat "$params_dir"/*.txt 2>/dev/null | sort -u > "$params_dir/all_params.txt" || true
    local total; total=$(count_lines "$params_dir/all_params.txt")
    log "Parameter guessing done: $total unique parameter(s) → $params_dir/"
}

# ─────────────────────────────────────────────
# PORT SCANNING
# ─────────────────────────────────────────────
port_scan() {
    [[ "$RUN_PORTS" == false ]] && return
    ! command -v naabu &>/dev/null && { warn "naabu not installed, skipping port scan"; return; }
    section "Port Scanning"

    local alldomains="$OUTPUT_DIR/alldomains.txt"
    local ports_dir="$OUTPUT_DIR/ports"
    mkdir -p "$ports_dir"

    info "Scanning top 100 ports across $(wc -l < "$alldomains") host(s)..."
    naabu -list "$alldomains" \
        -top-ports 100 \
        -rate "$RATE_LIMIT" \
        -c "$THREADS" \
        -silent \
        -o "$ports_dir/open_ports.txt" \
        2> >(_logcap "$OUTPUT_DIR/logs/naabu.log") || true

    local cnt; cnt=$(count_lines "$ports_dir/open_ports.txt")
    log "Open ports found: $cnt"

    # Group per host for readability
    if [[ -s "$ports_dir/open_ports.txt" ]]; then
        awk -F: '{print $1}' "$ports_dir/open_ports.txt" | sort -u \
        | while read -r host; do
            [[ -z "$host" ]] && continue
            grep "^${host}:" "$ports_dir/open_ports.txt" > "$ports_dir/${host}_ports.txt" 2>/dev/null || true
        done
    fi
}

# ─────────────────────────────────────────────
# ACTIVE OPEN REDIRECT TESTING
# ─────────────────────────────────────────────
test_open_redirects() {
    [[ "$RUN_REDIRECT_TEST" == false ]] && return
    section "Active Open Redirect Testing"

    local infile="$OUTPUT_DIR/urls/redirect_ssrf.txt"
    local outfile="$OUTPUT_DIR/vuln/open_redirect_confirmed.txt"
    local payload_host="evil-recon-canary.test"

    mkdir -p "$OUTPUT_DIR/vuln"
    > "$outfile"

    if [[ ! -s "$infile" ]]; then
        warn "No redirect/SSRF parameter URLs to test"
        return
    fi

    # Multiple payloads: the naive full-URL PLUS the filter bypasses that make
    # the single-payload version miss real bugs — scheme-relative, backslash,
    # missing-slash, whitelisted-prefix, null-byte, and @-host tricks. A plain
    # full-URL test alone flags only the most trivially-broken endpoints; these
    # variants are what actually find filtered-but-bypassable open redirects
    # (which chain into OAuth token theft, so they are worth catching).
    local payloads=(
        "https://${payload_host}/"
        "//${payload_host}/"
        "/\\${payload_host}/"
        "https:/${payload_host}/"
        "https://target.com.${payload_host}/"
        "https://${payload_host}%00.target.com/"
        "https://target.com@${payload_host}/"
    )

    local total; total=$(wc -l < "$infile")
    info "Testing $total URL(s) × ${#payloads[@]} payloads for open redirect (canary: $payload_host)..."

    local count=0
    while IFS= read -r url; do
        [[ -z "$url" ]] && continue
        count=$((count+1))
        local p
        for p in "${payloads[@]}"; do
            # Replace each parameter VALUE with the payload
            local test_url=""
            if command -v qsreplace &>/dev/null; then
                test_url=$(echo "$url" | qsreplace "$p" 2>/dev/null || true)
            fi
            [[ -z "$test_url" ]] && test_url=$(echo "$url" | sed "s#=[^&]*#=${p}#g")

            # Capture response headers + a little body — catches Location-header
            # redirects AND meta-refresh / JS (location.href=) redirects.
            local resp
            resp=$(timeout 10 curl -sk -D - --max-time 8 -A "$USER_AGENT" "$test_url" 2>/dev/null \
                   | head -c 8000 || true)

            if echo "$resp" | grep -qiE "^location:[[:space:]]*(https?:)?/+[^[:space:]]*${payload_host}" \
               || echo "$resp" | grep -qiE "(url=|location(\.href)?[ ]*[=:][ ]*['\"]?)[^\"'> ]*${payload_host}"; then
                warn "  OPEN REDIRECT: $url  [payload: $p]"
                {
                    echo "URL      : $url"
                    echo "Payload  : $p"
                    echo "Test URL : $test_url"
                    echo "Evidence : $(echo "$resp" | grep -iE "^location:|url=|location.href" | head -1 | tr -d '\r')"
                    echo ""
                } >> "$outfile"
                break   # one confirmed payload per URL is enough
            fi
        done
    done < "$infile"

    local found_count
    # grep -c prints its own "0" on no match (exit 1); only fall back to 0 when
    # the command itself fails, otherwise we get "0\n0" and a [[ -gt ]] error.
    found_count=$(grep -c "^URL" "$outfile" 2>/dev/null) || found_count=0
    if [[ "$found_count" -gt 0 ]]; then
        warn "${BOLD}Open redirect CONFIRMED on $found_count URL(s)! → $outfile${RESET}"
    else
        log "No confirmed open redirects (tested $count URLs × ${#payloads[@]} payloads)"
    fi
}

# ─────────────────────────────────────────────
# ACTIVE CHECKS — CORS misconfig + .git exposure
# ─────────────────────────────────────────────
check_cors() {
    local httpx200="$OUTPUT_DIR/httpx/httpx200.txt"
    [[ -s "$httpx200" ]] || return
    info "Testing CORS misconfiguration..."

    local outfile="$OUTPUT_DIR/vuln/cors_misconfig.txt"
    local canary="https://evil-recon-canary.test"
    > "$outfile"

    # Test once per unique scheme+host — CORS policy is host-level,
    # so testing every path would be redundant and much slower.
    local hosts_file
    hosts_file="$(mktemp)"
    awk -F/ '{print $1"//"$3}' "$httpx200" | sort -u > "$hosts_file"

    info "Testing CORS on $(wc -l < "$hosts_file") unique host(s)..."

    cat "$hosts_file" | xargs -P "$THREADS" -I HOST bash -c '
        u="HOST"
        headers=$(timeout 8 curl -sk -D - -o /dev/null --max-time 6 \
            -H "Origin: '"$canary"'" -A "'"$USER_AGENT"'" "$u" 2>/dev/null)
        acao=$(echo "$headers" | grep -i "^access-control-allow-origin:" | head -1)
        acac=$(echo "$headers" | grep -i "^access-control-allow-credentials:" | head -1)
        if echo "$acao" | grep -qi "'"$canary"'"; then
            echo "REFLECTED ORIGIN: $u -> $acao" >> "'"$outfile"'"
        fi
        if echo "$acao" | grep -q "\*" && echo "$acac" | grep -qi "true"; then
            echo "WILDCARD+CREDENTIALS: $u -> $acao / $acac" >> "'"$outfile"'"
        fi
    ' 2>/dev/null || true

    rm -f "$hosts_file"
    local cnt; cnt=$(count_lines "$outfile")
    [[ $cnt -gt 0 ]] && warn "CORS issues found: $cnt → $outfile" || log "No CORS issues found"
}

check_git_exposure() {
    local alldomains="$OUTPUT_DIR/alldomains.txt"
    local outfile="$OUTPUT_DIR/vuln/git_exposure.txt"
    > "$outfile"
    info "Checking for exposed .git directories..."

    cat "$alldomains" | xargs -P "$THREADS" -I DOMAIN bash -c '
        d="DOMAIN"
        for scheme in https http; do
            code=$(timeout 8 curl -sk -o /dev/null -w "%{http_code}" --max-time 6 \
                "${scheme}://${d}/.git/config" 2>/dev/null || echo "000")
            if [[ "$code" == "200" ]]; then
                echo "${scheme}://${d}/.git/config [200]" >> "'"$outfile"'"
                break
            fi
        done
    ' 2>/dev/null || true

    local cnt; cnt=$(count_lines "$outfile")
    [[ $cnt -gt 0 ]] && warn "${BOLD}.git exposure found: $cnt! → $outfile${RESET}" || log "No .git exposure found"
}

run_active_checks() {
    [[ "$RUN_ACTIVE_CHECKS" == false ]] && return
    section "Active Vulnerability Checks"
    mkdir -p "$OUTPUT_DIR/vuln"
    check_cors
    check_git_exposure
}

# ─────────────────────────────────────────────
# NOTIFICATIONS
# ─────────────────────────────────────────────
send_notification() {
    [[ "$NOTIFY" == false ]] && return

    local total_subs total_urls total_httpx200 total_vulns
    total_subs=$(count_lines "$OUTPUT_DIR/subdomains/all_subdomains.txt")
    total_urls=$(count_lines "$OUTPUT_DIR/urls/allurls.txt")
    total_httpx200=$(count_lines "$OUTPUT_DIR/httpx/httpx200.txt")
    total_vulns=$(count_lines "$OUTPUT_DIR/vuln/nuclei_results.txt")

    local msg="🔍 *Recon Complete*
Target: ${DOMAIN:-$DOMAIN_LIST}
Subdomains: $total_subs
URLs: $total_urls
Live (200): $total_httpx200
Nuclei findings: $total_vulns
Output: $OUTPUT_DIR"

    if [[ -n "$SLACK_WEBHOOK" ]]; then
        curl -s -X POST -H 'Content-type: application/json' \
            --data "{\"text\":\"$msg\"}" "$SLACK_WEBHOOK" > /dev/null 2>&1 || true
        log "Slack notification sent"
    fi

    if [[ -n "$DISCORD_WEBHOOK" ]]; then
        curl -s -X POST -H 'Content-type: application/json' \
            --data "{\"content\":\"$msg\"}" "$DISCORD_WEBHOOK" > /dev/null 2>&1 || true
        log "Discord notification sent"
    fi
}

# ─────────────────────────────────────────────
# SUMMARY REPORT
# ─────────────────────────────────────────────
generate_report() {
    section "Generating Summary Report"

    local report="$OUTPUT_DIR/reports/summary.md"
    local total_subs total_urls live200 live403 redirect_confirmed

    total_subs=$(count_lines "$OUTPUT_DIR/subdomains/all_subdomains.txt")
    total_urls=$(count_lines "$OUTPUT_DIR/urls/allurls.txt")
    live200=$(count_lines "$OUTPUT_DIR/httpx/httpx200.txt")
    live403=$(count_lines "$OUTPUT_DIR/httpx/httpx403.txt")
    # grep -c emits its own "0" on no match; only default to 0 when it errors,
    # so the table cell stays a single integer instead of "0\n0".
    redirect_confirmed=$(grep -c "^URL" "$OUTPUT_DIR/vuln/open_redirect_confirmed.txt" 2>/dev/null) || redirect_confirmed=0

    cat > "$report" <<EOF
# Recon Report — $(date)

## Target
- Domain(s): **${DOMAIN:-$DOMAIN_LIST}**
- Output dir: \`$OUTPUT_DIR\`

## Summary
| Metric | Count |
|---|---|
| Subdomains found | $total_subs |
| Total unique URLs | $total_urls |
| Live URLs (200) | $live200 |
| Forbidden (403) | $live403 |
| Zone transfers | $(count_lines "$OUTPUT_DIR/dns/zone_transfers.txt") |
| Nuclei findings | $(count_lines "$OUTPUT_DIR/vuln/nuclei_results.txt") |
| Open redirects confirmed | $redirect_confirmed |
| CORS issues | $(count_lines "$OUTPUT_DIR/vuln/cors_misconfig.txt") |
| .git exposures | $(count_lines "$OUTPUT_DIR/vuln/git_exposure.txt") |
| Open ports | $(count_lines "$OUTPUT_DIR/ports/open_ports.txt") |
| Parameters guessed | $(count_lines "$OUTPUT_DIR/params/all_params.txt") |
| Permutations resolved | $(count_lines "$OUTPUT_DIR/subdomains/permutations_resolved.txt") |
| Content paths found | $(count_lines "$OUTPUT_DIR/content/all_found.txt") |
| XSS reflected (kxss) | $(count_lines "$OUTPUT_DIR/vuln/kxss_reflected.txt") |
| dalfox findings | $(count_lines "$OUTPUT_DIR/vuln/dalfox_results.txt") |
| Leak OSINT records | $(cat "$OUTPUT_DIR/osint/"*.jsonl 2>/dev/null | wc -l 2>/dev/null || echo 0) |

## URL Classification
| Category | Count |
|---|---|
EOF

    local url_dir="$OUTPUT_DIR/urls"
    for f in "$url_dir"/*.txt; do
        [[ "$f" == *allurls* ]] && continue
        local name count
        name=$(basename "$f" .txt)
        count=$(count_lines "$f")
        [[ $count -gt 0 ]] && echo "| $name | $count |" >> "$report"
    done

    cat >> "$report" <<EOF

## High-Value Findings
### Admin Panels
\`\`\`
$(cat "$OUTPUT_DIR/urls/admin_panels.txt" 2>/dev/null | head -20 || echo "None found")
\`\`\`

### Potential LFI Parameters
\`\`\`
$(cat "$OUTPUT_DIR/urls/lfi_params.txt" 2>/dev/null | head -20 || echo "None found")
\`\`\`

### SSRF/Redirect Parameters
\`\`\`
$(cat "$OUTPUT_DIR/urls/redirect_ssrf.txt" 2>/dev/null | head -20 || echo "None found")
\`\`\`

### Confirmed Open Redirects
\`\`\`
$(cat "$OUTPUT_DIR/vuln/open_redirect_confirmed.txt" 2>/dev/null | head -30 || echo "None found (run with --test-redirects)")
\`\`\`

### CORS Misconfigurations
\`\`\`
$(cat "$OUTPUT_DIR/vuln/cors_misconfig.txt" 2>/dev/null | head -20 || echo "None found (run with --active-checks)")
\`\`\`

### Exposed .git Directories
\`\`\`
$(cat "$OUTPUT_DIR/vuln/git_exposure.txt" 2>/dev/null | head -20 || echo "None found (run with --active-checks)")
\`\`\`

### CNAME Records
\`\`\`
$(cat "$OUTPUT_DIR/dns/cname_records.txt" 2>/dev/null | head -20 || echo "None recorded")
\`\`\`

### Interesting Subdomains
\`\`\`
$(cat "$OUTPUT_DIR/subdomains/interesting_subs.txt" 2>/dev/null | head -20 || echo "None found")
\`\`\`

### Top Web Servers
\`\`\`
$(cat "$OUTPUT_DIR/httpx/server_summary.txt" 2>/dev/null | head -20 || echo "None recorded")
\`\`\`

### Content Discovery (top)
\`\`\`
$(cat "$OUTPUT_DIR/content/all_found.txt" 2>/dev/null | head -20 || echo "None found (run with --fuzz)")
\`\`\`

### XSS Candidates (dalfox)
\`\`\`
$(cat "$OUTPUT_DIR/vuln/dalfox_results.txt" 2>/dev/null | head -20 || echo "None found (run with --dalfox)")
\`\`\`

### CDN / WAF Classification
\`\`\`
$(cat "$OUTPUT_DIR/enrich/cdn_waf.txt" 2>/dev/null | head -20 || echo "None (run with --enrich)")
\`\`\`

### Credential-Leak OSINT (file list only — contents are sensitive)
\`\`\`
$(ls -1 "$OUTPUT_DIR/osint/"*.jsonl 2>/dev/null | sed "s#$OUTPUT_DIR/##" || echo "None (run with --leaks)")
\`\`\`
> Stored with restricted permissions in \`osint/\`. Review manually. Do NOT use discovered credentials to authenticate — that is out of scope on virtually every program.

## Recommendations
- Review all 403 URLs for bypass techniques
- Test LFI parameter files manually
- Check SSRF/redirect parameters
- Manually verify nuclei findings
- Review exposed admin panels
- Investigate any confirmed open redirects for chaining into OAuth/token theft
- Check CNAME records pointing to unclaimed cloud resources for takeover

EOF

    log "Report saved to: $report"
    echo -e "\n${BOLD}${GREEN}════════════════════════════════════════${RESET}"
    echo -e "${BOLD}${GREEN}  Recon Complete!${RESET}"
    echo -e "${BOLD}${GREEN}════════════════════════════════════════${RESET}"
    printf "  %-22s %s\n" "Output dir:"     "$OUTPUT_DIR"
    printf "  %-22s %s\n" "Subdomains:"     "$total_subs"
    printf "  %-22s %s\n" "Total URLs:"     "$total_urls"
    printf "  %-22s %s\n" "Live (200):"     "$live200"
    printf "  %-22s %s\n" "Forbidden (403):" "$live403"
    echo -e "${BOLD}${GREEN}════════════════════════════════════════${RESET}\n"
}

# ─────────────────────────────────────────────
# CONTENT WORDLIST RESOLUTION (--fuzz)
# ─────────────────────────────────────────────
resolve_content_wordlist() {
    [[ -n "$CONTENT_WORDLIST" && -f "$CONTENT_WORDLIST" ]] && return 0
    local candidate
    for candidate in "${CONTENT_WORDLIST_FALLBACKS[@]}"; do
        if [[ -f "$candidate" ]]; then
            CONTENT_WORDLIST="$candidate"
            return 0
        fi
    done
    return 1
}

# ─────────────────────────────────────────────
# SUBDOMAIN PERMUTATIONS (--permute)
#   Generate name permutations (gotator/dnsgen) from discovered subs and
#   resolve them (puredns if available, else dnsx). Newly resolved hosts are
#   appended to all_subdomains.txt and alldomains.txt so every later stage
#   (httpx, nuclei, fuzzing) includes them.
# ─────────────────────────────────────────────
permute_subdomains() {
    [[ "$RUN_PERMUTE" == false ]] && return
    section "Subdomain Permutations"

    local merged="$OUTPUT_DIR/subdomains/all_subdomains.txt"
    local alldomains="$OUTPUT_DIR/alldomains.txt"
    local perms="$OUTPUT_DIR/subdomains/permutations.txt"
    local resolved="$OUTPUT_DIR/subdomains/permutations_resolved.txt"

    [[ -s "$merged" ]] || { warn "No subdomains to permute (run without --skip-subfinder)"; return; }
    if [[ "$RESUME" == true && -s "$resolved" ]]; then
        log "Resume: permutations_resolved.txt exists — skipping"; return
    fi

    if command -v gotator &>/dev/null; then
        info "Generating permutations with gotator..."
        gotator -sub "$merged" -depth 1 -numbers 3 -mindup -adv -md -silent \
            2> >(_logcap "$OUTPUT_DIR/logs/gotator.log") | sort -u > "$perms" || true
    elif command -v dnsgen &>/dev/null; then
        info "Generating permutations with dnsgen..."
        dnsgen "$merged" 2>/dev/null | sort -u > "$perms" || true
    else
        warn "Neither gotator nor dnsgen installed — skipping permutations"
        return
    fi
    log "Permutations generated: $(count_lines "$perms")"
    [[ -s "$perms" ]] || return

    if command -v puredns &>/dev/null; then
        info "Resolving permutations with puredns..."
        local pd_args=(resolve "$perms" --quiet)
        [[ -n "$CUSTOM_RESOLVERS" ]] && pd_args+=(-r "$CUSTOM_RESOLVERS")
        puredns "${pd_args[@]}" 2> >(_logcap "$OUTPUT_DIR/logs/puredns.log") \
            | sort -u > "$resolved" || true
    elif command -v dnsx &>/dev/null; then
        info "Resolving permutations with dnsx..."
        dnsx -silent -l "$perms" -threads "$THREADS" "${RESOLVER_ARGS[@]}" \
            2> >(_logcap "$OUTPUT_DIR/logs/dnsx.log") | sort -u > "$resolved" || true
    else
        warn "No resolver (puredns/dnsx) — permutations left unresolved"
        return
    fi

    local cnt; cnt=$(count_lines "$resolved")
    log "Permutations resolved: $cnt new candidate host(s)"
    if [[ $cnt -gt 0 ]]; then
        anew "$merged" < "$resolved" > /dev/null || true
        anew "$alldomains" < "$resolved" > /dev/null || true
    fi
}

# ─────────────────────────────────────────────
# CONTENT / DIRECTORY DISCOVERY (--fuzz)
#   feroxbuster (preferred, recursive-capable) or ffuf against live hosts.
# ─────────────────────────────────────────────
content_discovery() {
    [[ "$RUN_FUZZ" == false ]] && return
    section "Content Discovery"

    if ! resolve_content_wordlist; then
        warn "No content-discovery wordlist found (pass -W or install SecLists) — skipping"
        return
    fi
    info "Content wordlist: $CONTENT_WORDLIST"

    local cd_dir="$OUTPUT_DIR/content"
    mkdir -p "$cd_dir"

    # Target live hosts: unique scheme+host from 200/401/403 lists
    local hosts_file="$cd_dir/.targets.txt"
    cat "$OUTPUT_DIR/httpx/httpx200.txt" "$OUTPUT_DIR/httpx/httpx401.txt" \
        "$OUTPUT_DIR/httpx/httpx403.txt" 2>/dev/null \
        | awk -F/ 'NF>=3{print $1"//"$3}' | sort -u > "$hosts_file" || true

    if [[ ! -s "$hosts_file" ]]; then
        warn "No live hosts to fuzz (run HTTP probing first)"; rm -f "$hosts_file"; return
    fi
    if [[ "$RESUME" == true && -s "$cd_dir/all_found.txt" ]]; then
        log "Resume: content/all_found.txt exists — skipping"; rm -f "$hosts_file"; return
    fi
    info "Fuzzing $(wc -l < "$hosts_file") host(s)..."

    if command -v feroxbuster &>/dev/null; then
        feroxbuster --stdin --wordlist "$CONTENT_WORDLIST" \
            --threads "$THREADS" --timeout "$TIMEOUT" \
            --status-codes 200,204,301,302,307,401,403,405 \
            --no-recursion --silent \
            --output "$cd_dir/feroxbuster.txt" < "$hosts_file" \
            2> >(_logcap "$OUTPUT_DIR/logs/feroxbuster.log") || true
        cp "$cd_dir/feroxbuster.txt" "$cd_dir/all_found.txt" 2>/dev/null || true
    elif command -v ffuf &>/dev/null; then
        while IFS= read -r host; do
            [[ -z "$host" ]] && continue
            local safe; safe=$(echo "$host" | sed 's#[^A-Za-z0-9]#_#g')
            ffuf -u "${host}/FUZZ" -w "$CONTENT_WORDLIST" \
                -t "$THREADS" -timeout "$TIMEOUT" \
                -mc 200,204,301,302,307,401,403,405 \
                -ac -s -o "$cd_dir/ffuf_${safe}.json" -of json \
                2> >(_logcap "$OUTPUT_DIR/logs/ffuf.log") || true
        done < "$hosts_file"
        if command -v jq &>/dev/null; then
            cat "$cd_dir"/ffuf_*.json 2>/dev/null \
                | jq -r '.results[]?.url' 2>/dev/null | sort -u > "$cd_dir/all_found.txt" || true
        else
            cat "$cd_dir"/ffuf_*.json 2>/dev/null | sort -u > "$cd_dir/all_found.txt" || true
        fi
    else
        warn "Neither feroxbuster nor ffuf installed — skipping content discovery"
        rm -f "$hosts_file"; return
    fi

    rm -f "$hosts_file"
    log "Content discovery done: $(count_lines "$cd_dir/all_found.txt") path(s) → $cd_dir/"
}

# ─────────────────────────────────────────────
# XSS CANDIDATE SCAN (--dalfox)
#   kxss to flag reflected/unfiltered chars, dalfox for verification.
# ─────────────────────────────────────────────
xss_scan() {
    [[ "$RUN_DALFOX" == false ]] && return
    section "XSS Candidate Scan"

    local xparams="$OUTPUT_DIR/urls/xss_params.txt"
    local inj="$OUTPUT_DIR/urls/injection.txt"
    local xdir="$OUTPUT_DIR/vuln"
    mkdir -p "$xdir"

    local candidates="$xdir/.xss_candidates.txt"
    cat "$xparams" "$inj" 2>/dev/null | sort -u > "$candidates" || true
    if [[ ! -s "$candidates" ]]; then
        warn "No parameterized URLs to test for XSS"; rm -f "$candidates"; return
    fi

    # kxss — fast reflection/char-escaping triage
    if command -v kxss &>/dev/null; then
        info "Running kxss reflection triage..."
        kxss < "$candidates" 2> >(_logcap "$OUTPUT_DIR/logs/kxss.log") \
            > "$xdir/kxss_reflected.txt" || true
        log "kxss reflected candidates: $(count_lines "$xdir/kxss_reflected.txt")"
    fi

    # dalfox — verification (non-destructive; alert-based PoC)
    if command -v dalfox &>/dev/null; then
        info "Running dalfox on $(wc -l < "$candidates") candidate URL(s)..."
        dalfox file "$candidates" --no-spinner --silence --skip-bav \
            --worker "$THREADS" --timeout "$TIMEOUT" \
            -o "$xdir/dalfox_results.txt" \
            2> >(_logcap "$OUTPUT_DIR/logs/dalfox.log") || true
        log "dalfox findings: $(count_lines "$xdir/dalfox_results.txt")"
    else
        warn "dalfox not installed — only kxss triage performed"
    fi
    rm -f "$candidates"
}

# ─────────────────────────────────────────────
# HOST ENRICHMENT (--enrich)
#   cdncheck (CDN/WAF classification), tlsx (TLS SAN harvest → more subs),
#   asnmap + mapcidr (org ASN → CIDR ranges).
# ─────────────────────────────────────────────
enrich_hosts() {
    [[ "$RUN_ENRICH" == false ]] && return
    section "Host Enrichment"

    local merged="$OUTPUT_DIR/subdomains/all_subdomains.txt"
    local alldomains="$OUTPUT_DIR/alldomains.txt"
    local roots="$OUTPUT_DIR/root_domains.txt"
    local edir="$OUTPUT_DIR/enrich"
    mkdir -p "$edir"
    [[ -s "$merged" ]] || merged="$alldomains"

    if command -v cdncheck &>/dev/null; then
        info "Classifying CDN/WAF with cdncheck..."
        cdncheck -resp -silent < "$merged" \
            2> >(_logcap "$OUTPUT_DIR/logs/cdncheck.log") \
            > "$edir/cdn_waf.txt" || true
        log "cdncheck: $(count_lines "$edir/cdn_waf.txt") classified"
    else
        warn "cdncheck not installed — skipping CDN/WAF classification"
    fi

    if command -v tlsx &>/dev/null; then
        info "Harvesting TLS SANs with tlsx..."
        tlsx -san -cn -silent -resp-only < "$merged" \
            2> >(_logcap "$OUTPUT_DIR/logs/tlsx.log") \
            | sort -u > "$edir/tls_sans.txt" || true
        if [[ -s "$edir/tls_sans.txt" ]]; then
            filter_in_scope "$edir/tls_sans.txt" "$edir/tls_sans_inscope.txt"
            anew "$merged" < "$edir/tls_sans_inscope.txt" > /dev/null || true
            anew "$alldomains" < "$edir/tls_sans_inscope.txt" > /dev/null || true
            log "tlsx SANs: $(count_lines "$edir/tls_sans.txt") ($(count_lines "$edir/tls_sans_inscope.txt") in-scope)"
        fi
    else
        warn "tlsx not installed — skipping TLS SAN harvest"
    fi

    if command -v asnmap &>/dev/null; then
        info "Mapping ASN → CIDR with asnmap..."
        while IFS= read -r d; do
            [[ -z "$d" ]] && continue
            asnmap -d "$d" -silent 2>/dev/null >> "$edir/cidr_ranges.txt" || true
        done < "$roots"
        if [[ -s "$edir/cidr_ranges.txt" ]] && command -v mapcidr &>/dev/null; then
            sort -u "$edir/cidr_ranges.txt" | mapcidr -silent 2>/dev/null \
                | sort -u > "$edir/cidr_hosts.txt" || true
        fi
        log "asnmap CIDR ranges: $(count_lines "$edir/cidr_ranges.txt")"
    fi
    log "Host enrichment done → $edir/"
}

# ─────────────────────────────────────────────
# CREDENTIAL-LEAK OSINT (--leaks)
#   Passive breach-exposure lookup with `leaker` (vflame6) on the ROOT domains.
#   AUTHORIZED, DEFENSIVE OSINT ONLY — this reports whether a target's data
#   already appears in known public breaches; it does NOT, and must not, be used
#   to log in with any discovered credentials (credential stuffing is out of
#   scope on virtually every program and is not performed by this script).
#   Results are sensitive and written with restricted permissions.
#   Many sources need API keys — configure via --leaker-config (leaker's
#   provider-config.yml); rate limiting stays ON (leaker default).
# ─────────────────────────────────────────────
leak_osint() {
    [[ "$RUN_LEAKS" == false ]] && return
    section "Credential-Leak OSINT (leaker)"

    if ! command -v leaker &>/dev/null; then
        warn "leaker not installed — skipping (go install github.com/vflame6/leaker@latest; needs Go 1.26+)"
        return
    fi

    warn "Leak OSINT is PASSIVE breach-exposure lookup for AUTHORIZED testing only."
    warn "Output is sensitive — do NOT use any discovered credentials to authenticate."

    local roots="$OUTPUT_DIR/root_domains.txt"
    local odir="$OUTPUT_DIR/osint"
    mkdir -p "$odir"
    chmod 700 "$odir" 2>/dev/null || true

    if [[ "$RESUME" == true && -n "$(ls -A "$odir" 2>/dev/null)" ]]; then
        log "Resume: osint/ already populated — skipping leak OSINT"; return
    fi

    local cfg_args=()
    if [[ -n "$LEAKER_CONFIG" && -f "$LEAKER_CONFIG" ]]; then
        cfg_args=(-p "$LEAKER_CONFIG")
    else
        warn "No --leaker-config given — only keyless sources (e.g. ProxyNova, Hudson Rock) will return results"
    fi

    while IFS= read -r d; do
        [[ -z "$d" ]] && continue
        info "leaker domain: $d"
        local out="$odir/leaks_${d}.jsonl"
        # -j JSONL output, -q results only; default sources=online (rate-limited)
        leaker domain "$d" -q -j "${cfg_args[@]}" -o "$out" \
            2> >(_logcap "$OUTPUT_DIR/logs/leaker.log") || true
        chmod 600 "$out" 2>/dev/null || true
        local cnt; cnt=$(count_lines "$out")
        [[ $cnt -gt 0 ]] && warn "  Breach records for $d: $cnt → $out"
    done < "$roots"

    log "Leak OSINT done → $odir/ (restricted perms; review manually, do not reuse credentials)"
}

# ─────────────────────────────────────────────
# ARG PARSING
# ─────────────────────────────────────────────
parse_args() {
    [[ $# -eq 0 ]] && usage

    while [[ $# -gt 0 ]]; do
        case "$1" in
            -d)   DOMAIN="$2"; shift 2 ;;
            -l)   DOMAIN_LIST="$2"; shift 2 ;;
            -o)   OUTPUT_DIR="$2"; shift 2 ;;
            -t)   THREADS="$2"; shift 2 ;;
            -r)   RATE_LIMIT="$2"; shift 2 ;;
            -D)   DEPTH="$2"; shift 2 ;;
            -T)   TIMEOUT="$2"; shift 2 ;;
            -w)   WORDLIST="$2"; shift 2 ;;
            -W)   CONTENT_WORDLIST="$2"; shift 2 ;;
            -R)   CUSTOM_RESOLVERS="$2"; shift 2 ;;
            -v)   VERBOSE=true; shift ;;
            --skip-subfinder)     SKIP_SUBFINDER=true; shift ;;
            --skip-wayback)       SKIP_WAYBACK=true; shift ;;
            --skip-katana)        SKIP_KATANA=true; shift ;;
            --skip-gospider)      SKIP_GOSPIDER=true; shift ;;
            --skip-httpx)         SKIP_HTTPX=true; shift ;;
            --skip-zone-transfer) SKIP_ZONE_TRANSFER=true; shift ;;
            --screenshots)        RUN_SCREENSHOTS=true; shift ;;
            --nuclei)             RUN_NUCLEI=true; shift ;;
            --gitleaks)           RUN_GITLEAKS=true; shift ;;
            --params)             RUN_PARAMS=true; shift ;;
            --ports)              RUN_PORTS=true; shift ;;
            --test-redirects)     RUN_REDIRECT_TEST=true; shift ;;
            --active-checks)      RUN_ACTIVE_CHECKS=true; shift ;;
            --fuzz)               RUN_FUZZ=true; shift ;;
            --permute)            RUN_PERMUTE=true; shift ;;
            --dalfox)             RUN_DALFOX=true; shift ;;
            --enrich)             RUN_ENRICH=true; shift ;;
            --oob)                RUN_OOB=true; INTERACTSH_SERVER="$2"; shift 2 ;;
            --leaks)              RUN_LEAKS=true; shift ;;
            --leaker-config)      LEAKER_CONFIG="$2"; shift 2 ;;
            --resume)             RESUME=true; shift ;;
            --slack)              NOTIFY=true; SLACK_WEBHOOK="$2"; shift 2 ;;
            --discord)            NOTIFY=true; DISCORD_WEBHOOK="$2"; shift 2 ;;
            -h|--help)            usage ;;
            *) err "Unknown option: $1"; usage ;;
        esac
    done

    # Validation
    if [[ -z "$DOMAIN" && -z "$DOMAIN_LIST" ]]; then
        err "Provide -d <domain> or -l <file>"
        exit 1
    fi
    if [[ -n "$DOMAIN_LIST" && ! -f "$DOMAIN_LIST" ]]; then
        err "Domain list file not found: $DOMAIN_LIST"
        exit 1
    fi
    # Custom DNS resolvers (-R): fail clearly if the file is missing, then
    # build the flag array passed to dnsx (empty when -R is not used).
    if [[ -n "$CUSTOM_RESOLVERS" ]]; then
        if [[ ! -f "$CUSTOM_RESOLVERS" ]]; then
            err "Resolvers file not found: $CUSTOM_RESOLVERS"
            exit 1
        fi
        RESOLVER_ARGS=(-r "$CUSTOM_RESOLVERS")
    fi
}

# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
main() {
    parse_args "$@"
    banner
    check_tools
    setup_dirs
    prepare_domains

    zone_transfer_check
    subdomain_enum
    permute_subdomains
    collect_urls
    http_probe
    classify_urls
    enrich_hosts
    leak_osint
    cloud_storage_check
    content_discovery
    guess_parameters
    port_scan
    test_open_redirects
    xss_scan
    run_active_checks
    run_nuclei
    run_screenshots
    run_gitleaks
    generate_report
    send_notification
}

main "$@"
