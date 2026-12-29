#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/soak.sh --pid PID --url URL [options]

Required:
  --pid PID                    Target JustServer process ID
  --url URL                    HTTP(S) URL to exercise

Options:
  --duration TIME              Duration: integer seconds or value with s/m/h/d (default: 24h)
  --concurrency N              Concurrent clients (default: 10, maximum: 1024)
  --sample-interval SECONDS    RSS/FD sample interval (default: 30)
  --max-rss-growth-mb MB       Maximum allowed RSS growth (default: 256)
  --csv PATH                   CSV output path (default: soak-PID-TIMESTAMP.csv)
  --insecure                   Skip TLS certificate verification with curl fallback
  --help                       Show this help

Uses wrk when installed; otherwise it runs concurrent curl loops.
EOF
}

die() {
    printf 'soak: %s\n' "$*" >&2
    exit 2
}

parse_duration() {
    local input=$1 amount unit multiplier
    if [[ ! $input =~ ^([0-9]{1,9})([smhd])?$ ]]; then
        return 1
    fi
    amount=$((10#${BASH_REMATCH[1]}))
    unit=${BASH_REMATCH[2]:-s}
    case "$unit" in
        s) multiplier=1 ;;
        m) multiplier=60 ;;
        h) multiplier=3600 ;;
        d) multiplier=86400 ;;
        *) return 1 ;;
    esac
    (( amount > 0 && amount <= 2147483647 / multiplier )) || return 1
    printf '%s\n' "$((amount * multiplier))"
}

target_pid=
url=
duration_input=24h
concurrency_input=10
sample_interval_input=30
max_rss_growth_input=256
csv_path=
insecure=false

while (($#)); do
    case "$1" in
        --pid)
            (($# >= 2)) || die "--pid requires a value"
            target_pid=$2
            shift 2
            ;;
        --url)
            (($# >= 2)) || die "--url requires a value"
            url=$2
            shift 2
            ;;
        --duration)
            (($# >= 2)) || die "--duration requires a value"
            duration_input=$2
            shift 2
            ;;
        --concurrency)
            (($# >= 2)) || die "--concurrency requires a value"
            concurrency_input=$2
            shift 2
            ;;
        --sample-interval)
            (($# >= 2)) || die "--sample-interval requires a value"
            sample_interval_input=$2
            shift 2
            ;;
        --max-rss-growth-mb)
            (($# >= 2)) || die "--max-rss-growth-mb requires a value"
            max_rss_growth_input=$2
            shift 2
            ;;
        --csv)
            (($# >= 2)) || die "--csv requires a value"
            csv_path=$2
            shift 2
            ;;
        --insecure)
            insecure=true
            shift
            ;;
        --help)
            usage
            exit 0
            ;;
        *)
            die "unknown option: $1"
            ;;
    esac
done

[[ $target_pid =~ ^[1-9][0-9]{0,8}$ ]] || die "provide a valid --pid"
[[ $url =~ ^https?://[^[:space:]]+$ ]] || die "--url must be an HTTP(S) URL"
duration_seconds=$(parse_duration "$duration_input") || die "invalid --duration: $duration_input"

[[ $concurrency_input =~ ^[0-9]{1,4}$ ]] || die "--concurrency must be an integer"
concurrency=$((10#$concurrency_input))
(( concurrency >= 1 && concurrency <= 1024 )) || die "--concurrency must be between 1 and 1024"

[[ $sample_interval_input =~ ^[0-9]{1,4}$ ]] || die "--sample-interval must be an integer"
sample_interval=$((10#$sample_interval_input))
(( sample_interval >= 1 && sample_interval <= 3600 )) || die "--sample-interval must be between 1 and 3600 seconds"

[[ $max_rss_growth_input =~ ^[0-9]{1,9}$ ]] || die "--max-rss-growth-mb must be a non-negative integer"
max_rss_growth_mb=$((10#$max_rss_growth_input))
max_rss_growth_kb=$((max_rss_growth_mb * 1024))

command -v date >/dev/null 2>&1 || die "date is required"
command -v sleep >/dev/null 2>&1 || die "sleep is required"
if command -v wrk >/dev/null 2>&1; then
    load_tool=wrk
elif command -v curl >/dev/null 2>&1; then
    load_tool=curl
else
    die "install wrk or curl to generate load"
fi

[[ -r /proc/$target_pid/status && -d /proc/$target_pid/fd ]] || die "cannot read process $target_pid in /proc"
if [[ -z $csv_path ]]; then
    csv_path="soak-${target_pid}-$(date -u +%Y%m%dT%H%M%SZ).csv"
fi
[[ ! -e $csv_path ]] || die "refusing to overwrite CSV file: $csv_path"

read_rss_kb() {
    local key value unit
    while read -r key value unit; do
        if [[ $key == VmRSS: && $value =~ ^[0-9]+$ ]]; then
            printf '%s\n' "$value"
            return 0
        fi
    done < "/proc/$target_pid/status"
    return 1
}

read_open_fds() {
    local fd_dir="/proc/$target_pid/fd"
    [[ -d $fd_dir && -r $fd_dir ]] || return 1
    shopt -s nullglob
    local fd_entries=("$fd_dir"/*)
    shopt -u nullglob
    printf '%s\n' "${#fd_entries[@]}"
}

sample_metrics() {
    rss_kb=$(read_rss_kb) || die "cannot read RSS for process $target_pid"
    open_fds=$(read_open_fds) || die "cannot read open file descriptors for process $target_pid"
}

write_sample() {
    printf '%s,%s,%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$rss_kb" "$open_fds" >> "$csv_path"
}

load_pids=()
stop_load() {
    local load_pid
    for load_pid in "${load_pids[@]}"; do
        kill -TERM "$load_pid" 2>/dev/null || true
    done
    for load_pid in "${load_pids[@]}"; do
        wait "$load_pid" 2>/dev/null || true
    done
    load_pids=()
}
cleanup() {
    stop_load
}
trap cleanup EXIT
trap 'exit 130' INT TERM

curl_worker() {
    local request_pid=
    worker_cleanup() {
        if [[ -n $request_pid ]]; then
            kill -TERM "$request_pid" 2>/dev/null || true
            wait "$request_pid" 2>/dev/null || true
        fi
        exit 0
    }
    trap worker_cleanup TERM INT
    while :; do
        if [[ $insecure == true ]]; then
            curl --silent --fail --insecure --max-time 15 "$url" >/dev/null 2>&1 &
        else
            curl --silent --fail --max-time 15 "$url" >/dev/null 2>&1 &
        fi
        request_pid=$!
        wait "$request_pid" || sleep 1
        request_pid=
    done
}

printf 'timestamp_utc,rss_kb,open_fds\n' > "$csv_path"
sample_metrics
initial_rss_kb=$rss_kb
initial_open_fds=$open_fds
min_rss_kb=$rss_kb
max_rss_kb=$rss_kb
min_open_fds=$open_fds
max_open_fds=$open_fds
write_sample

if [[ $load_tool == wrk ]]; then
    printf 'Load generator: wrk (%s connections, 4 threads)\n' "$concurrency"
    wrk -t 4 -c "$concurrency" -d "${duration_seconds}s" "$url" >/dev/null 2>&1 &
    load_pids=("$!")
else
    printf 'Load generator: curl (%s concurrent loops)\n' "$concurrency"
    for ((worker = 0; worker < concurrency; worker++)); do
        curl_worker &
        load_pids+=("$!")
    done
fi

printf 'Monitoring PID %s for %s seconds; CSV: %s\n' "$target_pid" "$duration_seconds" "$csv_path"
SECONDS=0
deadline=$duration_seconds
while (( SECONDS < deadline )); do
    remaining=$((deadline - SECONDS))
    sleep_for=$sample_interval
    (( sleep_for <= remaining )) || sleep_for=$remaining
    (( sleep_for > 0 )) || break
    sleep "$sleep_for"
    (( SECONDS < deadline )) || break
    sample_metrics
    (( rss_kb < min_rss_kb )) && min_rss_kb=$rss_kb
    (( rss_kb > max_rss_kb )) && max_rss_kb=$rss_kb
    (( open_fds < min_open_fds )) && min_open_fds=$open_fds
    (( open_fds > max_open_fds )) && max_open_fds=$open_fds
    write_sample
done

stop_load
sample_metrics
(( rss_kb < min_rss_kb )) && min_rss_kb=$rss_kb
(( rss_kb > max_rss_kb )) && max_rss_kb=$rss_kb
(( open_fds < min_open_fds )) && min_open_fds=$open_fds
(( open_fds > max_open_fds )) && max_open_fds=$open_fds
write_sample

rss_net_growth_kb=$((rss_kb - initial_rss_kb))
rss_peak_growth_kb=$((max_rss_kb - initial_rss_kb))
open_fds_growth=$((open_fds - initial_open_fds))
printf '\nSoak summary\n'
printf 'RSS: min=%s KiB max=%s KiB net-growth=%+d KiB peak-growth=%+d KiB (%+d MiB)\n' \
    "$min_rss_kb" "$max_rss_kb" "$rss_net_growth_kb" "$rss_peak_growth_kb" \
    "$((rss_peak_growth_kb / 1024))"
printf 'FDs: min=%s max=%s growth=%+d\n' \
    "$min_open_fds" "$max_open_fds" "$open_fds_growth"
printf 'CSV: %s\n' "$csv_path"

if (( rss_peak_growth_kb > max_rss_growth_kb )); then
    printf 'Peak RSS growth exceeded the configured limit of %s MiB.\n' "$max_rss_growth_mb" >&2
    exit 1
fi