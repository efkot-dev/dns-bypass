#!/usr/bin/env bash
# dns-bypass / конвейер: внешние списки ∩ observed − deny ∩ DoT-проба → dynamic apply
# set -e + [[ cond ]] && cmd убивает при ЛОЖНОМ условии — все условия через if/then/fi.
set -euo pipefail
source "$(dirname "$0")/lib/runtime.sh"

STATE_DIR="${STATE_DIR:-/var/lib/dns-bypass}"
SRC_DIR="$STATE_DIR/sources"
LOG_DIR="${LOG_DIR:-/var/log/dns-bypass}"
LOG="$LOG_DIR/update.log"
OUT_LUA="${OUT_LUA:-/etc/dnsdist/conf.d/auto-bypass.lua}"
URLS_CONF="${URLS_CONF:-/etc/dns-bypass/urls.conf}"
DENY_EXACT_FILE="${DENY_EXACT_FILE:-/etc/dns-bypass/deny-exact.lst}"
DENY_SUBSTR_FILE="${DENY_SUBSTR_FILE:-/etc/dns-bypass/deny-substrings.lst}"

APPROVED="$STATE_DIR/approved.lst"
MANUAL="$STATE_DIR/manual-approved.lst"
CANDIDATES="$STATE_DIR/observed-servfail-candidates.lst"
EXTERNAL_RAW="$STATE_DIR/external-raw.lst"
EXTERNAL_NORM="$STATE_DIR/external-normalized.lst"
EXTERNAL_FILTERED="$STATE_DIR/external-filtered.lst"
INTERSECT="$STATE_DIR/intersect.lst"
NEW_CANDIDATES="$STATE_DIR/new-candidates.lst"
SKIP_LIST="$STATE_DIR/skip.lst"
PROBE_LIST="$STATE_DIR/probe-list.lst"
PROBED_OK="$STATE_DIR/probed-ok.lst"
PROBED_FAIL="$STATE_DIR/probed-fail.lst"
RUN_OK="$STATE_DIR/probed-this-run.ok"
RUN_FAIL="$STATE_DIR/probed-this-run.fail"
TMP_APPROVED="$STATE_DIR/approved.tmp"
TMP_LUA="$OUT_LUA.tmp"

DRY_RUN="${DRY_RUN:-0}"
MAX_PROBES_PER_RUN="${MAX_PROBES_PER_RUN:-200}"
PROBE_CONCURRENCY="${PROBE_CONCURRENCY:-4}"
PROBE_TIMEOUT="${PROBE_TIMEOUT:-2}"

mkdir -p "$STATE_DIR" "$SRC_DIR" "$LOG_DIR" "$(dirname "$OUT_LUA")"
touch "$APPROVED" "$MANUAL" "$PROBED_OK" "$PROBED_FAIL" "$CANDIDATES"

# Пишем в файл напрямую (без tee): entrypoint редиректит stdout сюда же → tee давал дубль.
log() { echo "$(date -Is) $*" >> "$LOG"; }

exec 9>/run/lock/dns-bypass-update.lock
flock -n 9 || { log "SKIP another update running"; exit 0; }

# ---------------------------------------------------------------
# 1. Внешние списки
# ---------------------------------------------------------------
URLS=()
if [[ -r "$URLS_CONF" ]]; then
  mapfile -t URLS < <(grep -Ev '^[[:space:]]*(#|$)' "$URLS_CONF" |
    sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')
fi
if ((${#URLS[@]} == 0)); then log "WARN no URLs in $URLS_CONF"; fi

: > "$EXTERNAL_RAW"
for url in "${URLS[@]}"; do
  fname="$SRC_DIR/$(printf '%s' "$url" | sha256sum | cut -c1-12).lst"
  if curl -fsSL --retry 2 --max-time 30 "$url" -o "$fname.tmp"; then
    mv "$fname.tmp" "$fname"
    log "OK fetch $url"
  else
    rm -f "$fname.tmp"
    log "WARN fetch failed $url"
  fi
  if [[ -s "$fname" ]]; then cat "$fname" >> "$EXTERNAL_RAW"; fi
done

# ---------------------------------------------------------------
# 2. Нормализация
# ---------------------------------------------------------------
tr -d '\r' < "$EXTERNAL_RAW" |
  sed -E 's/#.*$//' |
  tr -s ' \t' '\n' |
  sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//; s/^\|\|//; s/\^$//; s/^\.+//; s/\.+$//' |
  tr '[:upper:]' '[:lower:]' |
  { grep -E '^[a-z0-9._-]+\.[a-z]{2,}$' || true; } |
  sort -u > "$EXTERNAL_NORM"

# ---------------------------------------------------------------
# 3. Deny-политика: суффиксы + точные зоны + подстроки (grep -F)
# ---------------------------------------------------------------
DENY_SUFFIX_REGEX='(^|\.)(ru|su|cn|xn--p1ai|local|internal|arpa)$'

sanitize_patterns() {
  local src="$1" dst="$2"
  if [[ -r "$src" ]]; then
    grep -Ev '^[[:space:]]*(#|$)' "$src" |
      sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//' |
      tr '[:upper:]' '[:lower:]' > "$dst" || true
  else
    : > "$dst"
  fi
}

policy_filter() {
  local in="$1" out="$2"
  local t1="$out.t1" t2="$out.t2" pe="$out.pe" ps="$out.ps"

  sanitize_patterns "$DENY_EXACT_FILE" "$pe"
  sanitize_patterns "$DENY_SUBSTR_FILE" "$ps"

  grep -Ev "$DENY_SUFFIX_REGEX" "$in" > "$t1" || true
  if [[ -s "$pe" ]]; then grep -Fxv -f "$pe" "$t1" > "$t2" || true; else cp "$t1" "$t2"; fi
  if [[ -s "$ps" ]]; then grep -Fv -f "$ps" "$t2" > "$out" || true; else cp "$t2" "$out"; fi
  rm -f "$t1" "$t2" "$pe" "$ps"
}

policy_filter "$EXTERNAL_NORM" "$EXTERNAL_FILTERED"

# ---------------------------------------------------------------
# 4. Пересечение с накопленными кандидатами
# ---------------------------------------------------------------
comm -12 <(sort -u "$CANDIDATES") <(sort -u "$EXTERNAL_FILTERED") > "$INTERSECT" || true

sort -u "$APPROVED" "$MANUAL" "$PROBED_FAIL" > "$SKIP_LIST"
comm -23 <(sort -u "$INTERSECT") "$SKIP_LIST" > "$NEW_CANDIDATES" || true

if [[ -s "$NEW_CANDIDATES" ]]; then
  awk '{print length($0), $0}' "$NEW_CANDIDATES" | sort -n | cut -d' ' -f2- |
    head -n "$MAX_PROBES_PER_RUN" > "$PROBE_LIST"
else
  : > "$PROBE_LIST"
fi

log "INFO ext=$(wc -l < "$EXTERNAL_NORM") filtered=$(wc -l < "$EXTERNAL_FILTERED") intersect=$(wc -l < "$INTERSECT") new=$(wc -l < "$NEW_CANDIDATES") probing=$(wc -l < "$PROBE_LIST") dry=$DRY_RUN"

# ---------------------------------------------------------------
# 5. DoT-проба через Cloudflare
# ---------------------------------------------------------------
: > "$RUN_OK"; : > "$RUN_FAIL"
export STATE_DIR PROBE_TIMEOUT

if [[ -s "$PROBE_LIST" ]]; then
  xargs -a "$PROBE_LIST" -P "$PROBE_CONCURRENCY" -I{} sh -c '
    zone="$1"
    if timeout 5 dig +tls @1.1.1.1 "$zone" A +short +time="$PROBE_TIMEOUT" +tries=1 2>/dev/null | grep -q .; then
      echo "$zone" >> "$STATE_DIR/probed-this-run.ok"
    else
      echo "$zone" >> "$STATE_DIR/probed-this-run.fail"
    fi
  ' sh {}
fi
sort -u "$RUN_OK" -o "$RUN_OK"
sort -u "$RUN_FAIL" -o "$RUN_FAIL"

# ---------------------------------------------------------------
# 6. Approved (в DRY_RUN — только превью, persistent не трогаем)
# ---------------------------------------------------------------
if [[ "$DRY_RUN" == "1" ]]; then
  sort -u "$APPROVED" "$MANUAL" "$RUN_OK" > "$TMP_APPROVED"
else
  sort -u "$PROBED_OK" "$RUN_OK" > "$PROBED_OK.tmp" && mv "$PROBED_OK.tmp" "$PROBED_OK"
  sort -u "$PROBED_FAIL" "$RUN_FAIL" > "$PROBED_FAIL.tmp" && mv "$PROBED_FAIL.tmp" "$PROBED_FAIL"
  sort -u "$MANUAL" "$PROBED_OK" > "$TMP_APPROVED"
  if cmp -s "$APPROVED" "$TMP_APPROVED"; then
    log "INFO no approved changes"
  else
    mv "$TMP_APPROVED" "$APPROVED"
  fi
  TMP_APPROVED="$APPROVED"
fi

# ---------------------------------------------------------------
# 7. Генерация Lua (формат setAutoBypassZones)
# ---------------------------------------------------------------
{
  echo "-- AUTO GENERATED. DO NOT EDIT MANUALLY."
  echo "-- Updated: $(date -Is)"
  echo "setAutoBypassZones({"
  if [[ -s "$TMP_APPROVED" ]]; then
    sed 's/.*/  "&",/' "$TMP_APPROVED"
  fi
  echo "})"
} > "$TMP_LUA"

if [[ "$DRY_RUN" == "1" ]]; then
  log "DRY_RUN preview_count=$(wc -l < "$TMP_APPROVED") lua=$TMP_LUA"
  exit 0
fi

# ---------------------------------------------------------------
# 8. Применение: check-config → dynamic dofile → rollback+restart
# ---------------------------------------------------------------
if [[ -f "$OUT_LUA" ]]; then cp -a "$OUT_LUA" "$OUT_LUA.bak"; fi
mv "$TMP_LUA" "$OUT_LUA"

rollback_file() {
  if [[ -f "$OUT_LUA.bak" ]]; then
    mv "$OUT_LUA.bak" "$OUT_LUA"
  else
    printf 'setAutoBypassZones({})\n' > "$OUT_LUA"
  fi
}

if ! dnsdist --check-config -C "$DD_CONF" >>"$LOG" 2>&1; then
  log "ERROR check-config failed, rollback"
  rollback_file
  exit 1
fi

if apply_auto_bypass "$OUT_LUA"; then
  log "OK dynamic apply approved_count=$(wc -l < "$APPROVED")"
else
  log "WARN dynamic apply failed, rollback file + restart"
  rollback_file
  if restart_dnsdist; then
    log "OK restart fallback"
  else
    log "ERROR restart failed"
    exit 1
  fi
fi
