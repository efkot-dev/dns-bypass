#!/usr/bin/env bash
# dns-bypass / сбор проблемных имён: throttlemap (основной) + top-servfail + failedservers
set -euo pipefail

STATE_DIR="${STATE_DIR:-/var/lib/dns-bypass}"
HISTORY_DIR="$STATE_DIR/history"
LOG_DIR="${LOG_DIR:-/var/log/dns-bypass}"
LOG_FILE="$LOG_DIR/collect.log"

MAX_ENTRIES="${DNS_BYPASS_MAX_ENTRIES:-100000}"
MAX_LABEL_WINDOW="${DNS_BYPASS_MAX_LABEL_WINDOW:-6}"
#Retention истории снапшотов (поминутные, 7 файлов/прогон). Дефолт 24ч ≈ 10k файлов.
HISTORY_KEEP_HOURS="${DNS_BYPASS_HISTORY_KEEP_HOURS:-24}"

OBSERVED_QNAMES="$STATE_DIR/observed-servfail-qnames.lst"
OBSERVED_CANDIDATES="$STATE_DIR/observed-servfail-candidates.lst"
OBSERVED_ZONES="$STATE_DIR/observed-servfail-zones.lst"
CURRENT_DEAD_IPS="$STATE_DIR/current-dead-ips.lst"

mkdir -p "$STATE_DIR" "$HISTORY_DIR" "$LOG_DIR"
touch "$OBSERVED_QNAMES" "$OBSERVED_CANDIDATES" "$OBSERVED_ZONES" "$CURRENT_DEAD_IPS"

# Пишем в файл напрямую (без tee): entrypoint уже редиректит stdout сюда же,
# tee давал дубль каждой строки. В systemd-режиме файл тоже пишется.
log() { echo "$(date -Is) $*" >> "$LOG_FILE"; }

TS="$(date +%s)"
RAW_THROTTLE="$HISTORY_DIR/throttle-$TS.txt"
RAW_TOP="$HISTORY_DIR/top-servfail-$TS.txt"
RAW_FAILED="$HISTORY_DIR/failedservers-$TS.txt"
QNAMES="$HISTORY_DIR/qnames-$TS.lst"
CANDIDATES="$HISTORY_DIR/candidates-$TS.lst"
ZONES="$HISTORY_DIR/zones-$TS.lst"
DEAD_IPS="$HISTORY_DIR/dead-ips-$TS.lst"

log "START collect max_entries=$MAX_ENTRIES window=$MAX_LABEL_WINDOW keep=${HISTORY_KEEP_HOURS}h"

rec_control dump-throttlemap "$RAW_THROTTLE" 2>>"$LOG_FILE" || true
rec_control top-servfail-queries "$MAX_ENTRIES" > "$RAW_TOP" 2>>"$LOG_FILE" || true
rec_control dump-failedservers "$RAW_FAILED" 2>>"$LOG_FILE" || true

# 1. qname из throttlemap (Timeout/ServerDown) + top-servfail
{
  awk '
    NR > 1 && $2 != "." && $3 != "TYPE0" && $3 != "PTR" &&
    ($NF == "Timeout" || $NF == "ServerDown") { print $2 }
  ' "$RAW_THROTTLE" 2>/dev/null || true

  awk '
    NR > 1 && $2 ~ /\|/ {
      split($2, p, "|")
      if (p[2] == "PTR") next
      print p[1]
    }
  ' "$RAW_TOP" 2>/dev/null || true
} |
tr '[:upper:]' '[:lower:]' |
sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//; s/^\.*//; s/\.*$//' |
{ grep -E '^[a-z0-9._-]+$' || true; } |
{ grep -Ev '(^|\.)in-addr\.arpa$|(^|\.)ip6\.arpa$|(^|\.)local$|(^|\.)internal$' || true; } |
sort -u > "$QNAMES"

# 2. Кандидаты: все непрерывные подстроки меток (ловит зоны внутри CNAME-цепочек)
awk -F. -v maxwin="$MAX_LABEL_WINDOW" '
NF >= 2 {
  for (i = 1; i <= NF; i++) {
    s = $i
    for (j = i + 1; j <= NF && j < i + maxwin; j++) {
      s = s "." $j
      print s
    }
  }
}
' "$QNAMES" | sort -u > "$CANDIDATES"

# 3. Эвристические registered zones (для ручной проверки; не PSL)
awk -F. '
NF == 2 { print; next }
NF >= 3 {
  p = $(NF - 1)
  if (p ~ /^(co|com|net|org|gov|edu|ac|or|ne|asn|id|sch|go|gr|nom)$/)
    print $(NF-2) "." $(NF-1) "." $NF
  else
    print $(NF-1) "." $NF
}
' "$QNAMES" | sort -u > "$ZONES"

# 4. Мёртвые NS IP — диагностика, не источник зон
awk 'NR > 1 { print $1 }' "$RAW_FAILED" 2>/dev/null |
{ grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || true; } |
sort -u > "$DEAD_IPS"

accumulate() {
  local dst="$1" src="$2"
  if [[ -s "$src" ]]; then
    sort -u "$dst" "$src" > "$dst.tmp"
    mv "$dst.tmp" "$dst"
  fi
}

accumulate "$OBSERVED_QNAMES" "$QNAMES"
accumulate "$OBSERVED_CANDIDATES" "$CANDIDATES"
accumulate "$OBSERVED_ZONES" "$ZONES"
cp -f "$DEAD_IPS" "$CURRENT_DEAD_IPS"

log "OK new_q=$(wc -l < "$QNAMES") new_cand=$(wc -l < "$CANDIDATES") new_z=$(wc -l < "$ZONES") dead_ip=$(wc -l < "$DEAD_IPS") total_q=$(wc -l < "$OBSERVED_QNAMES") total_cand=$(wc -l < "$OBSERVED_CANDIDATES") total_z=$(wc -l < "$OBSERVED_ZONES")"

# 5. История — retention по возрасту (history — чистый архив, конвейер его не читает)
find "$HISTORY_DIR" -type f -mmin "+$((HISTORY_KEEP_HOURS * 60))" -delete 2>/dev/null || true

log "DONE"
