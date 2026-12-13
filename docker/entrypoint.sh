#!/usr/bin/env bash
# dns-bypass / PID1 в стиле mikrobill-full:
#  - set -u БЕЗ set -e: ошибки обрабатываются вручную (if ! cmd; then die; fi),
#    чтобы падение давало внятное сообщение, а не голый exit 1.
#  - exec в файл на томе: ROS /log не тянет кириллицу и <> из C++-имён типов,
#    читаем /var/lib/dns-bypass/entrypoint.log через /container shell.
#  - однократный лог (guard), супервизор recursor+dnsdist, sleep-loop планировщик.
set -u

CONF_TPL=/opt/dns-bypass/configs
DD_CONF=/etc/dnsdist/dnsdist.conf
RC_CONF=/etc/powerdns/recursor.yml
STATE=/var/lib/dns-bypass
POLICY=/etc/dns-bypass
LOGD=/var/log/dns-bypass
AUTO=/etc/dnsdist/conf.d/auto-bypass.lua
EP_LOG="$STATE/entrypoint.log"

# ---------------------------------------------------------------
# 03. Однократное включение логирования (наследуют все модули/подпроцессы)
# ---------------------------------------------------------------
if [ "${DNS_BYPASS_LOG_SET:-0}" != "1" ]; then
  export DNS_BYPASS_LOG_SET=1
  mkdir -p "$STATE" "$LOGD" 2>/dev/null || true
  # ротация при старте: том переживает repull, лог не должен расти вечно
  if [ -f "$EP_LOG" ]; then
    if tail -n 5000 "$EP_LOG" > "$EP_LOG.tmp" 2>/dev/null; then
      mv "$EP_LOG.tmp" "$EP_LOG"
    fi
  fi
  # фильтр шума: console-connection (healthcheck/audit) и rec_control-команды collector'а.
  # backend up/down, warning/error и строки entrypoint остаются.
  exec > >(grep --line-buffered -Ev 'subsystem="console-connection"|Received rec_control command' | tee -a "$EP_LOG") 2>&1
fi

log() { echo "$(date -Is) entrypoint: $*"; }
die() { log "FATAL: $*"; exit 1; }

log "boot profile=${PROFILE:-default} tz=${TZ:-UTC}"

install -d /etc/dnsdist/conf.d /etc/powerdns/recursor.d "$POLICY" "$STATE" "$LOGD" \
           /run/lock /var/run/pdns-recursor || die "cannot create runtime dirs"

# ---------------------------------------------------------------
# 0. Проверка записи в тома (container store / read-only = ROS-грабля)
# ---------------------------------------------------------------
for d in "$STATE" "$POLICY"; do
  if ! touch "$d/.wtest" 2>/dev/null; then
    die "том $d не writable (container store / read-only); пересоздайте каталог type=directory в rsc"
  fi
  rm -f "$d/.wtest"
done
log "volumes writable: $STATE $POLICY"

# ---------------------------------------------------------------
# 1. Policy и manual — сеем ТОЛЬКО если нет (правки оператора живут в томе)
# ---------------------------------------------------------------
for f in urls.conf deny-exact.lst deny-substrings.lst; do
  if [ ! -f "$POLICY/$f" ]; then
    cp "$CONF_TPL/dns-bypass/$f" "$POLICY/$f" || die "cannot seed $POLICY/$f"
  fi
done
if [ ! -f "$STATE/manual-approved.lst" ]; then
  : > "$STATE/manual-approved.lst"
fi
touch "$STATE/approved.lst" "$STATE/probed-ok.lst" "$STATE/probed-fail.lst"

# ---------------------------------------------------------------
# 2. Console-key (генерация один раз, живёт в томе)
# ---------------------------------------------------------------
KEY_FILE="$STATE/console.key"
if [ ! -s "$KEY_FILE" ]; then
  openssl rand -base64 32 > "$KEY_FILE" || die "openssl rand failed"
  chmod 600 "$KEY_FILE"
  log "console key generated"
fi
CONTROL_KEY="$(cat "$KEY_FILE")"

# ---------------------------------------------------------------
# 3. Профиль
# ---------------------------------------------------------------
case "${PROFILE:-default}" in
  small)
    PC_DEFAULT=20000; PC_FALLBACK=10000; PC_YANDEX=5000
    RC_THREADS=2; RC_CACHE=100000; RC_PCACHE=20000; RC_RING=10000
    ;;
  *)
    PC_DEFAULT=100000; PC_FALLBACK=50000; PC_YANDEX=20000
    RC_THREADS=16; RC_CACHE=1000000; RC_PCACHE=100000; RC_RING=100000
    ;;
esac

# ---------------------------------------------------------------
# 4. Санитизация строковых значений (Lua+sed совместимость), ручные if
# ---------------------------------------------------------------
pw_raw="${WEB_PASSWORD:-CHANGE_ME}"
if [ "$pw_raw" = "CHANGE_ME" ]; then
  log "WARN WEB_PASSWORD=CHANGE_ME — задайте env!"
fi
pw_safe="$(printf '%s' "$pw_raw" | tr -d '"\\|&')"
if [ "$pw_safe" != "$pw_raw" ]; then
  log "WARN WEB_PASSWORD sanitized (removed backslash/pipe/amp/quote)"
fi
WEB_PASSWORD="$pw_safe"

acl_quoted=""; acl_plain=""
IFS=',' read -ra nets <<< "${DNS_ACL:-127.0.0.1/32}"
for n in "${nets[@]}"; do
  n="$(echo "$n" | tr -d '[:space:]')"
  case "$n" in
    *[!0-9./]*|"") log "WARN skip invalid ACL entry: $n"; continue ;;
  esac
  acl_quoted+="\"$n\", "
  acl_plain+="$n, "
done
case "$acl_plain" in
  *127.0.0.1/32*) : ;;
  *) acl_quoted+="\"127.0.0.1/32\", "; acl_plain+="127.0.0.1/32, " ;;
esac
DNS_ACL_RENDER="${acl_quoted%, }"
WEB_ACL_RENDER="${acl_plain}::1/128"

RU_SPLIT_BOOL=false
if [ "${RU_SPLIT:-1}" = "1" ]; then
  RU_SPLIT_BOOL=true
fi

esc() { printf '%s' "$1" | sed -e 's/[\\&|]/\\&/g'; }

render() {
  local src="$1" dst="$2"
  sed -e "s|{{CONTROL_KEY}}|$(esc "$CONTROL_KEY")|g" \
      -e "s|{{DNS_ACL}}|$(esc "$DNS_ACL_RENDER")|g" \
      -e "s|{{WEB_ACL}}|$(esc "$WEB_ACL_RENDER")|g" \
      -e "s|{{WEB_LISTEN}}|$(esc "${WEB_LISTEN:-0.0.0.0:8083}")|g" \
      -e "s|{{WEB_PASSWORD}}|$(esc "$WEB_PASSWORD")|g" \
      -e "s|{{RU_SPLIT}}|$RU_SPLIT_BOOL|g" \
      -e "s|{{PC_DEFAULT_SIZE}}|$PC_DEFAULT|g" \
      -e "s|{{PC_FALLBACK_SIZE}}|$PC_FALLBACK|g" \
      -e "s|{{PC_YANDEX_SIZE}}|$PC_YANDEX|g" \
      -e "s|{{RC_THREADS}}|$RC_THREADS|g" \
      -e "s|{{RC_CACHE}}|$RC_CACHE|g" \
      -e "s|{{RC_PCACHE}}|$RC_PCACHE|g" \
      -e "s|{{RC_RING}}|$RC_RING|g" \
      "$src" > "$dst" || die "render $src -> $dst failed"
}

log "rendering configs"
render "$CONF_TPL/dnsdist.conf" "$DD_CONF"
render "$CONF_TPL/recursor.yml" "$RC_CONF"
cp -f "$CONF_TPL/recursor.d/91-throttle.yml" /etc/powerdns/recursor.d/91-throttle.yml || die "cp 91-throttle failed"
render "$CONF_TPL/recursor.d/93-stats-ring.yml" /etc/powerdns/recursor.d/93-stats-ring.yml
chmod 600 "$DD_CONF"
# defensive: убрать old-style recursor.conf (конфликт форматов .conf/.yml)
if [ -f /etc/powerdns/recursor.conf ]; then
  rm -f /etc/powerdns/recursor.conf && log "removed stale /etc/powerdns/recursor.conf"
fi

# ---------------------------------------------------------------
# 5. auto-bypass.lua: восстановление из approved при старте, иначе placeholder
# ---------------------------------------------------------------
if [ ! -f "$AUTO" ]; then
  {
    echo "-- boot restore $(date -Is)"
    echo "setAutoBypassZones({"
    if [ -s "$STATE/approved.lst" ]; then
      sed 's/.*/  "&",/' "$STATE/approved.lst"
    fi
    echo "})"
  } > "$AUTO" || die "cannot write $AUTO"
  log "auto-bypass restored: $(wc -l < "$STATE/approved.lst") zones"
fi

# ---------------------------------------------------------------
# 6. check-config (stderr dnsdist попадает в EP_LOG через tee — кириллица/<> целы)
# ---------------------------------------------------------------
log "check-config"
if ! dnsdist --check-config -C "$DD_CONF"; then
  die "dnsdist --check-config failed (точная Lua-ошибка в $EP_LOG выше)"
fi

# ---------------------------------------------------------------
# 7. Процессы + супервизор + планировщик (один цикл, без cron)
# ---------------------------------------------------------------
RC_PID=0; DD_PID=0

start_rc() {
  if ! command -v pdns_recursor >/dev/null 2>&1; then
    die "pdns_recursor not found"
  fi
  pdns_recursor --daemon=no --disable-syslog --log-timestamp=no --write-pid=no \
    --config-dir=/etc/powerdns &
  RC_PID=$!
  log "recursor started pid=$RC_PID"
}

start_dd() {
  if ! command -v dnsdist >/dev/null 2>&1; then
    die "dnsdist not found"
  fi
  dnsdist --supervised --disable-syslog -C "$DD_CONF" &
  DD_PID=$!
  log "dnsdist started pid=$DD_PID"
}

shutdown() {
  log "stopping"
  kill "$RC_PID" "$DD_PID" 2>/dev/null || true
  wait 2>/dev/null || true
  exit 0
}
trap shutdown TERM INT

start_rc
start_dd

for _ in $(seq 1 30); do
  if dnsdist -C "$DD_CONF" -c -e 'showVersion()' >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
if ! dnsdist -C "$DD_CONF" -c -e 'showVersion()' >/dev/null 2>&1; then
  die "dnsdist не поднялся за 30с (см. $EP_LOG)"
fi

BOOT=$(date +%s)
COLLECT_INTERVAL="${COLLECT_INTERVAL:-60}"
UPDATE_INTERVAL="${UPDATE_INTERVAL:-900}"
last_collect=$((BOOT - COLLECT_INTERVAL + 20))
last_update=$((BOOT - UPDATE_INTERVAL + 60))

log "ready: PROFILE=${PROFILE:-default} ACL=${DNS_ACL_RENDER} collect=${COLLECT_INTERVAL}s update=${UPDATE_INTERVAL}s"

while :; do
  if ! kill -0 "$RC_PID" 2>/dev/null; then
    log "recursor died — restart"; start_rc
  fi
  if ! kill -0 "$DD_PID" 2>/dev/null; then
    log "dnsdist died — restart"; start_dd
  fi

  now=$(date +%s)
  if [ $((now - last_collect)) -ge "$COLLECT_INTERVAL" ]; then
    last_collect=$now
    /usr/local/sbin/dns-bypass-collect.sh >>"$LOGD/collect.log" 2>&1 &
  fi
  if [ $((now - last_update)) -ge "$UPDATE_INTERVAL" ]; then
    last_update=$now
    /usr/local/sbin/dns-bypass-update.sh >>"$LOGD/update.log" 2>&1 &
  fi
  sleep 5
done
