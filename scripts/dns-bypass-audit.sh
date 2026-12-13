#!/usr/bin/env bash
# dns-bypass / контрольный аудит: стартовые проверки + runtime-здоровье после работы.
# AUDIT: PASS = всё работает. WARN — не fataльно (локация/разогрев), FAIL — надо чинить.
set -uo pipefail
source "$(dirname "$0")/lib/runtime.sh"

STATE="/var/lib/dns-bypass"
AUTO="/etc/dnsdist/conf.d/auto-bypass.lua"
LOGDIR="/var/log/dns-bypass"
CA="/etc/ssl/certs/ca-certificates.crt"
MODE="$(runtime_mode)"
fail=0

COLLECT_INTERVAL="${COLLECT_INTERVAL:-60}"
UPDATE_INTERVAL="${UPDATE_INTERVAL:-900}"
KEEP_H="${DNS_BYPASS_HISTORY_KEEP_HOURS:-24}"
WARMUP=$((UPDATE_INTERVAL * 2))
now=$(date +%s)
UP=$(ps -o etimes= -p 1 2>/dev/null | tr -d '[:space:]')
[[ "$UP" =~ ^[0-9]+$ ]] || UP=0

ok()   { printf '[OK] %s\n' "$*"; }
bad()  { printf '[FAIL] %s\n' "$*"; fail=1; }
warn() { printf '[WARN] %s\n' "$*"; }
isnum() { [[ "${1:-}" =~ ^[0-9]+$ ]]; }

# возраст последней ts-строки лога (сек), пусто если нет
log_age() {
  local line ts
  line=$(grep -E '^[0-9]{4}-[0-9]{2}-[0-9]{2}T' "$1" 2>/dev/null | tail -1)
  [[ -z "$line" ]] && return 1
  ts=$(date -d "${line%% *}" +%s 2>/dev/null) || return 1
  echo $(( now - ts ))
}

echo "== dns-bypass audit (mode=$MODE uptime=${UP}s warmup=${WARMUP}s) =="
[[ -r /opt/dns-bypass/VERSION ]] && echo "version: $(cat /opt/dns-bypass/VERSION)"

echo "== dnsdist config =="
if dnsdist --check-config -C "$DD_CONF" >/tmp/dnsdist-check.out 2>&1; then
  ok "check-config"
else
  bad "check-config"; tail -20 /tmp/dnsdist-check.out
fi
grep -Eq 'dofile\(.*auto-bypass|includeConfig\(.*auto-bypass' "$DD_CONF" \
  && ok "auto-bypass подключён" || bad "auto-bypass не подключён в dnsdist.conf"
if [[ -s "$AUTO" ]] && grep -Eq 'setAutoBypassZones|autoBypassZones' "$AUTO"; then
  ok "auto-bypass.lua сгенерирован"
else
  bad "auto-bypass.lua пуст/невалиден"
fi

echo "== policy =="
for f in /etc/dns-bypass/urls.conf /etc/dns-bypass/deny-exact.lst /etc/dns-bypass/deny-substrings.lst; do
  [[ -r "$f" ]] && ok "$f" || bad "$f отсутствует"
done
if [[ -r "$STATE/manual-approved.lst" ]]; then
  grep -Eq '^[[:space:]]*(#|$)' "$STATE/manual-approved.lst" \
    && bad "manual-approved.lst содержит комментарии/пустые строки" \
    || ok "manual-approved чист ($(wc -l < "$STATE/manual-approved.lst"))"
else
  bad "manual-approved.lst отсутствует"
fi

echo "== DoT пул =="
if grep -q '94\.140\.' "$DD_CONF"; then
  warn "AdGuard присутствует в конфиге (в проекте не ожидается)"
else
  ok "AdGuard отсутствует (ожидаемо)"
fi
tls_check() {
  local ip="$1" sni="$2"
  if timeout 8 openssl s_client -connect "$ip:853" -servername "$sni" \
      -CAfile "$CA" </dev/null 2>/dev/null | grep -q 'Verify return code: 0 (ok)'; then
    ok "TLS $ip ($sni)"
  else
    warn "TLS $ip ($sni) недоступен — возможен tcp-reset локации"
  fi
}
tls_check 1.1.1.1 one.one.one.one
tls_check 8.8.8.8 dns.google
tls_check 9.9.9.10 dns10.quad9.net

echo "== scheduler / cycles =="
if [[ "$MODE" == systemd ]]; then
  for t in dns-bypass-collect.timer dns-bypass-update.timer; do
    if systemctl is-enabled "$t" >/dev/null 2>&1 && systemctl is-active "$t" >/dev/null 2>&1; then
      ok "$t enabled/active"
    else
      bad "$t не включён"
    fi
  done
else
  ok "container: планировщик в entrypoint"
fi
ca=$(log_age "$LOGDIR/collect.log")
if [[ -n "$ca" ]]; then
  if (( ca <= COLLECT_INTERVAL * 2 + 10 )); then ok "collect свежий (${ca}s назад, интервал ${COLLECT_INTERVAL}s)"
  else bad "collect молчит ${ca}s — планировщик/collector встал"; fi
else
  warn "collect.log без записей (разогрев?)"
fi
ua=$(log_age "$LOGDIR/update.log")
if [[ -n "$ua" ]]; then
  if (( ua <= UPDATE_INTERVAL * 2 + 30 )); then ok "update свежий (${ua}s назад, интервал ${UPDATE_INTERVAL}s)"
  else bad "update молчит ${ua}s — конвейер не крутится"; fi
else
  warn "update.log без записей (разогрев?)"
fi

echo "== state =="
for f in observed-servfail-qnames.lst observed-servfail-candidates.lst \
         observed-servfail-zones.lst approved.lst manual-approved.lst \
         probed-ok.lst probed-fail.lst current-dead-ips.lst; do
  p="$STATE/$f"
  [[ -e "$p" ]] && ok "$f: $(wc -l < "$p")" || warn "$f отсутствует"
done

echo "== pipeline productivity =="
app=$(wc -l < "$STATE/approved.lst" 2>/dev/null || echo 0)
pok=$(wc -l < "$STATE/probed-ok.lst" 2>/dev/null || echo 0)
pfail=$(wc -l < "$STATE/probed-fail.lst" 2>/dev/null || echo 0)
cand=$(wc -l < "$STATE/observed-servfail-candidates.lst" 2>/dev/null || echo 0)
echo "approved=$app probed_ok=$pok probed_fail=$pfail candidates=$cand"
if (( UP >= WARMUP )); then
  if (( pok == 0 && pfail > 0 )); then
    warn "все DoT-пробы fail ($pfail) — исходящий 853 режется? смени провайдера пробы в update.sh"
  fi
  if (( app == 0 && cand > 0 )); then
    warn "bypass не растёт (approved=0 при candidates=$cand) — проверь пересечение со списками/пробы"
  fi
  lu=$(grep -E '^[0-9]{4}-' "$LOGDIR/update.log" 2>/dev/null | tail -1)
  case "$lu" in
    *ERROR*) bad "update ERROR: $lu" ;;
    *"WARN dynamic apply failed"*) warn "dynamic apply не прошёл, был rollback+restart" ;;
    *"OK dynamic apply"*|*"no approved changes"*) ok "update: $lu" ;;
  esac
else
  warn "разогрев (${UP}s < ${WARMUP}s) — продуктивность оценю позже"
fi

echo "== dynamic state =="
if dd_console 'error("setAutoBypassZones type: "..type(setAutoBypassZones))' 2>&1 |
   grep -q 'type: function'; then
  ok "setAutoBypassZones загружена"
else
  bad "setAutoBypassZones не загружена"
fi
RUNTIME_COUNT=$(dd_console 'error("cnt: "..tostring(autoBypassApplied and #autoBypassApplied or "nil"))' 2>&1 |
  sed -n 's/.*cnt: \([0-9]\+\).*/\1/p')
if [[ -n "$RUNTIME_COUNT" ]]; then
  if [[ "$RUNTIME_COUNT" == "$app" ]]; then ok "runtime count = approved: $RUNTIME_COUNT"
  else warn "runtime=$RUNTIME_COUNT approved=$app (дождитесь update)"; fi
else
  bad "не читается runtime count"
fi

echo "== dnsdist runtime =="
if dd_console 'showServers()' >/tmp/dd-servers.out 2>&1; then
  grep -qi 'down' /tmp/dd-servers.out && { warn "есть down-серверы"; grep -i down /tmp/dd-servers.out; } \
    || ok "все серверы up"
else
  bad "консоль showServers недоступна"
fi
dd_console 'showPool("dot-fallback")' >/dev/null 2>&1 && ok "пул dot-fallback доступен" || bad "пул недоступен"

echo "== recursor metrics =="
if rec_control get questions >/dev/null 2>&1; then
  q=$(rec_control get questions 2>/dev/null)
  sf=$(rec_control get servfail-answers 2>/dev/null)
  to=$(rec_control get outgoing-timeouts 2>/dev/null)
  th=$(rec_control get throttled-outqueries 2>/dev/null)
  ch=$(rec_control get cache-hits 2>/dev/null)
  cm=$(rec_control get cache-misses 2>/dev/null)
  printf 'questions=%s servfail=%s timeouts=%s throttled=%s cache-hits=%s misses=%s\n' \
    "${q:-?}" "${sf:-?}" "${to:-?}" "${th:-?}" "${ch:-?}" "${cm:-?}"
  if isnum "$q" && (( q > 0 )); then
    ok "трафик идёт (questions=$q)"
    if isnum "$sf"; then
      r=$(awk -v a="$sf" -v b="$q" 'BEGIN{printf "%.1f", 100*a/b}')
      awk -v r="$r" 'BEGIN{exit !(r>30)}' && warn "servfail ${r}% (>30%) — много блокировок/проблем" || ok "servfail ${r}%"
    fi
    if isnum "$to"; then
      r=$(awk -v a="$to" -v b="$q" 'BEGIN{printf "%.1f", 100*a/b}')
      awk -v r="$r" 'BEGIN{exit !(r>30)}' && warn "outgoing-timeouts ${r}% (>30%) — локация режет исходящий DNS" || ok "timeouts ${r}%"
    fi
  else
    if (( UP >= WARMUP )); then warn "questions=0 после разогрева — нет трафика (dstnat/ACL?)"; else warn "questions=0 (разогрев)"; fi
  fi
else
  bad "rec_control недоступен"
fi

echo "== history retention =="
H="$STATE/history"
if [[ -d "$H" ]]; then
  hc=$(find "$H" -type f 2>/dev/null | wc -l)
  exp=$(( KEEP_H * 60 * 7 ))
  newest=$(find "$H" -type f -printf '%T@\n' 2>/dev/null | sort -n | tail -1 | cut -d. -f1)
  echo "files=$hc keep=${KEEP_H}h expected_max≈$exp size=$(du -sh "$H" 2>/dev/null | cut -f1)"
  if (( hc > exp + exp / 5 )); then warn "history $hc файлов > ~$exp — retention не режет?"
  else ok "history в пределах ($hc)"; fi
  if isnum "$newest"; then
    hage=$(( now - newest ))
    if (( hage <= COLLECT_INTERVAL * 2 + 10 )); then ok "снапшот свежий (${hage}s)"
    else warn "снапшоты не пишутся ${hage}s"; fi
  fi
else
  warn "history/ отсутствует"
fi

echo "== entrypoint health =="
EP="$STATE/entrypoint.log"
if [[ -s "$EP" ]]; then
  grep -q 'ready:' "$EP" && ok "ready: есть" || warn "ready: не найден"
  fat=$(grep -c 'FATAL' "$EP" 2>/dev/null || true)
  rst=$(grep -c 'died' "$EP" 2>/dev/null || true)
  (( fat > 0 )) && warn "FATAL в истории: $fat (кумулятивно, см. entrypoint.log)" || ok "FATAL нет"
  (( rst > 0 )) && warn "падений процессов (died): $rst — супервизор рестартовал" || ok "падений процессов нет"
else
  warn "entrypoint.log пуст/отсутствует"
fi

echo
(( fail == 0 )) && echo "AUDIT: PASS" || echo "AUDIT: FAIL"
