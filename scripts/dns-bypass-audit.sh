#!/usr/bin/env bash
# dns-bypass / контрольный аудит. AUDIT: PASS = всё работает.
set -uo pipefail
source "$(dirname "$0")/lib/runtime.sh"

STATE="/var/lib/dns-bypass"
AUTO="/etc/dnsdist/conf.d/auto-bypass.lua"
LOGDIR="/var/log/dns-bypass"
CA="/etc/ssl/certs/ca-certificates.crt"
MODE="$(runtime_mode)"
fail=0

ok()   { printf '[OK] %s\n' "$*"; }
bad()  { printf '[FAIL] %s\n' "$*"; fail=1; }
warn() { printf '[WARN] %s\n' "$*"; }

echo "== dnsdist config (mode=$MODE) =="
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
# TLS core-нод: WARN, не FAIL — блокировки локации допустимы, пул избыточен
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

echo "== scheduler =="
if [[ "$MODE" == systemd ]]; then
  for t in dns-bypass-collect.timer dns-bypass-update.timer; do
    if systemctl is-enabled "$t" >/dev/null 2>&1 && systemctl is-active "$t" >/dev/null 2>&1; then
      ok "$t enabled/active"
    else
      bad "$t не включён"
    fi
  done
else
  ok "container: планировщик в entrypoint (таймеры не используются)"
fi

echo "== state =="
for f in observed-servfail-qnames.lst observed-servfail-candidates.lst \
         observed-servfail-zones.lst approved.lst manual-approved.lst \
         probed-ok.lst probed-fail.lst current-dead-ips.lst; do
  p="$STATE/$f"
  [[ -e "$p" ]] && ok "$f: $(wc -l < "$p")" || warn "$f отсутствует"
done

echo "== logs =="
for l in collect.log update.log; do
  p="$LOGDIR/$l"
  if [[ -s "$p" ]]; then ok "$l"; echo "last: $(tail -1 "$p")"; else warn "$l пуст"; fi
done

echo "== dynamic state =="
# print() уходит в stdout dnsdist — значения достаём через error()
if dd_console 'error("setAutoBypassZones type: "..type(setAutoBypassZones))' 2>&1 |
   grep -q 'type: function'; then
  ok "setAutoBypassZones загружена"
else
  bad "setAutoBypassZones не загружена"
fi

RUNTIME_COUNT=$(dd_console 'error("cnt: "..tostring(autoBypassApplied and #autoBypassApplied or "nil"))' 2>&1 |
  sed -n 's/.*cnt: \([0-9]\+\).*/\1/p')
APPROVED_COUNT=$(wc -l < "$STATE/approved.lst" 2>/dev/null || echo 0)
if [[ -n "$RUNTIME_COUNT" ]]; then
  if [[ "$RUNTIME_COUNT" == "$APPROVED_COUNT" ]]; then
    ok "runtime count = approved: $RUNTIME_COUNT"
  else
    warn "runtime=$RUNTIME_COUNT approved=$APPROVED_COUNT (дождитесь update)"
  fi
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

echo "== recursor =="
if rec_control get questions >/dev/null 2>&1; then
  ok "rec_control"
  for m in servfail-answers outgoing-timeouts throttled-outqueries concurrent-queries; do
    printf '%s\t%s\n' "$m" "$(rec_control get "$m" 2>/dev/null || echo n/a)"
  done
else
  bad "rec_control недоступен"
fi

echo
(( fail == 0 )) && echo "AUDIT: PASS" || echo "AUDIT: FAIL"
