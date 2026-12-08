#!/usr/bin/env bash
# dns-bypass / бенч нефильтрующих DoT: TLS по IP + реальный DoT-запрос, параллельно
set -uo pipefail

CA="/etc/ssl/certs/ca-certificates.crt"
RESOLVER="@127.0.0.1"
TLS_TIMEOUT=5
DNS_TIMEOUT=4
TEST_NAME="example.com"

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# provider|subject|ip1,ip2|port ; пустые IP → резолв subject
ENTRIES=(
  "Cloudflare|one.one.one.one|1.1.1.1,1.0.0.1|853"
  "Google|dns.google|8.8.8.8,8.8.4.4|853"
  "Quad9-unprotected|dns10.quad9.net|9.9.9.10,149.112.112.10|853"
  "OpenDNS-sandbox|sandbox.opendns.com|208.67.222.2,208.67.220.2|853"
  "Yandex-basic|common.dot.dns.yandex.net|77.88.8.8,77.88.8.1|853"
  "AdGuard-unfiltered|unfiltered.adguard-dns.com|94.140.14.140,94.140.14.141|853"
  "NextDNS|dns.nextdns.io||853"
  "NextDNS-anycast|anycast.dns.nextdns.io||853"
  "dns0-eu-zero|zero.dns0.eu|193.110.81.0,185.253.5.0|853"
  "FFMUC|dot.ffmuc.net||853"
  "DNS-SB|dot.sb|185.222.222.222,45.11.45.11|853"
  "UncensoredDNS-unicast|unicast.censurfridns.dk|89.233.43.71|853"
  "UncensoredDNS-anycast|anycast.censurfridns.dk|91.239.100.100|853"
  "RethinkDNS|max.rethinkdns.com||853"
  "ControlD-freedns|p0.freedns.controld.com|76.76.2.0|853"
  "BebasDNS-unfiltered|unfiltered.dns.bebasid.com||853"
  "dnswarden-uncensored|uncensored.dns.dnswarden.com||853"
)

have_kdig=0; command -v kdig >/dev/null 2>&1 && have_kdig=1

resolve_ips() {
  dig "$RESOLVER" "$1" A +short +time=3 +tries=1 2>/dev/null |
    grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$' | sort -u | paste -sd, -
}

tls_probe() {
  local p="$1" s="$2" ip="$3" port="$4" t0 t1 rc
  t0=$(date +%s%3N)
  rc=$(timeout "$TLS_TIMEOUT" openssl s_client -connect "$ip:$port" \
        -servername "$s" -CAfile "$CA" </dev/null 2>/dev/null |
        sed -n 's/.*Verify return code: \([0-9]*\).*/\1/p' | head -1)
  t1=$(date +%s%3N)
  if [[ "$rc" == "0" ]]; then
    printf 'TLS|%s|%s|%s|ok|%s\n' "$p" "$s" "$ip" "$((t1-t0))"
  else
    printf 'TLS|%s|%s|%s|fail(rc=%s)|%s\n' "$p" "$s" "$ip" "${rc:-to}" "$((t1-t0))"
  fi
}

dns_probe() {
  local p="$1" s="$2" ip="$3" port="$4" out ms ans
  if (( have_kdig )); then
    out=$(timeout "$((DNS_TIMEOUT+2))" kdig +tls "+tls-port=$port" \
            "+tls-hostname=$s" "@$ip" "$TEST_NAME" A 2>&1)
  else
    out=$(timeout "$((DNS_TIMEOUT+2))" dig +tls "@$s" "$TEST_NAME" A \
            "+time=$DNS_TIMEOUT" "+tries=1" "+stats" 2>&1)
  fi
  ms=$(printf '%s\n' "$out" | grep -oiE 'Query time: [0-9]+' | grep -oE '[0-9]+' | head -1)
  ans=$(printf '%s\n' "$out" | sed -n '/IN[[:space:]]*A[[:space:]]/{s/.*IN[[:space:]]*A[[:space:]]*//p}' | head -1)
  [[ -z "$ms" ]] && ms="to"
  if [[ -n "$ans" ]]; then
    printf 'DNS|%s|%s|%s|ok|%s|%s\n' "$p" "$s" "$ip" "$ms" "$ans"
  else
    printf 'DNS|%s|%s|%s|fail|%s|-\n' "$p" "$s" "$ip" "$ms"
  fi
}

for e in "${ENTRIES[@]}"; do
  IFS='|' read -r provider subject iplist port <<<"$e"
  [[ -z "$iplist" ]] && iplist="$(resolve_ips "$subject")"
  if [[ -z "$iplist" ]]; then
    printf 'TLS|%s|%s|-|skip(resolve)|0\n' "$provider" "$subject" >>"$TMP/res"
    continue
  fi
  IFS=',' read -ra ips <<<"$iplist"
  for ip in "${ips[@]}"; do
    tls_probe "$provider" "$subject" "$ip" "$port" >>"$TMP/res" &
    dns_probe "$provider" "$subject" "$ip" "$port" >>"$TMP/res" &
  done
done
wait

echo "================ DoT unfiltered bench ================"
echo "tool: $( ((have_kdig)) && echo kdig || echo 'dig(fallback by subject)' )"
echo
while IFS='|' read -r kind prov subj ip st ms extra; do
  [[ "$kind" != "TLS" ]] && continue
  d=$(awk -F'|' -v p="$prov" -v i="$ip" '$1=="DNS"&&$2==p&&$4==i{print $5" "$6"ms"}' "$TMP/res")
  verdict="DEAD"; [[ "$st" == "ok" && "${d%% *}" == "ok" ]] && verdict="LIVE"
  printf '%-26s %-32s %-16s TLS:%-14s %-7s DNS:%-12s %s\n' \
    "$prov" "$subj" "$ip" "$st" "${ms}ms" "${d:-?}" "$verdict"
done < <(sort -t'|' -k2,2 -k4,4 "$TMP/res" | awk -F'|' '$1=="TLS"')

echo
echo "================ LIVE ================"
awk -F'|' '
  $1=="TLS" && $5=="ok" { t[$2]=1 }
  $1=="DNS" && $5=="ok" { d[$2]=1 }
  END { for (p in t) if (d[p]) print p }
' "$TMP/res" | sort
echo
echo "LIVE = 853 открыт + серт валиден + DoT резолвит example.com"
