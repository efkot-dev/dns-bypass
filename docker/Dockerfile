# dns-bypass / Debian 13 + PowerDNS repo (pin rec-52 / dnsdist-19)
FROM debian:trixie-slim

# Если для suite нет нужного компонента в repo.powerdns.com — переопределить при сборке
ARG PDNS_SUITE=trixie
ARG PDNS_REC_COMPONENT=rec-52
ARG PDNS_DNSDIST_COMPONENT=dnsdist-19

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg \
 && install -d /etc/apt/keyrings \
 && curl -fsSL https://repo.powerdns.com/FD380FBB-pub.asc \
      -o /etc/apt/keyrings/powerdns.asc \
 && echo "deb [signed-by=/etc/apt/keyrings/powerdns.asc] http://repo.powerdns.com/debian ${PDNS_SUITE} ${PDNS_REC_COMPONENT} ${PDNS_DNSDIST_COMPONENT}" \
      > /etc/apt/sources.list.d/powerdns.list \
 && printf 'Package: pdns-recursor dnsdist\nPin: origin repo.powerdns.com\nPin-Priority: 600\n' \
      > /etc/apt/preferences.d/powerdns \
 && apt-get update && apt-get install -y --no-install-recommends \
      dnsdist pdns-recursor \
      dnsutils openssl curl ca-certificates procps util-linux tzdata \
 && apt-get purge -y gnupg && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/*

COPY configs/ /opt/dns-bypass/configs/
COPY scripts/ /usr/local/sbin/
COPY docker/entrypoint.sh /entrypoint.sh

RUN chmod +x /entrypoint.sh /usr/local/sbin/dns-bypass-*.sh \
      /usr/local/sbin/dot-unfiltered-bench.sh \
 && install -d /etc/dnsdist/conf.d /etc/powerdns/recursor.d /etc/dns-bypass \
      /var/lib/dns-bypass /var/log/dns-bypass /run/lock /var/run/pdns-recursor

ENV DNS_ACL="127.0.0.1/32" \
    WEB_PASSWORD="CHANGE_ME" \
    WEB_LISTEN="0.0.0.0:8083" \
    PROFILE="default" \
    RU_SPLIT="1" \
    COLLECT_INTERVAL="60" \
    UPDATE_INTERVAL="900" \
    TZ="UTC"

VOLUME ["/var/lib/dns-bypass", "/etc/dns-bypass"]
EXPOSE 53/udp 53/tcp 8083/tcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD dnsdist -C /etc/dnsdist/dnsdist.conf -c -e 'showVersion()' >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/entrypoint.sh"]
