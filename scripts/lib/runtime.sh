#!/usr/bin/env bash
# dns-bypass / абстракция окружения: systemd (bare Linux) | container (entrypoint-супервизор)
# Подключается через: source "$(dirname "$0")/lib/runtime.sh"

DD_CONF="${DD_CONF:-/etc/dnsdist/dnsdist.conf}"

runtime_mode() {
  if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
    echo systemd
  else
    echo container
  fi
}

dd_console() {
  dnsdist -C "$DD_CONF" -c -e "$1"
}

wait_dnsdist() {
  local i
  for i in $(seq 1 20); do
    if dd_console 'showVersion()' >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

restart_dnsdist() {
  if [[ "$(runtime_mode)" == systemd ]]; then
    systemctl restart dnsdist
  else
    # В контейнере PID dnsdist убивает супервизор entrypoint и поднимает заново
    pkill -x dnsdist || true
  fi
  wait_dnsdist
}

# Применение auto-bypass.lua без рестарта (LuaRule читает живой объект)
apply_auto_bypass() {
  local file="$1"
  dd_console "dofile(\"$file\")" >/dev/null 2>&1
}
