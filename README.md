# dns-bypass

Self-hosted DNS-резолвер для сетей в РФ: **dnsdist + PowerDNS Recursor + автоматический bypass заблокированных зон через DoT**.

Работает как контейнер (Docker / MikroTik RouterOS 7) или на чистом Linux (Debian 13, systemd).

## Что делает

- Рекурсия с DNSSEC-валидацией (pdns-recursor), Proxy Protocol от dnsdist.
- Split-horizon: `.ru / .su / .рф` → Yandex DoT.
- Авто-bypass: сбор SERVFAIL/throttle → пересечение со списками
  [Re-filter](https://github.com/1andrevich/Re-filter-lists) и
  [allow-domains](https://github.com/itdoginfo/allow-domains) →
  фильтр мусора/телеметрии → DoT-проба → динамическое правило dnsdist
  **без рестарта** (`LuaRule` + живой `SuffixMatchNode`).
- Пул fallback — только **нефильтрующие** DoT: Cloudflare, Google,
  Quad9-unprotected, OpenDNS-sandbox, FFMUC, UncensoredDNS (+резерв order=2).
- Failover: рекурсор лёг → весь трафик в DoT-fallback.
- Аудит (`dns-bypass-audit.sh`) и бенч DoT-провайдеров (`dot-unfiltered-bench.sh`).
- Профиль `small` для RouterOS (урезанные кэши/потоки).
- Версии: dnsdist 2.1.x / pdns-recursor 5.4.x — последние стабильные
  из repo.powerdns.com (не Debian).

## Статус

WIP. Реализовано на живом стенде; упаковка по фазам (см. AGENTS.md).

Платформы образа: `linux/amd64`, `linux/arm64`.
**armv7 не поддерживается**: PowerDNS repo не собирает armhf
(RB4011, hAP ac2/ac3 — вне scope).

## Быстрый старт — Docker (после фазы 4)

```bash
docker run -d --name dns-bypass \
  -p 53:53/udp -p 53:53/tcp \
  -e DNS_ACL="192.168.0.0/16,127.0.0.1/32" \
  -e WEB_PASSWORD="CHANGE_ME" \
  -v dns-bypass-data:/var/lib/dns-bypass \
  -v dns-bypass-policy:/etc/dns-bypass \
  ghcr.io/efkot-dev/dns-bypass:latest
```

## MikroTik RouterOS 7 (после фазы 6)

Требуется: RouterOS ≥ 7.12, устройство **arm64/amd64** (RB5009, CCR2004/2116,
hAP ax, CHR), свободная RAM ≥ 256 МБ, накопитель USB/NVMe под root-dir.

```rsc
# появится в routeros/install.rsc — veth, NAT, mounts, envs, container
/import file-name=install.rsc
```

## Чистый Linux

См. `docs/linux.md` (после фазы 7): apt из repo.powerdns.com, конфиги,
systemd-юниты и таймеры collector/update — как на эталонном стенде.

## Переменные окружения (контейнер)

| Переменная | Default | Назначение |
|---|---|---|
| `DNS_ACL` | `127.0.0.1/32` | сети клиентов через запятую |
| `WEB_PASSWORD` | `CHANGE_ME` | пароль web-UI dnsdist (:8083) |
| `PROFILE` | `default` | `small` для RouterOS |
| `RU_SPLIT` | `1` | отправлять ru/su/рф в Yandex DoT |
| `COLLECT_INTERVAL` | `60` | период сбора SERVFAIL, сек |
| `UPDATE_INTERVAL` | `900` | период обновления bypass, сек |
| `TZ` | `UTC` | часовой пояс |

Консольный ключ dnsdist генерируется автоматически в `/var/lib/dns-bypass`.

## Данные и переустановка

Том `/var/lib/dns-bypass` — состояние (observed/approved/manual),
том `/etc/dns-bypass` — политика (urls/deny). Код миграций не пишется:
несовместимые версии закрываются repull образа; ручные списки
(`manual-approved.lst`, deny-файлы) лежат в томах и переживают переустановку.

## Дисклеймер

Проект — инструмент оператора связи. Ответственность за политику
маршрутизации/обхода и содержимое списков — на операторе.
Внешние списки принадлежат их авторам и загружаются при работе.

## Лицензия

MIT (код). См. `LICENSE`.
