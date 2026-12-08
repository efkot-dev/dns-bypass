# AGENTS.md — правила работы над dns-bypass

Читать в начале КАЖДОГО нового чата. Код репозитория — источник истины;
этот файл — conventions, не документация пользователя.

## Язык и стиль

- Общение и комментарии — русский. Ответы краткие, по делу.
- Файлы отдавать в чат ЦЕЛИКОМ (без диффов/фрагментов), пользователь
  редактирует через GitHub web, без git-инструментов у ассистента.
- Экранирование: если файл содержит ``` внутри, внешний fence — ```` (4 бэктика).

## Жёсткие правила

1. Репозиторий приватный, пользователь один → НИКАКОГО кода миграций.
   Несовместимость = repull образа. Данные (manual-approved, deny, urls)
   живут в томах и не трогаются кодом.
2. Никаких секретов в репо: пароли/ключи — CHANGE_ME или генерация
   entrypoint'ом в /var/lib/dns-bypass.
3. Пути как на эталонном стенде, не переименовывать:
   /etc/dnsdist/dnsdist.conf, /etc/dnsdist/conf.d/auto-bypass.lua,
   /etc/powerdns/recursor.yml + recursor.d/,
   /etc/dns-bypass/{urls.conf,deny-exact.lst,deny-substrings.lst},
   /var/lib/dns-bypass/, /usr/local/sbin/dns-bypass-*.sh,
   /var/log/dns-bypass/.
4. Версии: dnsdist и pdns-recursor — последние стабильные из
   repo.powerdns.com, НЕ из репо Debian. На момент решения:
   dnsdist 2.1.x, recursor 5.4.x. Suite = <dist>-<product>-<series>,
   компонент main (ключ FD380FBB): trixie-dnsdist-21, trixie-rec-54;
   база образа debian:trixie-slim. Series бампаются ARG вручную при
   выходе нового stable, обязательно с чтением Upgrade Guide
   (dnsdist.org / doc.powerdns.com). armhf repo не собирает →
   платформы только amd64/arm64; armv7-устройства (RB4011, hAP ac2/ac3)
   вне scope.
5. Контейнер: без systemd, cron, отдельных демонов-наблюдателей.
   Один entrypoint.sh: запуск recursor + dnsdist + sleep-loop
   планировщик (collect/update). Падение dnsdist — супервизор поднимает;
   fallback-рестарт из update.sh = SIGTERM dnsdist (см. lib/runtime.sh).
6. dnsdist: динамический bypass только через
   LuaRule(function(dq) return autoBypassZones:check(dq.qname) end)
   + PoolAction. НЕ SuffixMatchNodeRule (фиксирует копию при addAction).
   reloadConfig() в консоли нет (1.9/2.x) — применять через
   `dnsdist -C /etc/dnsdist/dnsdist.conf -c -e 'dofile("/etc/dnsdist/conf.d/auto-bypass.lua")'`.
   print() из консоли уходит в stdout dnsdist, для проверок использовать error().
7. Recursor: метрика questions (не queries); top-servfail-queries —
   топ-20+rest, для сбора использовать dump-throttlemap как основной источник.
8. DoT-fallback: только нефильтрующие резолверы. AdGuard filtered/unfiltered
   в пул не добавлять (unfiltered режется tcp-reset, filtered фильтрует).
   Quad9 — только dns10 (9.9.9.10 / 149.112.112.10). subjectName сверять
   с каталогом AdGuard KB.
9. Bash: set -euo pipefail (audit — set -uo pipefail), bash -n обязателен,
   grep -F для deny-списков (никаких мега-regex).
10. Профили: PROFILE=small → recursor max-cache 100k, packetcache 20k,
    threads 2, ring 10k; default — как на стенде (1M/100k/16/100k).
11. Entrypoint (ROS-грабли mikrobill-класса):
    - Каждый критический шаг логируется в stdout (=> /container logs):
      set -e иначе умирает молча с exit 1; падение = die с явным сообщением.
    - Перед стартом проверять запись в тома ($STATE,$POLICY) через touch .wtest;
      том, смонтированный как container store/read-only, = FATAL с подсказкой
      пересоздать каталог type=directory в rsc.
    - Строковые значения, подставляемые в Lua-конфиг (WEB_PASSWORD, DNS_ACL),
      санитизировать: удалять " \ | & (ломают hashPassword("...") и sed).
      Рендер через sed с разделителем |; esc() — двойная защита (no-op на чистом
      входе). CONTROL_KEY base64 (+/=) безопасен для Lua и sed-|.
    - Перед стартом recursor удалять остаточный /etc/powerdns/recursor.conf
      (конфликт форматов .conf/.yml; .yml приоритетен по докам, но мусор убираем).
    - auto-bypass.lua сеять из approved.lst при старте (восстановление после
      repull/рестарта), не ждать update-таймер.

## Структура

- configs/ — эталонные конфиги (шаблонизируются entrypoint/install).
- scripts/ — collect/update/audit/bench + lib/runtime.sh (systemd|container).
- docker/ — Dockerfile, entrypoint.sh.
- linux/ — install.sh + systemd-юниты (bare-metal режим).
- routeros/ — install.rsc (veth/NAT/mounts/envs/container).
- docs/ — linux.md, routeros.md, architecture.md.

## Проверки перед коммитом (web-редактирование = вручную)

```bash
bash -n scripts/*.sh docker/entrypoint.sh
dnsdist --check-config -C /etc/dnsdist/dnsdist.conf
pdns_recursor --config-dir=/tmp/rc-test --check-config   # песочница
/usr/local/sbin/dns-bypass-audit.sh                       # AUDIT: PASS
```

## Роадмап

Фазы: 1 скелет+доки → 2 конфиги → 3 скрипты+runtime.sh → 4 Dockerfile+entrypoint
→ 5 CI multi-arch GHCR → 6 routeros/install.rsc → 7 linux/install.sh+docs.
Текущая фаза: 6 (первая реальная проверка на ROS; entrypoint усилен под ROS-грабли).

## Бэклог

- D3: нативный DoT к авторитетам для явного списка NS:
  recursor dot-to-auth-names / dot-to-port-853 + outgoing.tls_configurations
  (5.4+). Отдельная фича per-NS, не авто-fallback.
