# Зависимости

## Сборка (агент)

| Что | Версия | Зачем |
|---|---|---|
| Go | ≥ 1.26.8 | компиляция агента и active-state (`go.mod` жёстко требует 1.26.8) |
| clang/LLVM | ≥ 14 | компиляция eBPF-объекта (`tcp_unified.bpf.c` → `.bpf.o`) |
| bash, coreutils, file, sha256sum | — | `agent/scripts/build-release.sh` |

### Go-модули (agent/go.mod)

| Модуль | Версия | Зачем |
|---|---|---|
| `github.com/cilium/ebpf` | v0.22.0 | загрузка eBPF-программ, ring buffer |
| `google.golang.org/grpc` | v1.84.0 | gRPC (OTLP-стек) |
| `go.opentelemetry.io/proto/otlp` | v1.11.1 | OTLP-протокол |
| `google.golang.org/protobuf` | v1.36.12 | сериализация protobuf |
| `github.com/grpc-ecosystem/grpc-gateway/v2` | v2.31.0 | OTLP HTTP-транспорт |
| `golang.org/x/{net,sys,text}` | актуальные | системные вызовы, юникод |

Сборка статическая (`CGO_ENABLED=0`), бинарь самодостаточен.

## Рантайм агента (целевые хосты)

- Linux, systemd
- **FULL-режим**: ядро с поддержкой нужных kprobes/fentry — проверено на
  4.x–7.x; на части старых ядер агент сам падает в **SNAPSHOT_ONLY**
  (снимки INET_DIAG без live-событий)
- root (запуск eBPF), `/sys/kernel/{debug,tracing}` — tracefs/debugfs
  (смонтирован; иначе — SNAPSHOT_ONLY)
- docker на хосте — опционально (инвентарь контейнеров)

## Коллектор

| Компонент | Версия | Порт |
|---|---|---|
| Docker + Compose v2 | актуальный | — |
| `grafana/loki` | 3.5.0 | 3100 (внутри) |
| `grafana/alloy` | v1.12.0 | 4318 (OTLP, наружу) |
| `grafana/grafana` | 12.4.16 | 3000 (UI) |
| `net-active-state` | :dev (сборка из этого репо) | 8085 (API) |
| Grafana-плагин | `yesoreyeram-infinity-datasource` | ставится в Grafana |

**Ресурсы коллектора** (замерено на production-парке 500+ хостов, ~40–50K событий/с):
16 vCPU / 24G RAM / ~100G диск — с запасом. Лимиты контейнеров заданы в
compose: loki 10g, alloy 8g, grafana 4g, active-state 1g.

## Развёртывание

- Ansible ≥ 2.14 + python3 на контроллере
- SSH-доступ к целевым хостам (ключи), sudo у пользователя деплоя
- Для Ubuntu 26.04: учитывать sudo-rs (обёртка промптов ломает become —
  нужен NOPASSWD для пользователя деплоя, см. ansible/README.md)

## Дашборд

- Grafana 12.x, источники: **Loki** (`http://loki:3100`) и **Infinity**
  (`http://active-state:8085`, Bearer-токен)
