# net-monitor — сетевой мониторинг Linux-парка

Мониторинг TCP-соединений по всему парку серверов: кто, куда, каким процессом
и под каким пользователем ходит. Данные — в Loki, отображение — Grafana.

## Архитектура

```
                         ┌──────────────────── Collector (docker) ────────────────────┐
 ┌──────────┐  OTLP/HTTP │  ┌────────┐   OTLP    ┌────────┐        ┌────────┐          │
 │  AGENT   ├────────────►│  alloy  ├───────────►│  loki  │◄──────┤ grafana │          │
 │ (eBPF)   │  :4318      │  (4318) │   :3100    │ (3100) │        │ (3000)  │          │
 │          │             └────────┘             └────────┘        └────┬────┘          │
 │  ACTIVE  │  registry/sync ~35c                                          │              │
 │  SYNC    ├────────────────────────────────► ┌──────────────┐          │              │
 └──────────┘            :8085                 │ active-state ├──────────┘              │
                                                │   (8085)     │  REST/infinity plugin   │
                                                └──────────────┘                         │
                         └───────────────────────────────────────────────────────────────┘
```

**Агент** (по одному на хост, systemd):
- `internal/ebpf` — eBPF-программы (`tcp_unified.bpf.c` — основная): события
  connect/accept/close TCP-соединений с привязкой процесса и пользователя
- `internal/bpfobject` — вшитый в бинаррь скомпилированный BPF-объект
- `internal/inetdiag` + `internal/snapshot` — снимок текущих соединений
  (INET_DIAG) при старте и по расписанию
- `internal/procfs`, `internal/identity` — процессы, резолвинг user/uid
- `internal/hostinventory` — инвентарь docker-контейнеров на хосте
- `internal/connections` — агрегированное состояние соединений
- `internal/queue` — внутренняя очередь событий
- `internal/exporter` — выгрузка OTLP/HTTP в alloy
- `internal/activesync` — регистрация и периодическая синхронизация с
  active-state (~раз в 35с)
- Режимы: **FULL** (eBPF работает) и **SNAPSHOT_ONLY** (фолбэк: только
  снимки inet_diag — для старых ядер/окружений)

**alloy** — приёмник OTLP на коллекторе, батчинг, выгрузка в loki.
**loki** — хранение (retention настраивается, TSDB-индекс).
**active-state** — реестр агентов и соединений в реальном времени (REST API,
  Bearer-токен): `/api/v1/hosts`, `/api/v1/connections`, `/api/v1/topology`.
**grafana** — дашборд (см. `dashboards/`), Loki-источник + infinity-плагин
на active-state.

## Состав репозитория

```
agent/        Go-проект: агент + active-state (cmd/) + тесты + сборка
deploy/       Коллектор: docker-compose, конфиги loki/alloy, Dockerfile
              active-state, systemd-юнит и env-шаблоны для агента
ansible/      Развёртывание агентов по парку (playbook + инструкция)
dashboards/   Grafana-дашборды (JSON, импорт через UI)
prototypes/   Прототипы: python-коллектор, bpftrace-скрипты
```

## Быстрый старт

1. Собрать агент и active-state — см. **INSTALL.md**
2. Поднять коллектор — `deploy/` + **INSTALL.md**
3. Импортировать дашборд из `dashboards/`
4. Раскатать агентов ансиблом — `ansible/README.md`

Зависимости и версии — **DEPENDENCIES.md**.
