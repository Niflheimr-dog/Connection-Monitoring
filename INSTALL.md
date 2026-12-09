# Установка

## 1. Сборка агента

```bash
cd agent

# 1a. Если меняли eBPF-исходники — перекомпилировать объект:
clang -target bpf -O2 -g \
  -D__TARGET_ARCH_x86 \
  -o internal/ebpf/tcp_unified.bpf.o \
  -c internal/ebpf/tcp_unified.bpf.c
# (в репозитории лежит уже собранный tcp_unified.bpf.o — для первой сборки не нужен clang)

# 1b. Релизная сборка (тесты + статический бинарь + sha256):
./scripts/build-release.sh
# → dist/monitor-agent-v0.7.1-linux-amd64(.sha256)
```

Скрипт проверяет свежесть BPF-объекта относительно `.bpf.c`/`vmlinux.h`,
копирует его в `internal/bpfobject/` (embed), гоняет тесты, собирает
статический бинарь.

## 2. Сборка active-state

```bash
cd agent
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" \
  -o ../deploy/active-state/net-active-state ./cmd/active-state

cd ../deploy/active-state
docker build -t net-active-state:dev .
```

## 3. Коллектор (docker)

```bash
cd deploy

# 3a. Токен (одинаковый для active-state и всех агентов):
openssl rand -hex 32
cp active-state/active-state.env.example active-state/active-state.env
# вписать токен; chmod 600

# 3b. Проверить в docker-compose.yml адрес, который слушает alloy
#     (порт 4318 наружу) — агенты будут слать события туда.

# 3c. Поднять:
docker compose up -d

# 3d. Проверить:
curl -s localhost:3100/ready          # loki → 200 ready
curl -s localhost:12345/metrics | grep queue   # alloy живой
docker compose ps
```

Конфиги: `loki/config.yaml` (retention 168h, лимиты инgestа 30MB/s),
`alloy/config.alloy` (OTLP-приём, батчинг, 30 консьюмеров выгрузки).

## 4. Grafana

1. UI → Plugins → установить **Infinity** (yesoreyeram-infinity-datasource)
2. Connections → Data sources:
   - **Loki**: URL `http://loki:3100`
   - **Infinity**: URL `http://active-state:8085`, Authorization: Bearer `<токен>`,
     Timeout 60s
3. Dashboards → Import → загрузить
   `dashboards/network-monitoring-infrastructure-overview.json`

## 5. Развёртывание агентов по парку

Ansible-путь — см. **ansible/README.md** (playbook `deploy-agent.yml`,
катание волнами по 70–75 хостов, отчёты по волнам).

Ручная установка на один хост:

```bash
install -m 0755 monitor-agent /opt/net-monitor/monitor-agent
install -m 0600 agent.env /etc/net-monitor/agent.env    # токен + URL
install -m 0644 monitor-agent.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now monitor-agent
```

Переменные агента:

| Переменная | Значение |
|---|---|
| `OTLP_LOGS_URL` | `http://<коллектор>:4318/v1/logs` (в unit-файле) |
| `ACTIVE_STATE_URL` | `http://<коллектор>:8085` |
| `ACTIVE_STATE_TOKEN` | общий токен |
| `NET_MONITOR_DEBUG` | `true`/`false` |

## 6. Проверка после установки

```bash
# на коллекторе — реестр агентов:
curl -s -H "Authorization: Bearer <токен>" \
  http://localhost:8085/api/v1/hosts | jq .count

# события потекли — очередь alloy не растёт, дропов нет:
docker logs --since 5m net-alloy 2>&1 | grep -c "queue is full"   # 0

journalctl -u monitor-agent --since -5min | grep "mode="   # на хосте: FULL
```
