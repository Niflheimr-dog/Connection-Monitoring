Шаг 206 — Docker Inventory -> Reconcile -> Active State -> Topology

Использует уже установленный internal/hostinventory/docker.go (из шага 205).
НЕ перезапускает сервисы и не заменяет Grafana. Изменения вносятся в Go-исходники.

Что изменено:
- Agent: в существующем Reconcile раз в 30 сек опрашивает локальный Docker Unix socket.
- Agent: при ошибке Docker API поле containers НЕ отправляется, сохраняя последние успешные имена.
- Agent: при отсутствии Docker или пустом списке отправляет containers: [] (удаляет устаревшие имена).
- Active State: атомарно обновляет TCP-снимок и инвентарь каждого hostname.
- Active State: старые агенты без containers продолжают поддерживаться.
- Active State: использует только свежую инвентаризацию (90 сек в /api/v1/topology).
- Topology: отображает имя контейнера вместе с IP, напр. net-grafana (172.18.0.4).
- Topology: detail__peer_ip остается исходным IP, чтобы клики и фильтры Grafana не ломались.
- Topology: IP контейнеров из разных источников различаются по hostname, пересечения Docker-сетей на одном хосте не подписываются.

На рабочей машине скопировать архив на collector:
scp net-monitor-step206-inventory-integration.tar.gz deploy@192.0.2.10:/tmp/

На сервере collector (сначала БЕЗ обновления запущенных процессов):
cd /opt/net-monitor/agent || exit 1
mkdir -p /root/net-monitor-backups
backup="/root/net-monitor-backups/agent-pre-step206-$(date +%Y%m%d-%H%M%S).tar.gz"
tar -czf "$backup" internal/activestate/store.go internal/activestate/http.go internal/activestate/topology.go internal/activesync/client.go
printf 'Backup: %s\n' "$backup"
tar -xzf /tmp/net-monitor-step206-inventory-integration.tar.gz
# Поскольку в архиве лежит README, он окажется в текущем каталоге.
gofmt -w internal/activestate/*.go internal/activesync/*.go
go test -race ./internal/activestate ./internal/activesync ./internal/hostinventory ./internal/snapshot
go build -o /tmp/net-active-state-step206 ./cmd/active-state
go build -o /tmp/net-monitor-agent-step206 ./cmd/monitor-agent

ВАЖНО ПОСЛЕ УСПЕШНОГО ТЕСТА:
При развертывании сначала обновить Active State, только потом перезапускать агент.
Старый Active State содержит json.Decoder.DisallowUnknownFields() и не принимает новое поле containers.
На этом шаге тестируем и компилируем без перезапуска. Откат исходников из backup выше.

Тестирование в среде подготовки проведено с тестовыми заглушками для непереданных модулей;
окончательную совместимость с полным Go-проектом проверяют команды go test/go build на collector.
