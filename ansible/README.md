# Развёртывание агентов (Ansible)

Катает `monitor-agent` по парку: забирает бинарь, env и systemd-юнит со
стейджинга, раскладывает на хосты, включает сервис. Поддерживает волны
(группами по ~70–75 хостов — проверенная практика: 568 агентов раскачаны
за 8 волн).

## Раскладка на контроллере

```
ansible-root/
├── inventory.ini          # инвентарь (группы: test_network, servers, ...)
├── playbook/
│   ├── deploy-agent.yml   # этот playbook
│   ├── get-os.yaml        # отчёт по ОС/ядрам группы
│   └── dist-staging/      # стейджинг (создаётся/обновляется самим playbook)
└── reports/               # отчёты волн
```

Структура `inventory.ini`:

```ini
[test_network]
192.0.2.10 ansible_user=deploy
192.0.2.11 ansible_user=deploy
; ...
```

## Использование

```bash
cd ansible-root

# вся test_network:
ansible-playbook -i inventory.ini playbook/deploy-agent.yml \
  -e ansible_become_pass='<sudo-пароль деплой-юзера>'

# волна по списку хостов (файл с IP, по одному на строку):
ansible-playbook -i inventory.ini playbook/deploy-agent.yml \
  -e ansible_become_pass='...' -e target_group=waveU5
# (группу waveU5 описать в inventory или ограничить: --limit @waveU5.hosts)

# переменные (все опциональны):
#   agent_version=v0.7.1                     # версия из dist/
#   agent_source_host=192.0.2.10             # откуда тянуть артефакты
#   agent_source_dir=/opt/net-monitor/agent/dist
#   agent_otlp_url=http://192.0.2.10:4318/v1/logs
```

## Что делает playbook

1. **Стейджинг** (на контроллере): по ssh+sudo забирает с `agent_source_host`
   бинарь выбранной версии, `agent.env` (токен) и systemd-юнит → `dist-staging/`,
   проверяет sha256.
2. **Установка** (на целевых хостах): создаёт `/opt/net-monitor/` и
   `/etc/net-monitor/`, раскладывает бинарь (0755) и env (0600 root:root),
   ставит юнит, `daemon-reload`, рестарт сервиса.
3. **Отчёт**: пишет результат прогона в `reports/deploy-agent-<группа>-<дата>.txt`.

`sudo` на хостах парольный → прогон требует `-e ansible_become_pass=...`
(с `--ask-become-pass` забор env со стейджинга упадёт: пароль из промпта
недоступен как переменная).

## get-os.yaml — аудит ОС перед волной

```bash
ansible-playbook -i inventory.ini playbook/get-os.yaml -e target_group=waveU5 \
  -e ansible_become_pass='...'
# → reports/ по ОС/ядрам: отсечь SNAPSHOT_ONLY-кандидаты до катки
```

## Чек после волны

```bash
# на коллекторе — хосты живые (aggregation по agent_version):
curl -s -H "Authorization: Bearer <токен>" http://localhost:8085/api/v1/hosts | jq '.hosts | length'

# режимы агентов (сколько FULL / SNAPSHOT_ONLY):
journalctl на паре хостов: systemctl status monitor-agent
```

## Известные грабли

- **Ubuntu 26.04 + sudo-rs**: обёртка промптов ломает `become` — для деплой-юзера
  нужен NOPASSWD в sudoers (временно на время волны).
- Пароль в `-e ansible_become_pass` виден в argv процесса на контроллере —
  не катить с посторонними на машине.
- `agent.env` (токен) лежит в `dist-staging/` c 0600 — в гит не попадает.
