# mcpgateway — инструкции для Claude

Три Go-модуля: `src/` — шлюз `mcpgw` (Linux), `winagent/` — `mcpwin` (Windows: агент для серверов и клиент удалённой помощи mcp016desk) и модуль экрана `mcp016view` (`winagent/view/`), `opapp/` — приложение оператора `mcp016op` (Windows). Подробности — в README.md.

## Две версии клиента mcp016desk — всегда обе

Клиент для пользователей существует в двух вариантах, и **каждое изменение должно работать в обоих**:

| | Обычная | Анонимная (скрытая) |
|---|---|---|
| Скачивается | `/dl/mcp016desk.exe` | `/dl/help.exe` |
| Блок конфигурации | `"hide": false` | `"hide": true` |
| Показывает имя/адрес сервера | да | **нигде**: окно, сообщения, диагностика, логи на ПК |

- Exe один (`bin/mcpwin-windows-amd64.exe`); обе версии шлюз собирает при скачивании, дописывая блок конфигурации (`deskHub.binary(quiet)` в `src/desk.go`). Удалённое обновление (`rd update`) сохраняет `hide` (`withHide` в `winagent/desk_conf.go`).
- Любой новый текст для пользователя, где есть имя или адрес сервера, — только через `DeskConf.wrap()` / `wrapHost()`, а не `c.Name` / `c.host` напрямую. Добавьте проверку в `winagent/desk_hide_test.go`.
- Если изменился mcpwin: пересобрать exe, обновить `bin/SHA256SUMS` и проверить, что шлюз отдаёт **обе** ссылки (страница `/` показывает обе SHA-256). Если изменился только шлюз, exe не пересобирать.
- В итоговом отчёте явно писать, что проверено для обычной и для скрытой версии.

## Сборка (воспроизводимая)

```
cd src      && CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags="-s -w" -o ../bin/mcpgw-linux-amd64 .
cd winagent && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags="-s -w" -o ../bin/mcpwin-windows-amd64.exe .
```

- Перед сборкой: `go vet ./... && go test ./...` в изменённом модуле.
- Версии: `const version` в `src/main.go` и `winagent/main.go`. Коммит называется `mcpgw vX.Y.Z + mcpwin A.B.C: ...`.
- `bin/SHA256SUMS` — формат `sha256sum` (два пробела), в README обновить «Expected SHA-256».
- Не коммитить локальные сборки (`src/mcpgw.exe`) и секреты (см. `.gitignore`).

## Выкатка

Прод-шлюз (адрес и доступ — в локальной памяти Claude, не в репозитории): скопировать бинарник → бэкап старого файла `*.bak-<версия>-<дата>` → `systemctl restart mcpgw` → проверка `/agent/ping`. Шлюз: `/usr/local/bin/mcpgw`; exe клиента: `/usr/local/share/mcpgw/mcpwin-windows-amd64.exe` (или `deploy/desk-enable.sh`). После выкатки обновить онлайн-ПК через `rd update`, если менялся mcpwin.

## Проверка удалённой помощи

`rd screenshot` должен возвращать картинку (блок `image` в ответе MCP, тест `TestToolContentImage`) — без неё `rd input` работает вслепую. Проверять на тестовом ПК оператора: скриншот → `rd input` с безобидным `move`.
