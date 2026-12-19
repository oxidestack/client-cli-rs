# client-cli-rs

<!-- languages:begin -->
[English](README.md) · **Русский** · [中文](README.zh-CN.md) · [Español](README.es.md)
<!-- languages:end -->
<!-- translation of README.md: 4d699c63e473 -->

Порт на Rust консольных клиентов [Keycloak](https://www.keycloak.org) 26.5.3: `kcadm` (административный CLI) и `kcreg`
(CLI регистрации клиентов), перенесённых из
[`integration/client-cli`](https://github.com/keycloak/keycloak/tree/26.5.3/integration/client-cli) оригинала. Они
работают без JVM и ведут себя как оригиналы: те же команды, параметры, вывод, коды выхода и файл `kcadm.config`.

Репозиторий входит в [keycloak-rs](https://github.com/oxidestack/keycloak-rs), реализацию Keycloak на Rust, чей образ
поставляет эти утилиты вместо Java-версий.

**Состояние: kcadm и kcreg перенесены.** Библиотека содержит то, что общее у обеих утилит: файл
конфигурации (читается и записывается байт в байт так, как его пишут Java-утилиты), `--fields` и вывод в CSV/JSON,
операции с атрибутами `-s`/`-d`, а также перенесённые модульные тесты оригинала для них; HTTP-клиент (truststore,
`--insecure`, тексты ошибок оригинала) и аутентификация (вход по паролю, секрету клиента и подписанному JWT, обновление
токена), сверенные с файлами конфигурации и сообщениями kcadm эталона. `kcadm` разбирает командную строку так же, как
оригинал (все параметры, тексты `--help`, сообщения об ошибках и коды выхода), и выполняет все команды: `help`,
`config credentials` / `config truststore` и команды работы с ресурсами (`create`, `get`, `update`, `delete`,
`get-roles`, `add-roles`, `remove-roles`, `set-password`, `new-object`), чьи вывод, коды выхода и запросы сверены с kcadm
эталона на том же сервере. `kcreg` так же разбирает всю командную строку и выполняет `help`, команды `config`
(`credentials`, `truststore`, `initial-token`, `registration-token`), `attrs` и операции (`create`, `get`, `update`,
`delete`, `update-token`), чьи вывод, коды выхода и запросы сверены с эталонным kcreg на том же сервере.

## Состав

- `upstream/`: Keycloak на теге 26.5.3, подмодуль только для чтения (`git submodule update --init --depth 1`).
- `src/bin/kcadm.rs`, `src/bin/kcreg.rs`: два бинарных файла; `src/lib.rs`: общая библиотека.
- `tests/`: тесты. Собственные тесты оригинала для этих утилит запускаются на порте в CI по мере переноса, а число
  пройденных и упавших выводится в журнале задачи.

## Сборка и тесты

```sh
git clone --recursive https://github.com/oxidestack/client-cli-rs.git
cargo test
```

## Участие, безопасность, управление

[CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [GOVERNANCE.md](GOVERNANCE.md),
[MAINTAINERS.md](MAINTAINERS.md), [ROADMAP.md](ROADMAP.md), [ADOPTERS.md](ADOPTERS.md). Все участники следуют
[кодексу поведения](CODE_OF_CONDUCT.md).

## Где получить помощь

Спросите [DeepWiki](https://deepwiki.com/oxidestack/client-cli-rs) (ответы строятся по коду; при расхождении верна
документация) или начните [обсуждение на GitHub](https://github.com/oxidestack/client-cli-rs/discussions).

## Лицензия

Код: [Apache-2.0](LICENSE). Документация: [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/). Материалы,
взятые из Keycloak, сохраняют лицензию Apache-2.0 ([NOTICE](NOTICE)).
