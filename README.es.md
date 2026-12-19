# client-cli-rs

<!-- languages:begin -->
[English](README.md) · [Русский](README.ru.md) · [中文](README.zh-CN.md) · **Español**
<!-- languages:end -->
<!-- translation of README.md: 4d699c63e473 -->

Un port en Rust de los clientes de línea de comandos de [Keycloak](https://www.keycloak.org) 26.5.3, `kcadm` (la CLI de
administración) y `kcreg` (la CLI de registro de clientes), portados desde
[`integration/client-cli`](https://github.com/keycloak/keycloak/tree/26.5.3/integration/client-cli) del upstream. Se
ejecutan sin JVM y se comportan como los originales: los mismos comandos, opciones, salida, códigos de salida y archivo
`kcadm.config`.

Forma parte de [keycloak-rs](https://github.com/oxidestack/keycloak-rs), la reimplementación de Keycloak en Rust, cuya
imagen incluye estas herramientas en lugar de las de Java.

**Estado: kcadm y kcreg portados.** La biblioteca contiene la parte que comparten ambas
herramientas: el fichero de configuración (leído y escrito byte a byte como lo escriben las herramientas Java),
`--fields` y la salida CSV/JSON, y las operaciones de atributos `-s`/`-d`, con los tests unitarios del upstream para
ellas portados; el cliente HTTP (truststore, `--insecure`, los textos de error del upstream) y la autenticación (inicio
de sesión con contraseña, secreto de cliente y JWT firmado, renovación del token), contrastados con los ficheros de
configuración y los mensajes del kcadm de referencia. `kcadm` analiza toda su línea de comandos como el original (cada
opción, texto de `--help`, mensaje de error y código de salida) y ejecuta todos sus comandos: `help`,
`config credentials` / `config truststore` y los comandos de recursos (`create`, `get`, `update`, `delete`,
`get-roles`, `add-roles`, `remove-roles`, `set-password`, `new-object`), cuya salida, códigos de salida y peticiones se
contrastan con los del kcadm de referencia contra el mismo servidor. `kcreg` analiza toda su línea de órdenes del mismo modo y ejecuta `help`, las órdenes
`config` (`credentials`, `truststore`, `initial-token`, `registration-token`), `attrs` y las operaciones (`create`,
`get`, `update`, `delete`, `update-token`), cuya salida, códigos de salida y peticiones se contrastan con los del kcreg
de referencia contra el mismo servidor.

## Estructura

- `upstream/`: Keycloak en la etiqueta 26.5.3, un submódulo de solo lectura (`git submodule update --init --depth 1`).
- `src/bin/kcadm.rs`, `src/bin/kcreg.rs`: los dos binarios; `src/lib.rs`: la biblioteca compartida.
- `tests/`: las pruebas. Las pruebas del upstream para estas herramientas se ejecutan contra el port en el CI a medida
  que se porta, con sus totales de aprobadas y fallidas en el registro del job.

## Compilar y probar

```sh
git clone --recursive https://github.com/oxidestack/client-cli-rs.git
cargo test
```

## Contribuir, seguridad, gobernanza

[CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [GOVERNANCE.md](GOVERNANCE.md),
[MAINTAINERS.md](MAINTAINERS.md), [ROADMAP.md](ROADMAP.md), [ADOPTERS.md](ADOPTERS.md). Todas las personas
participantes siguen el [código de conducta](CODE_OF_CONDUCT.md).

## Obtener ayuda

Pregunte a [DeepWiki](https://deepwiki.com/oxidestack/client-cli-rs) (respuestas a partir del código; si discrepan,
prevalece la documentación) o abra una [discusión en GitHub](https://github.com/oxidestack/client-cli-rs/discussions).

## Licencia

Código: [Apache-2.0](LICENSE). Documentación: [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/). El material
tomado de Keycloak conserva su licencia Apache-2.0 ([NOTICE](NOTICE)).
