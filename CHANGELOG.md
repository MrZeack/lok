# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-26

### Added

- Guía completa de referencia de `lok.yaml` en `docs/CONFIG.md` con todos los campos, defaults, formatos aceptados, validación y precedencia con flags CLI.
- `lok allow [--revoke] [ruta]` aprueba en una terminal el `lok.yaml` descubierto; `lok init` aprueba el archivo que crea.
- Modelo de amenazas en `docs/THREAT-MODEL.md`.
- `golangci-lint` fijado en `tools/lint.mod` y ejecutado por `make lint` y CI (incluye `gosec` y `errorlint`).

### Changed

- **Incompatible:** un `lok.yaml` descubierto solo se usa tras aprobarlo con `lok allow`, y cualquier edición exige aprobarlo de nuevo. Los proyectos existentes deben ejecutar `lok allow` una vez (o usar `-c`/`--no-config`).

### Security

- Toolchain fijado en `go1.27.5` para corregir `GO-2026-7038` en `encoding/json` (`govulncheck`).
- Un repositorio clonado ya no puede inyectar con su `lok.yaml` variables como `GOFLAGS=-toolexec` en comandos confiables: aprobación explícita y bloqueo de variables de toolchains, pagers, editores, proxies y CA (`GOFLAGS`, `CC`, `LESSOPEN`, `GCONV_PATH`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `CGO_*`, `CARGO_*`, `PIP_*`…).
- En Windows, un `lok.yaml` descubierto se rechaza si es de otro usuario o si su ACL concede escritura a otras cuentas (antes se aceptaba cualquiera).
- `lok init` ya no escribe a través de un symlink `lok.yaml`.
- Los archivos de secretos se leen solo si son regulares y de ≤ 1 MiB (una FIFO bloqueaba `list`/`run`).
- La redacción cubre también la forma escapada en JSON y la Base64 de textos que contienen el secreto (p. ej. Basic auth).
- El origen se muestra entre comillas en el prompt y el diálogo de `--reveal`, evitando que una ruta inyecte líneas o secuencias de terminal.

## [0.3.1] - 2026-12-08

Incluye los cambios de [0.3.0](#030---2026-12-08), cuya release no llegó a publicarse porque falló el workflow.

### Changed

- README y `lok help` indican que `lok` es solo para desarrollo local, no para secretos de staging ni producción.

### Fixed

- `make install-bin` ignora una variable `PREFIX` heredada del entorno; solo se cambia con `make install-bin PREFIX=...`.
- `scripts/operations.test.sh` antepone el directorio del binario `go` activo a `/usr/bin:/bin` al probar `make install-bin`, evitando que Ubuntu use un `/usr/bin/go` antiguo cuando `GOTOOLCHAIN=local`.

## [0.3.0] - 2026-12-08

### Changed

- `lok get` enmascara valores de 12 a 23 caracteres mostrando los últimos 2 caracteres (`****ab`) en lugar de 1 al inicio y 1 al final (`a****b`), manteniendo el límite de ≤ 1/6 expuesto y garantizando al menos 2 caracteres finales desde 12 caracteres (`sk****f2` desde 24).
- `lok list` muestra una tabla compacta con `KEY` (mostrando `key -> ENV` solo cuando difiere), `LENGTH` (en caracteres) y `SOURCE`, eliminando las columnas redundantes `ENV` y `BACKEND`. El índice del keyring (`__lok_index__`) guarda nombre y longitud (migrando índices heredados sin perder compatibilidad) y `list --json` incluye el campo `length` sin exponer valores.

### Fixed

- `make install-bin` instala en `~/.local/bin` (como `install.sh`) en vez de `$(go env GOPATH)/bin`, y avisa si el destino no está en el `PATH`.

## [0.2.0] - 2026-12-08

### Added

- `get --reveal` exige aprobar un diálogo nativo del SO tras las dos confirmaciones en terminal; falla si no hay sesión gráfica.

### Changed

- Documentado que el keyring de macOS y `LOK_NO_REVEAL` no aíslan de un proceso del mismo usuario, y que el diálogo de `--reveal` puede aprobarse con automatización de UI (D-3).

### Removed

- `run --no-redact`: permitía desactivar la redacción sin confirmación.

### Security

- `install.sh` verifica la atestación de procedencia con `gh` cuando está disponible (`LOK_REQUIRE_ATTESTATION=1` la exige).
- `make check` y CI ejecutan `govulncheck` (tool fijado en `go.mod`); toolchain fijado en `go1.27.2` (GO-2026-6604).
- Los valores escritos en `.env` se citan para que `. .env` en un shell POSIX los lea literalmente (antes un backtick o `$(…)` sin citar se ejecutaba).
- `get` enmascara con más fuerza: expone como máximo 1/6 del valor (antes hasta 8 caracteres, ~47% de un secreto de 17).
- `set`/`gen`/`rm -f` rechazan escribir a través de symlinks y dejan el archivo en `0600` en vez de conservar permisos más abiertos.
- El descubrimiento de `lok.yaml` se detiene en la raíz del repositorio o `$HOME` y rechaza archivos de otro usuario o escribibles por grupo/otros.
- `run` rechaza secretos que se inyectarían como variables que controlan la ejecución (`PATH`, `BASH_ENV`, `LD_*`, `DYLD_*`, `NODE_OPTIONS`, `GIT_*`…).

## [0.1.0] - 2026-12-08

### Added

- OS keyring store supporting macOS Keychain, Linux Secret Service, and Windows Credential Manager with namespaced key-name indexing (`list` never loads secret values).
- Config file stores with read/write support for `.env`, `.json`, `.yaml`/`.yml`, and `.ini`/`.cfg` files, nested dot-path key mapping (`db.password` -> `DB_PASSWORD`), comment preservation, and atomic `0600` writes.
- Project configuration discovery via `lok.yaml` / `.lok.yaml` with `include`/`exclude` filters and optional file sources.
- Credit-card style masked previews on `lok get` by default (never reveals plaintext without `--reveal`, an interactive TTY, and two independent confirmations including a random challenge code; `LOK_NO_REVEAL=1` hard kill-switch).
- Cryptographically secure secret generation (`lok gen`) via `crypto/rand` supporting `urlsafe`, `hex`, `base64`, `alnum`, `ascii`, and `uuid` without printing plaintext.
- Command wrapper (`lok -- <cmd>` and `lok run -- <cmd>`) that injects secrets as environment variables, preserves child exit codes, forwards signals, and redacts raw/base64/URL-encoded secret values in `stdout`/`stderr` as `[REDACTED:<KEY>]`.
- Cross-platform `CGO_ENABLED=0` build pipeline, GitHub Releases workflow with `SHA256SUMS` + build provenance attestations, and `scripts/install.sh` checksum-verified installer.
