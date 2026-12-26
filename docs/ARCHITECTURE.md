# Arquitectura · lok

**Propósito:** describe las capas, decisiones de seguridad, orígenes de secretos y pipeline de compilación/release de `lok`. Leer al modificar backends, política de redacción/revelado o estructura de paquetes.

## Capas por dominio

- **`cmd/lok`**: composición mínima (`cli.NewDefaultApp()`) y pruebas de ejecución del binario compilado.
- **`internal/secret`**: dominio puro sin I/O de disco ni keyring (`ValidateKey`, `ValidateNamespace`, `ToEnvName`, `Mask`, `Generate`, `Entry` sin valor y `Secret` cuyo `String()`/`GoString()` siempre enmascara).
- **`internal/store`**: contrato `Store` y resolución por precedencia (`ResolveAll`, `ListAll`).
  - `internal/store/keyring`: adaptador sobre `zalando/go-keyring` (puro Go, `CGO_ENABLED=0`: macOS `/usr/bin/security -i` por stdin, Linux Secret Service vía D-Bus, Windows Credential Manager). Mantiene un índice por namespace (`lok:<namespace>`, cuenta `__lok_index__`) con nombres de llaves y longitudes para que `List()` nunca lea valores.
  - `internal/store/filestore`: adaptadores para `.env`, `.json`, `.yaml`/`.yml` (AST `yaml.Node` preservando comentarios) e `.ini`/`.cfg` (secciones y comentarios preservados), con escrituras atómicas (`CreateTemp` + `Chmod 0600` + `Sync` + `Rename`; rechaza symlinks y archivos no regulares).
- **`internal/config`**: descubrimiento hacia arriba de `lok.yaml`/`.lok.yaml` acotado a la raíz del repositorio o `$HOME`, verificación de propietario y permisos sobre el descriptor abierto (`LoadDiscovered`, límite 1 MiB), decodificación estricta (`KnownFields(true)`) y resolución de rutas relativas.
- **`internal/reveal`**: guardia contra revelados accidentales (kill-switch `LOK_NO_REVEAL`, exigencia de TTY real en `stdin` y `stderr`, confirmación `1/2` `[y/N]` y confirmación `2/2` con reto aleatorio `crypto/rand` + nombre de llave y aprobación final en un diálogo nativo del SO lanzado desde ruta absoluta con entorno mínimo y el texto pasado por argv/env, nunca interpolado); no garantiza distinguir a un humano de un proceso del mismo usuario con automatización de UI ([D-3](DEFERRED-DECISIONS.md#d-3-presencia-del-usuario-a-nivel-de-so-para---reveal-y-acceso-al-keyring)).
- **`internal/runner`**: mezcla de entorno (`MergeEnv`), ejecución de subproceso con reenvío de `SIGINT`/`SIGTERM`, preservación de código de salida y `Redactor` en streaming (ventaneo sin latencia en texto normal, longest-match-first, manejo de cortes entre chunks y variantes Base64/URL-encoded).
- **`internal/cli`**: enrutador de subcomandos y atajo `lok [flags] -- <cmd>`, con todas las dependencias inyectables para pruebas deterministas.

## Precedencia y selección de fuentes

- Operaciones de escritura/borrado (`set`, `gen`, `rm`): si se pasa `-f`, operan únicamente sobre ese archivo; en caso contrario, sobre el keyring del namespace activo (`-n` > `lok.yaml` > `default`).
- Operaciones de lectura múltiple (`run`, `list`):
  1. Archivos declarados en `lok.yaml` (si no se sustituyen con `-f`, salvo cuando también se especifica `-c`).
  2. Archivos pasados con `-f` en orden de aparición.
  3. Keyring del SO (mayor precedencia), habilitado por defecto salvo `--no-keyring`, `keyring: false` en `lok.yaml`, o invocación exclusivamente con `-f` sin `lok.yaml`/`-n`/`--keyring` (permite operar en contenedores Linux sin D-Bus).

## Calidad estática

- `make lint` y CI (en los tres sistemas) ejecutan `gofmt`, `go vet` y `golangci-lint` con la configuración de `.golangci.yml` (linters `standard` más `gosec`, `errorlint`, `bodyclose`, `misspell` y `unconvert`; `gosec` no se aplica a los tests).
- `golangci-lint` está fijado como `tool` en `tools/lint.mod`, separado de `go.mod` para no mezclar sus dependencias con las del binario; se ejecuta con `go tool -modfile=tools/lint.mod golangci-lint` sin instalación global.
- Toda excepción de `gosec` en código de producción va en la línea afectada como `//nolint:gosec // <motivo>`.

## Versionado y distribución

- Fuente única de versión: archivo `VERSION` en la raíz, embebido vía `//go:embed VERSION` en `version.go` (`REL-1`).
- Bump reproducible con `make bump TYPE=patch|minor|major` o `VERSION=X.Y.Z` mediante `scripts/bump.sh` (`REL-2`).
- Compilación estática `CGO_ENABLED=0` para `darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, `windows/amd64` y `windows/arm64`.
- Release disparado por tag `v*.*.*` en `.github/workflows/release.yml` con validación de `VERSION` y `main`, verificación del binario extraído, `SHA256SUMS` y atestación `actions/attest-build-provenance` (`REL-4`, `REL-5`).
