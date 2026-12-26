# Threat model: lok
<!-- threat-model-format: 1 -->

Borrador (2026-12-26) en el formato de [security-audit-skill](https://github.com/cloudflare/security-audit-skill); las entradas marcadas `(assumed)` esperan revisión del dueño.

## System
CLI en Go (`cmd/lok`) que guarda secretos en el keyring del SO o en archivos `.env`/`.json`/`.yaml`/`.ini`, los inyecta como variables de entorno en un comando hijo redactando su salida, y los muestra enmascarados.
Se ejecuta localmente con la cuenta del desarrollador, a menudo invocado por un agente de IA con esa misma cuenta; solo para desarrollo local, no para staging ni producción.
Se distribuye como binario estático por GitHub Releases (`scripts/install.sh`).
No se distribuyen: `*_test.go`, `scripts/operations.test.sh`, `scripts/bump.sh`, `docs/`.

## Principals
- P1 Repositorio no confiable: contenido de un repositorio clonado o de un PR (archivos propiedad del usuario tras `git clone`). Controls: `lok.yaml`/`.lok.yaml` descubiertos, archivos de secretos que declara, symlinks y nombres de archivo. Trusted for: nada.
- P2 Otro usuario local: cuenta distinta en la misma máquina. Controls: archivos en directorios compartidos o ancestros escribibles (`/tmp`). Trusted for: nada.
- P3 Agente de IA con la cuenta del usuario: elige argumentos de `lok`, el comando de `run` y lee su `stdout`/`stderr`. Trusted for: usar secretos a través de `run` sin ver sus valores; no para revelarlos.
- P4 Comando hijo de `run`: recibe los secretos en su entorno. Trusted for: todo lo que hace con ellos (lo elige P3 o el usuario).
- P5 Usuario humano en una TTY. Trusted for: todo, incluido `get --reveal`.

## Assets
- A1 Valores de secretos en keyring y archivos: su exposición en la salida o el transcript del agente.
- A2 Integridad de lo que ejecuta un comando confiable lanzado con `lok -- <cmd>`.
- A3 Archivos del usuario fuera del repositorio actual.
- A4 Integridad de los binarios publicados.

## Wanted
- W1 Un valor de secreto aparece en `stdout`/`stderr` de `lok` (errores, `list`, `get` sin `--reveal`, salida redactada de `run`) sin una transformación intencional del comando. Where: S1, S2, S4. Why: es lo que lok promete frente a P3.
- W2 Contenido de P1 cambia qué código ejecuta un comando confiable lanzado con `run`, o carga secretos de otro origen. Where: S2, S3. Why: abrir un repositorio no debe dar ejecución de código. (assumed)
- W3 P3 revela un valor sin aprobación humana sin depender de automatización de UI ni del keyring directo (D-3). Where: S4.
- W4 `lok` escribe secretos con permisos amplios, a través de symlinks o en archivos fuera de la ruta pedida. Where: S5.
- W5 Un binario publicado no corresponde al workflow de release del repositorio. Where: S6.

## Not wanted
- N1 Un comando de `run` que transforma, guarda o envía el secreto a propósito (`| rev`, hex, red). Reason: P4 es de confianza. Source: README «Limitaciones conocidas».
- N2 Lectura directa del keyring o aprobación del diálogo mediante automatización de UI por un proceso del mismo usuario. Reason: riesgo aceptado hasta D-3/D-1. Source: `docs/DEFERRED-DECISIONS.md` D-3.
- N3 Secretos de menos de 4 bytes sin redactar. Reason: falsos positivos. Source: README.

## Validation
- V1 Un hallazgo nombra el principal, el archivo o argumento que controla, la ruta en el código y el valor o efecto observado con secretos ficticios.
- V2 Reproducir con `go test ./...` o con el binario de `make build` en un directorio temporal con `keyring: false`/`--no-keyring`; nunca contra el keyring real.

## Surfaces
### S1 Comandos de la CLI
- paths: `cmd/lok/*.go`, `internal/cli/*.go`
- reached by: P3, P5
- input: argumentos, `stdin`, variables `LOK_*`
- invariants:
  - I1 `set` rechaza el valor como argumento posicional. Enforced: `internal/cli/commands.go` `cmdSet`.
  - I2 `get` sin `--reveal`, `set` y `gen` solo imprimen `secret.Mask`. Enforced: `internal/cli/commands.go` `cmdGet`, `cmdSet`, `cmdGen`; `internal/secret/secret.go` `Mask`.
  - I3 `list` y `list --json` serializan `secret.Entry`, que no tiene campo de valor. Enforced: `internal/secret/secret.go` `Entry`; `internal/store/keyring/keyring.go` `List`.
  - I4 Los errores se imprimen con `%v` y no incluyen valores. Enforced: `internal/cli/app.go` `errorf`.
- sinks: `stdout`/`stderr` leídos por el agente.

### S2 Ejecución con inyección (`run`)
- paths: `internal/runner/*.go`
- reached by: P1 (vía S3), P3
- input: comando, secretos resueltos, entorno base
- invariants:
  - I5 `run` rechaza inyectar nombres de `secret.IsDangerousEnvName` (cargadores, shells, pagers, editores, toolchains, intérpretes, proxies y CA). Enforced: `internal/runner/runner.go` `checkEnvNames`.
  - I6 `stdout` y `stderr` del hijo pasan por el redactor en streaming (valor crudo, URL-encoded, escapado en JSON y Base64, también dentro de un texto codificado más largo), incluidas coincidencias partidas entre escrituras. Enforced: `internal/runner/redactor.go` `Redactor.process`.
  - I7 No existe opción para desactivar la redacción. Enforced: `internal/cli/commands.go` `cmdRun`.
- sinks: `exec.CommandContext`, entorno del hijo.

### S3 Descubrimiento y carga de configuración
- paths: `internal/config/*.go`
- reached by: P1, P2
- input: `lok.yaml`, `.lok.yaml`, `lok.yml`, `.lok.yml` y las rutas de `files`
- invariants:
  - I8 La búsqueda se detiene en el directorio con `.git` o en `$HOME`. Enforced: `internal/config/config.go` `Discover`.
  - I9 Un archivo descubierto debe ser regular, del usuario actual, no escribible por grupo u otros y de ≤ 1 MiB, comprobado sobre el descriptor abierto; en Windows, propietario el usuario, SYSTEM o Administradores y ninguna entrada de la ACL que conceda escritura, `WRITE_DAC`, `WRITE_OWNER` o `DELETE` a otra cuenta. Enforced: `internal/config/config.go` `readConfigFile`; `internal/config/trust_unix.go` y `trust_windows.go` `checkTrusted`.
  - I10 Campos desconocidos y namespaces inválidos se rechazan. Enforced: `internal/config/config.go` `load`.
  - I19 Un archivo descubierto solo se usa si su ruta y el SHA-256 de los bytes parseados están aprobados; aprobar exige TTY. Enforced: `internal/cli/app.go` `loadConfig`; `internal/cli/commands.go` `cmdAllow`; `internal/config/allow.go` `AllowList`.
- sinks: rutas de archivos de secretos, namespace del keyring.

### S4 Revelado
- paths: `internal/reveal/*.go`
- reached by: P3, P5
- input: respuestas en la TTY, entorno
- invariants:
  - I11 Revelar exige TTY en `stdin` y `stderr`, `y`, el reto aleatorio `<KEY> <CÓDIGO>` y el diálogo del SO; sin diálogo falla cerrado. Enforced: `internal/reveal/reveal.go` `Confirm`.
  - I21 Llave y origen se muestran entrecomillados (`%q`) en el prompt y el diálogo. Enforced: `internal/reveal/reveal.go` `Confirm`; `internal/reveal/dialog.go` `dialogMessage`.
  - I12 El diálogo se ejecuta por ruta absoluta con entorno en lista blanca y el texto como argumento, nunca interpolado en código; el botón por defecto es Cancel. Enforced: `internal/reveal/dialog.go` `dialogFor`, `runDialog`.
- sinks: `stdout` con el valor en claro.

### S5 Almacenes
- paths: `internal/store/**`, `internal/secret/*.go`
- reached by: P1 (archivos leídos), P3, P5
- input: contenido de archivos de secretos, llaves, valores
- invariants:
  - I20 Los archivos de secretos se leen solo si son regulares y de ≤ 1 MiB. Enforced: `internal/store/filestore/filestore.go` `readSecretFile`.
  - I13 Las escrituras son atómicas, con permisos `0600`, y rechazan symlinks y archivos no regulares. Enforced: `internal/store/filestore/filestore.go` `writeFileAtomic`.
  - I22 `lok init` nunca escribe a través de un symlink. Enforced: `internal/cli/commands.go` `cmdInit`, `writeNewConfig`.
  - I14 Las llaves se validan contra `^[A-Za-z0-9._/-]+$` sin segmentos `.`/`..`. Enforced: `internal/secret/secret.go` `ValidateKey`.
  - I15 Los valores `.env` se escriben para que dotenv y `sh` los lean literalmente. Enforced: `internal/store/filestore/env.go` `formatEnvValue`.
- sinks: keyring del SO, archivos en disco.

### S6 Build y release
- paths: `.github/workflows/*.yml`, `scripts/install.sh`, `Makefile`, `go.mod`, `go.sum`
- reached by: colaboradores con permiso de push, PRs (solo CI)
- input: tags `v*.*.*`, código de PRs
- invariants:
  - I16 Las actions están fijadas por SHA y los workflows tienen `contents: read` salvo el job `publish`. Enforced: `.github/workflows/release.yml`, `.github/workflows/ci.yml`.
  - I17 El tag debe coincidir con `VERSION` y estar en `main`; los artefactos llevan `SHA256SUMS` y atestación de procedencia. Enforced: `.github/workflows/release.yml` `validate`, `publish`.
  - I18 `install.sh` verifica SHA-256 y, con `gh`, la atestación; `LOK_REQUIRE_ATTESTATION=1` la exige. Enforced: `scripts/install.sh`.

## Global invariants
- G1 Ningún valor de secreto se acepta por argumentos ni se imprime en claro fuera de `get --reveal`. Enforced: `internal/cli/commands.go`, `internal/secret/secret.go` `Secret.String`.
- G2 Los binarios se compilan con `CGO_ENABLED=0 -trimpath`. Enforced: `Makefile` `build`, `.github/workflows/release.yml`.
