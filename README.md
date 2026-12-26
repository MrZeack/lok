# lok

CLI en Go para gestionar e inyectar secretos de forma segura en flujos con agentes de IA, soportando almacenes nativos del SO (macOS Keychain, Linux Secret Service, Windows Credential Manager) y archivos de configuración (`.env`, `.json`, `.yaml`/`.yml`, `.ini`/`.cfg`).

> **Solo para desarrollo.** `lok` está pensado para gestionar secretos en entornos de desarrollo local. No lo uses para secretos de staging ni de producción: para entornos desplegados usa un gestor de secretos dedicado con control de acceso, auditoría y rotación.

**Estado:** pre-1.0; la versión vigente está en [`VERSION`](VERSION) y los cambios en el [changelog](CHANGELOG.md).

## Seguridad por defecto

Cada garantía cuenta con pruebas automatizadas en el repositorio:

- **`get` nunca revela el secreto por defecto:** solo devuelve una vista parcial que expone como máximo una sexta parte del valor (p. ej. `sk****f2` desde 24 caracteres, `****89` de 12 a 23 — siempre al menos 2 caracteres finales — y `****` por debajo de 12) y sanea caracteres de control en los extremos.
- **Revelado solo en casos especiales con triple confirmación:** `lok get --reveal <KEY>` exige una terminal interactiva (TTY en `stdin` y `stderr`; rechaza pipes y procesos no interactivos), confirmación `1/2` (`[y/N]`), confirmación `2/2` escribiendo `<KEY> <CÓDIGO_ALEATORIO>` y aprobar un diálogo nativo del SO (botón por defecto *Cancel*, expira a los 60 s): `osascript` en macOS, `/usr/bin/zenity` con sesión gráfica en Linux y PowerShell de `System32` en Windows. Sin diálogo disponible (SSH, contenedores, CI) el revelado falla. No existe flag `--yes` ni `--force` para saltarlo; `LOK_NO_REVEAL=1` lo deshabilita para evitar usos accidentales (ver limitaciones).
- **Sin secretos en argumentos CLI:** `lok set <KEY>` rechaza valores pasados como argumento posicional (evita fugas en historial de shell y `ps`) y lee por prompt sin eco (TTY) o `stdin`.
- **Generación sin imprimir plaintext:** `lok gen <KEY>` genera valores con `crypto/rand`, los guarda directamente y solo muestra la vista enmascarada.
- **Redacción automática de salida:** `lok -- <cmd>` inyecta los secretos como variables de entorno y reemplaza en `stdout`/`stderr` el valor crudo (secretos ≥ 4 bytes) y, para secretos ≥ 6 bytes, sus formas URL-encoded, escapada en JSON y Base64, incluida la Base64 de un texto que lo contiene como `usuario:secreto` en Basic auth (pueden quedar hasta 2 caracteres codificados en cada borde), por `[REDACTED:<ENV_NAME>]`, mostrando solo el nombre de la llave.
- **Sin variables que controlen la ejecución:** `run` se niega a arrancar si algún secreto se inyectaría como una variable que cambia qué código ejecuta el hijo o en quién confía: cargadores y shell (`PATH`, `LD_*`, `DYLD_*`, `GCONV_PATH`, `BASH_ENV`), programas auxiliares (`PAGER`, `LESSOPEN`, `EDITOR`, `SSH_ASKPASS`), toolchains (`GOFLAGS`, `CC`, `MAKEFLAGS`, `RUSTC_WRAPPER`, `CGO_*`, `CARGO_*` salvo `*_TOKEN`, `GIT_*`, `NPM_CONFIG_*`), intérpretes (`NODE_OPTIONS`, `PYTHONPATH`, `PYTHONWARNINGS`, `JAVA_TOOL_OPTIONS`) y confianza de red (`HTTPS_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `PIP_*`, `DOCKER_HOST`, `KUBECONFIG`); lista completa en `internal/secret/secret.go` `IsDangerousEnvName`. Renombra esas llaves; la lista bloquea casos conocidos y no sustituye aprobar `lok.yaml`.
- **Listado sin exponer valores:** `lok list` muestra únicamente `KEY` (agregando `-> ENV` solo cuando difiere, p. ej. `db.password -> DB_PASSWORD`), `LENGTH` (longitud en caracteres) y `SOURCE`. En keyring del SO lee solo el índice de metadatos (`__lok_index__`) sin leer valores; `lok list --json` serializa `secret.Entry`, que no contiene campo de valor.
- **Escrituras atómicas:** las ediciones en archivos crean un temporal `0600` y reemplazan atómicamente con `rename`; el archivo resultante queda siempre en `0600` y se rechaza escribir a través de symlinks.

## Instalación

### Script con verificación SHA-256 (macOS / Linux)

```sh
curl -fsSL https://raw.githubusercontent.com/MrZeack/lok/main/scripts/install.sh | sh
```

Si `gh` está instalado, el script también verifica la atestación de procedencia (`gh attestation verify`); `LOK_REQUIRE_ATTESTATION=1` hace que falle si no puede verificarla. Variables opcionales: `LOK_VERSION=X.Y.Z`, `LOK_INSTALL_DIR=/usr/local/bin`.

### Go install

```sh
go install github.com/MrZeack/lok/cmd/lok@latest
```

### Desde el repositorio

Requisitos: Go (`go.mod`).

```sh
make install       # valida Go y descarga dependencias
make check
make install-bin   # instala el binario en ~/.local/bin (PREFIX=/ruta para cambiarlo)
```

## Uso rápido

```sh
# 1. Guardar un secreto en el keyring del SO (prompt sin eco o stdin)
lok set OPENAI_API_KEY
pbpaste | lok set STRIPE_SECRET_KEY

# 2. Generar un secreto aleatorio sin imprimirlo
lok gen JWT_SECRET --type urlsafe --length 48
lok gen -f .env SESSION_SECRET --type hex --length 64

# 3. Editar o leer secretos en archivos (.env, .json, .yaml, .ini)
lok set -f config.yaml db.password
lok get -f config.yaml db.password          # -> ****76 (enmascarado)

# 4. Listar llaves y orígenes (nunca valores)
lok list
lok list --json

# 5. Ejecutar cualquier comando inyectando secretos y redactando salida
lok -- node app.js
lok -f .env -f config.yaml -- sh -c 'curl -H "Authorization: Bearer $OPENAI_API_KEY" https://api.example.com'

# 6. Caso especial: revelar un secreto (solo humano en TTY + doble confirmación)
lok get --reveal OPENAI_API_KEY

# 7. Inicializar configuración de proyecto (nunca guarda valores)
lok init
```

> Nota de shell: escribe `lok -- sh -c 'echo "$API_KEY"'` con comillas simples si pasas variables en la línea de comando, para evitar que tu shell expanda `$API_KEY` antes de invocar `lok`.

## Comandos

| Comando | Descripción |
|---|---|
| `lok [flags] -- <cmd> [args...]` | Ejecuta `<cmd>` con secretos inyectados y redacción en `stdout`/`stderr` |
| `lok run [flags] -- <cmd> [args...]` | Forma explícita de ejecución |
| `lok set [flags] <KEY>` | Guarda un secreto desde TTY sin eco o `stdin` |
| `lok gen [flags] <KEY>` | Genera y guarda un secreto aleatorio (`urlsafe`, `hex`, `base64`, `alnum`, `ascii`, `uuid`) |
| `lok get [flags] <KEY>` | Muestra vista parcial enmascarada (`--reveal` solo TTY + doble confirmación) |
| `lok list [flags]` | Lista `KEY` (`key -> ENV` solo si difiere), `LENGTH` y `SOURCE` (`--json` disponible) |
| `lok rm [flags] <KEY>` | Elimina una llave del keyring o archivo |
| `lok init [--namespace <ns>]` | Crea y aprueba `lok.yaml` inicial en el directorio actual |
| `lok allow [--revoke] [ruta]` | Aprueba (exige TTY) o retira la aprobación del `lok.yaml` descubierto |
| `lok version` / `--version` | Muestra la versión leída de `VERSION` |

Flags comunes: `-n/--namespace`, `-f/--file` (repetible en `run`/`list`), `--format` (`env|json|yaml|ini`), `-c/--config`, `--no-config`, `--no-keyring`, `--keyring`.

## Configuración de proyecto (`lok.yaml`)

`lok` busca `lok.yaml` o `.lok.yaml` hacia arriba desde el directorio actual hasta la raíz del repositorio (directorio con `.git`) o `$HOME`, y rechaza un archivo descubierto que no sea del usuario actual o que el grupo u otros puedan escribir (en Windows, que su propietario no sea otro usuario y que su ACL no conceda escritura a nadie más que a ti, SYSTEM y Administradores). Un archivo descubierto solo se usa tras aprobarlo con `lok allow` en una terminal (muestra namespace, keyring y archivos que cargará); cualquier cambio de contenido exige aprobarlo de nuevo, porque tras `git clone` los archivos de un repositorio ajeno son tuyos y la verificación de propietario no los distingue. `lok init` aprueba el archivo que crea; `lok allow --revoke` retira la aprobación. Nunca almacena valores de secretos:

```yaml
namespace: my-project
keyring: true
files:
  - path: .env
    optional: true
  - path: config/app.yaml
    include:
      - db.*
      - auth.token
    exclude:
      - db.host
```

Precedencia en `run`: archivos de `lok.yaml` en orden → archivos `-f` en orden → keyring del SO (mayor precedencia). Las llaves anidadas (`db.password`, `[database] password`) se inyectan en `SNAKE_CASE` mayúsculas (`DB_PASSWORD`, `DATABASE_PASSWORD`). Consulta [la guía de configuración](docs/CONFIG.md) para ver todos los campos (`namespace`, `keyring`, `files`, `format`, `optional`, `include`, `exclude`), defaults, formatos y reglas de validación.

## Estructura

- `cmd/lok/` — punto de entrada del binario y pruebas end-to-end del binario compilado.
- `internal/secret/` — validación de llaves/namespaces, mapeo a variables de entorno, enmascarado y generador `crypto/rand`.
- `internal/store/` — interfaz común, resolución de precedencia, adaptadores de archivo (`filestore/`) y keyring nativo (`keyring/`).
- `internal/config/` — descubrimiento y parseo estricto de `lok.yaml`.
- `internal/reveal/` — guardia TTY y doble confirmación con reto aleatorio.
- `internal/runner/` — ejecución de procesos hijos, inyección de entorno y redactor en streaming.
- `internal/cli/` — comandos y enrutamiento CLI.
- `scripts/` — `bump.sh`, `install.sh` y `operations.test.sh`.

## Limitaciones conocidas

- **`run` entrega el plaintext al comando elegido:** quien decide el comando (una persona o un agente) puede escribir el secreto a disco, enviarlo por red o transformarlo (p. ej. `| rev`, hex) para que la redacción no lo intercepte. La redacción evita fugas accidentales en `stdout`/`stderr`; no es un límite frente a quien elige el comando.
- **`--reveal` y el keyring no aíslan por completo de un agente con tu mismo usuario:** el diálogo del SO impide automatizar el revelado desde la terminal, pero un proceso con permisos de Accesibilidad (macOS), su propio servidor X o módulos GTK (Linux) o automatización de UI (Windows) podría aprobarlo; `LOK_NO_REVEAL` lo controla el propio proceso; en macOS los items creados vía `/usr/bin/security` se leen sin prompt con `security find-generic-password -w` ([D-3](docs/DEFERRED-DECISIONS.md#d-3-presencia-del-usuario-a-nivel-de-so-para---reveal-y-acceso-al-keyring)). Ambos evitan exposiciones accidentales; para aislar de verdad, ejecuta el agente con otra cuenta de usuario o en un contenedor sin acceso a tu keyring.
- **Valores muy cortos (< 4 bytes):** no se redactan en `stdout`/`stderr` para evitar falsos positivos con flags como `DEBUG=1`.
- **Keyring en entornos Linux sin D-Bus:** entornos headless/contenedores sin Secret Service no pueden acceder al keyring del SO; usa `-f <archivo>` o `keyring: false` en `lok.yaml`.
- **Firma nativa macOS/Windows:** los artefactos de release incluyen `SHA256SUMS` y atestación de procedencia de GitHub Actions, pero aún no están firmados/notarizados con certificados Apple Developer ID ni Windows Authenticode ([D-1](docs/DEFERRED-DECISIONS.md#d-1-firma-y-notarización-nativa-de-binarios-macos-y-windows)).

## Documentación

- [Configuración (`lok.yaml`)](docs/CONFIG.md)
- [Arquitectura](docs/ARCHITECTURE.md)
- [Modelo de amenazas](docs/THREAT-MODEL.md)
- [Avance y decisiones](docs/PROGRESS.md)
- [Decisiones aplazadas](docs/DEFERRED-DECISIONS.md)
- [Changelog](CHANGELOG.md)
