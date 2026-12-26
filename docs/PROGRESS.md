# Avance · lok

**Propósito:** registra hitos completados, decisiones tomadas con fecha y motivo, riesgos vigentes y próximos pendientes del proyecto.

## Hitos

- [x] **2026-12-08 · Repositorio y módulo Go:** creado repositorio público `MrZeack/lok`, `go.mod`, `VERSION` (`0.1.0`), `version.go` embebido y `LICENSE` (MIT).
- [x] **2026-12-08 · Dominio de secretos:** validación de llaves y namespaces, mapeo `ToEnvName`, enmascarado tipo tarjeta de crédito y generador `crypto/rand` con pruebas TDD.
- [x] **2026-12-08 · Almacenamiento dual:** adaptadores lectura/escritura para `.env`, `.json`, `.yaml`/`.yml` e `.ini`/`.cfg`, `lok.yaml` y keyring nativo del SO con índice sin valores.
- [x] **2026-12-08 · Seguridad de ejecución y revelado:** guardia TTY + doble confirmación con reto aleatorio (`internal/reveal`) y ejecutor con redacción en streaming (`internal/runner`).
- [x] **2026-12-08 · CLI y pruebas de binario:** comandos `run`/`--`, `set`, `gen`, `get`, `list`, `rm`, `init`, `version` y pruebas end-to-end del binario compilado.
- [x] **2026-12-08 · Operación y release:** `Makefile`, `scripts/bump.sh`, `scripts/install.sh`, `scripts/operations.test.sh` y workflows CI/Release con Actions fijadas por SHA.
- [x] **2026-12-08 · Auditoría de seguridad y correcciones:** eliminado `--no-redact`, bloqueo de variables que controlan la ejecución, descubrimiento de `lok.yaml` acotado y con verificación de propietario, escrituras sin symlinks en `0600`, enmascarado ≤ 1/6, `.env` seguro al hacer `source`, verificación de atestación en `install.sh` y `govulncheck` en checks.
- [x] **2026-12-26 · Auditoría con security-audit-skill:** modelo de amenazas, aprobación explícita de `lok.yaml` (`lok allow`), denylist ampliada, `init` sin symlinks, lecturas acotadas, redacción JSON/Base64 embebida y origen entrecomillado en `--reveal`.
- [x] **2026-12-08 · Release `v0.2.0`:** CI verde en Linux/macOS/Windows, release publicada con 6 binarios, `SHA256SUMS` y atestación verificada con `install.sh` (`LOK_REQUIRE_ATTESTATION=1`).

## Decisiones tomadas

- **2026-12-08 · `get` siempre enmascarado y revelado con doble confirmación:** evita exposición accidental a agentes de IA y humanos; expone ≤ 1/6 del valor (`****` < 12, `****ab` de 12 a 23 con 2 caracteres finales, `sk****f2` desde 24) y el revelado requiere TTY real, dos confirmaciones y diálogo nativo.
- **2026-12-08 · Doble backend (archivos + keyring SO) en lectura y escritura:** cubre secretos gestionados por `lok` en el keyring del SO y proyectos existentes con `.env`, `.json`, `.yaml` o `.ini`.
- **2026-12-08 · `zalando/go-keyring` (`CGO_ENABLED=0`):** en macOS usa `/usr/bin/security -i` por stdin (sin exponer secretos en argv/`ps`) y permite cross-compilation pura en Go para macOS, Linux y Windows.
- **2026-12-08 · Índice `__lok_index__` con nombre y longitud en keyring + tabla compacta en `list`:** `lok list` muestra `KEY` (con `-> ENV` solo cuando difiere), `LENGTH` y `SOURCE` sin columnas redundantes (`ENV`/`BACKEND`) y sin leer valores de secretos del keyring.
- **2026-12-08 · Redacción solo con nombre de llave (`[REDACTED:<ENV_NAME>]`):** cumple el requisito de no mostrar valores en la salida al ejecutar comandos y ayuda a diagnosticar qué secreto intentó filtrarse.
- **2026-12-26 · `lok.yaml` descubierto requiere `lok allow` ligado a su SHA-256:** tras `git clone` los archivos ajenos son del usuario, así que la verificación de propietario no frena a un repositorio malicioso; la aprobación exige TTY para que un agente no confíe por sí mismo en contenido del repositorio.
- **2026-12-08 · Invocaciones solo con `-f` no exigen keyring sin `lok.yaml`/`-n`:** garantiza funcionamiento en contenedores Linux y CI sin demonio D-Bus.

## Riesgos y mitigaciones

- **Repositorio público:** revisión obligatoria de `git status` y `.gitignore` antes de cada commit/push para no versionar secretos ni archivos privados.
- **Exfiltración desde el comando ejecutado:** `run` entrega el plaintext a quien elige el comando; la redacción solo evita fugas accidentales (ver «Limitaciones conocidas» del `README.md`).
- **Archivos referenciados por un `lok.yaml` aprobado:** la aprobación cubre `lok.yaml`, no el contenido de los archivos que declara; un cambio en ellos dentro del repositorio queda limitado por `IsDangerousEnvName`.
- **Agente con la misma cuenta de usuario:** puede automatizar `--reveal` y leer el keyring directamente; pendiente en [D-3](DEFERRED-DECISIONS.md#d-3-presencia-del-usuario-a-nivel-de-so-para---reveal-y-acceso-al-keyring).

## Pendientes

- [ ] **(Prioridad media · usuario)** Decidir si se añade Homebrew tap (`MrZeack/homebrew-tap`) tras la primera release estable.
- [ ] **(Prioridad alta · ver [D-3](DEFERRED-DECISIONS.md#d-3-presencia-del-usuario-a-nivel-de-so-para---reveal-y-acceso-al-keyring))** Keyring ligado al binario firmado y presencia con Touch ID/Windows Hello (diálogo nativo ya implementado).
- [ ] **(Prioridad media · ver [D-1](DEFERRED-DECISIONS.md#d-1-firma-y-notarización-nativa-de-binarios-macos-y-windows))** Evaluar certificados de firma/notarización macOS y Windows antes de `v1.0.0`.
