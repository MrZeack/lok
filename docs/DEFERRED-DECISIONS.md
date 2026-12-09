# Decisiones aplazadas · lok

**Propósito:** registra decisiones pospuestas y reglas omitidas temporalmente junto con su solución provisional y disparador para retomarlas. Leer antes de cada release o al tocar código marcado con `DEFERRED(D-<n>)`.

## D-1. Firma y notarización nativa de binarios macOS y Windows

- **Estado:** abierta (2026-12-08).
- **Provisional:** `.github/workflows/release.yml` publica binarios estáticos con `SHA256SUMS` verificados y atestación de procedencia (`actions/attest-build-provenance`), omitiendo temporalmente la firma con certificados Apple Developer ID / Windows Authenticode (regla `REL-5`).
- **Motivo:** el proyecto aún no cuenta con certificados comerciales de firma macOS/Windows configurados como secretos de GitHub Actions.
- **Retomar cuando:** antes de publicar la versión estable `v1.0.0` o cuando el usuario provisione certificados de firma en GitHub Secrets.
- **Riesgo si se olvida:** Gatekeeper en macOS y SmartScreen en Windows pueden mostrar advertencias al descargar binarios desde navegador (no afecta a `go install` ni a `curl | sh` en macOS sin atributo de cuarentena).
- **Decide:** usuario.

## D-2. Linter estático `golangci-lint` en máquina local y CI

- **Estado:** abierta (2026-12-08).
- **Provisional:** `Makefile` (`lint`) y `.github/workflows/ci.yml` ejecutan `gofmt -l` y `go vet ./...`, y corren `golangci-lint run ./...` solo si el binario está presente localmente (`TEST-5` adaptado al entorno Go sin instalar herramientas globales sin autorización, `TOOL-1`).
- **Motivo:** `golangci-lint` no está instalado en la máquina local y `TOOL-1` prohíbe instalar herramientas globales sin permiso explícito.
- **Retomar cuando:** el usuario autorice instalar `golangci-lint` o se agregue `.golangci.yml` con versión fijada en CI en el siguiente ciclo menor (`v0.2.0`).
- **Riesgo si se olvida:** análisis estático menos estricto que una configuración completa de `golangci-lint` (aunque `go vet` y `gofmt` siguen activos en cada ejecución).
- **Decide:** usuario.

## D-3. Presencia del usuario a nivel de SO para `--reveal` y acceso al keyring

- **Estado:** abierta (2026-12-08).
- **Provisional:** `internal/reveal` exige TTY, doble confirmación y aprobar un diálogo nativo del SO (`dialog.go`), que un proceso del mismo usuario solo puede saltar con automatización de UI (Accesibilidad en macOS, servidor X propio o módulos GTK en Linux); en macOS `zalando/go-keyring` crea los items con `/usr/bin/security`, así que `security find-generic-password -w` los lee sin prompt. Documentado en «Limitaciones conocidas» del `README.md`.
- **Motivo:** exigir Touch ID/Windows Hello o items de Keychain ligados al binario requiere APIs nativas (CGO o binario firmado), incompatible con la compilación `CGO_ENABLED=0` actual y dependiente de los certificados de [D-1](#d-1-firma-y-notarización-nativa-de-binarios-macos-y-windows).
- **Retomar cuando:** al resolver D-1 o antes de `v1.0.0`, lo que ocurra primero.
- **Riesgo si se olvida:** un agente con la misma cuenta de usuario puede leer el keyring de macOS directamente y, con automatización de UI, aprobar `--reveal`.
- **Decide:** usuario.

## D-4. Verificar propietario y ACL de lok.yaml descubierto en Windows

- **Estado:** abierta (2026-12-08).
- **Provisional:** `internal/config/trust_windows.go` acepta cualquier `lok.yaml` descubierto; en Windows solo protege el límite de búsqueda (raíz del repositorio o `$HOME`).
- **Motivo:** leer el propietario y la DACL exige `golang.org/x/sys/windows` y pruebas en Windows que no hay en la máquina local.
- **Retomar cuando:** antes de `v0.2.0` o cuando CI de Windows esté activo en el remoto.
- **Riesgo si se olvida:** otro usuario local con permiso de escritura en un directorio ancestro puede plantar un `lok.yaml` que cargue sus archivos de secretos.
- **Decide:** agente.
