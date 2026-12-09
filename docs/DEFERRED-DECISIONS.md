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
