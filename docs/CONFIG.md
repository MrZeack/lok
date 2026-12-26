# Configuración · `lok.yaml`

**Propósito:** referencia completa de nombres, campos, defaults, validación y precedencia del archivo de configuración de proyecto; leer al crear o ajustar `lok.yaml`.

## Archivos aceptados y descubrimiento

- Nombres reconocidos, en orden de prioridad si coexisten en el mismo directorio: `lok.yaml`, `.lok.yaml`, `lok.yml`, `.lok.yml`.
- Al ejecutarse sin `-c`/`--config` ni `--no-config`, `lok` sube desde el directorio actual hasta encontrar uno de esos archivos y se detiene al llegar a la raíz del repositorio (directorio con `.git`) o a `$HOME` (inclusive).
- **Comprobaciones de seguridad en archivos autodescubiertos:** debe ser un archivo regular (no directorio ni FIFO/dispositivo), pesar como máximo `1 MiB` y pertenecer al usuario actual sin que otros puedan escribirlo: en Unix, no escribible por grupo ni por otros (`chmod go-w`); en Windows, propietario tú, SYSTEM o Administradores, y una ACL que no conceda escritura, cambio de permisos, cambio de propietario ni borrado a otras cuentas (`icacls <archivo> /reset` restablece la heredada).
- **Aprobación explícita:** un archivo autodescubierto solo se usa si su ruta absoluta y su SHA-256 están en `<directorio de configuración del usuario>/lok/allowed.json` (`0600`). `lok allow` lo aprueba tras mostrar namespace, keyring y archivos, y exige TTY; `lok allow --revoke` retira la aprobación; `lok init` aprueba el archivo que crea. Editar el archivo invalida la aprobación.
- **Validación estricta:** cualquier campo desconocido en el YAML hace fallar la carga. Un archivo vacío es válido y toma todos los defaults.
- **Sin secretos:** nunca guardes valores de secretos en `lok.yaml` (solo nombres de namespace, rutas y filtros de llaves); es seguro versionarlo en Git. Crea uno inicial con `lok init`.

## Referencia completa de campos

| Campo | Tipo | Default | Descripción y valores válidos |
|---|---|---|---|
| `namespace` | `string` | `"default"` | Namespace en el keyring del SO. Debe iniciar con `[A-Za-z0-9]`, máximo 64 caracteres de `[A-Za-z0-9._-]` y sin `..`. Sobrescrito por `-n`/`--namespace`. |
| `keyring` | `bool` | `true` | Habilita o deshabilita el keyring del SO como fuente. Sobrescrito por `--no-keyring`, `--keyring` o `-n`. |
| `files` | `list` | `[]` | Lista ordenada de archivos de secretos (entradas posteriores sobrescriben a anteriores si colisionan en variable de entorno). Cada elemento acepta un **string corto** (p. ej. `- .env`) o un **objeto**: |
| `files[].path` | `string` | *(obligatorio)* | Ruta al archivo. Si es relativa, se resuelve respecto al directorio que contiene `lok.yaml`; si es absoluta, se usa tal cual. |
| `files[].format` | `string` | *(auto)* | Formato explícito: `env`, `json`, `yaml` (`yml`) o `ini` (`cfg`). Si se omite, se detecta por nombre (`.env`, `.env.*`, `*.env`, `*.json`, `*.yaml`, `*.yml`, `*.ini`, `*.cfg`). |
| `files[].optional` | `bool` | `false` | Si es `true`, que el archivo no exista no hace fallar `run` ni `list`. |
| `files[].include` | `[]string` | *(todas)* | Lista blanca de llaves exactas o patrones (`prefijo.*` coincide recursivamente con llaves anidadas; también soporta globs de `path.Match`, p. ej. `*.token`). |
| `files[].exclude` | `[]string` | *(ninguna)* | Lista negra de llaves exactas o patrones, evaluada después de `include`. |

## Precedencia e interacción con flags CLI

- `-c`/`--config <ruta>` carga un archivo explícito (omite la aprobación y la verificación de propietario/permisos de autodescubrimiento); `--no-config` ignora cualquier archivo descubierto y usa los defaults (`namespace: default`, `keyring: true`).
- **`run` y `list`:**
  - Sin `-f`: carga `files` de `lok.yaml` en orden y luego el keyring del SO (si `keyring` está activo). El keyring tiene mayor precedencia.
  - Con `-f` y sin `-c`: los archivos `-f` reemplazan `files` de `lok.yaml`, conservando el `namespace` y `keyring` de `lok.yaml` (si existe) salvo `--no-keyring`/`--keyring`/`-n`.
  - Con `-c` y `-f` juntos: carga `files` del archivo indicado con `-c`, luego los `-f` en orden y al final el keyring (si está activo).
- **`get`:** sin `-f`, busca de mayor a menor precedencia (keyring primero, luego `files` de `lok.yaml` en orden inverso). Con `-f`, lee únicamente ese archivo.
- **`set`, `gen` y `rm`:** sin `-f`, operan sobre el keyring usando `namespace` de `lok.yaml` (o `-n` si se indica). Con `-f`, operan únicamente sobre ese archivo.
- **Mapeo a variables de entorno y bloqueo de ejecución:** las llaves con puntos o secciones INI (`db.password`, `[database] password`) se inyectan en `SNAKE_CASE` mayúsculas (`DB_PASSWORD`, `DATABASE_PASSWORD`). `run` rechaza arrancar si alguna llave mapea a variables que alteran la ejecución o en quién confía el hijo (`PATH`, `LD_*`, `GOFLAGS`, `CC`, `PAGER`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `GIT_*`, etc.; lista completa en `internal/secret/secret.go` `IsDangerousEnvName`).

## Ejemplo completo

```yaml
namespace: my-project
keyring: true
files:
  # Forma corta equivalente a: { path: .env, optional: false }
  - .env
  - path: config/secrets.local
    format: env
    optional: true
  - path: config/app.yaml
    include:
      - db.*
      - auth.token
    exclude:
      - db.host
```
