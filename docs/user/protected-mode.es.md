# Guía de usuario del Modo Protegido

El **Modo Protegido** es la capa de seguridad en tiempo de ejecución de Edda para terminales críticas —como sesiones de producción, despliegues, túneles a bases de datos o consolas de infraestructura—. Protege frente a entradas destructivas accidentales sin reiniciar la shell, alterar variables de entorno ni añadir latencia al tecleo normal.

---

## 1. Separación estricta: Perfiles vs. Grupos vs. Modo Protegido

Edda mantiene estos tres conceptos completamente independientes:

| Concepto | Propósito | ¿Cambia al alternar Modo Protegido? |
|---|---|---|
| **Perfil** (`[profiles.<id>]`) | Define shell, argumentos, directorio, hook inicial, variables de entorno y secretos del llavero (`edda.profile.{id}`). | **Nunca** |
| **Grupo de pestañas** | Organiza pestañas visualmente (`name`, `color`, `collapsed`) y puede definir protección predeterminada (`default_protected = true`). | **Nunca** |
| **Modo Protegido** | Capa de seguridad en sesión resuelta por pestaña (`ProtectionOverride`: `Inherit`, `Protected`, `Unprotected`) y heredada por todos sus paneles divididos. | Solo estado en sesión |

**Consecuencias prácticas:**
- Una pestaña **sin perfil** puede estar protegida.
- Un **mismo perfil** (p. ej., `ops`) puede usarse simultáneamente en una pestaña protegida y en otra no protegida.
- Un **grupo** puede mezclar pestañas protegidas y no protegidas.
- Activar o desactivar el Modo Protegido **nunca** reinicia la shell, modifica variables de entorno, carga o descarga secretos ni interrumpe procesos en curso.

### Conectar Claude Code

Instala primero el adaptador opcional con `cargo install --locked --path adapters/claude-code` desde el repositorio de Edda. El ejecutable debe quedar junto a Edda o en su PATH.

1. En **Ajustes → Plugins**, instala el hook de Claude Code. Si ya tenías una versión anterior, pulsa **Reparar hook**. Edda guarda una copia del archivo antes de modificarlo.
2. En **Acceso de Claude Code**, pulsa **Permitir acceso**. Este permiso se configura por separado del modo protegido.
3. En el perfil, escribe `claude` o `claude --resume` como comando de inicio y abre una pestaña nueva. También puedes usar la ruta absoluta al ejecutable o `~/.local/bin/claude`. En macOS, `⌘ + Ñ` escribe `~`.

Edda ejecuta Claude directamente y la pestaña termina cuando Claude se cierra. Los scripts de shell y los comandos compuestos no reciben el token.

Si escribes `claude` en una shell normal, puedes usarlo con o sin Modo Protegido. El hook global se abstiene y Claude conserva sus propios permisos. **El inicio manual no conecta el adaptador de Edda ni activa su revisión de herramientas.** Si una sesión del adaptador pierde el token o la conexión, el hook sigue bloqueando las llamadas.

Puedes consultar la configuración con `edda adapters list`. El estado `configured` indica que la entrada coincide con la versión instalada. El escudo de la pestaña muestra la cobertura de la sesión.

---

## 2. Indicador visual y migración de la etiqueta `PROD`

### Indicador de escudo (pestañas y grupos plegados)

Las pestañas protegidas muestran un icono **escudo de trazo fino de 14 px** a la **izquierda del título de la pestaña** usando el color semántico de peligro del tema activo, sin fondo tipo pastilla, sin puntos extra, sin texto `PROD` y sin teñir el fondo de la terminal.

Cuando un **grupo está plegado**, su chip distingue la cobertura de protección:
- **Grupo totalmente protegido**: escudo en color de peligro (`Modo protegido activo — todas las {total} pestañas protegidas`).
- **Grupo parcialmente protegido**: escudo en color de advertencia junto al contador `{protected}/{total}` (`Modo protegido parcialmente activo — {protected}/{total} pestañas protegidas`).

El tooltip detalla el origen exacto de la protección:
- `Modo protegido activo — pestaña`
- `Modo protegido activo — heredado del grupo '{name}'`
- `Modo protegido activo — regla de workspace`
- `Modo protegido activo — perfil migrado`

### Retirada de `PROD` y migración de `production = true`

El prefijo `PROD · ` en títulos/paleta y la casilla **Producción** en **Ajustes → Perfiles** se han sustituido por el Modo Protegido:

- Los archivos `config.toml` existentes con `production = true` en `[profiles.<id>]` siguen cargando sin errores.
- Al cargar, Edda realiza una **migración única e idempotente**: añade cada perfil con `production = true` a `[security].auto_protect_profile_ids` y lo registra en `[security].migrated_production_profiles` para que las nuevas pestañas de ese perfil inicien protegidas (origen `MigratedProfile`).
- Si más adelante desactivas la autoprotección de ese perfil en **Ajustes → Seguridad**, tu preferencia se respeta en futuros arranques incluso si `production = true` permanece en `config.toml`.

---

## 3. Cómo activarlo y garantías de cero degradación silenciosa

### Formas de controlar el Modo Protegido

- **Menú contextual de pestaña**: clic derecho para **Activar modo protegido**, **Desactivar modo protegido**, **Desproteger solo esta pestaña** (dentro de un grupo protegido) o **Heredar del grupo**.
- **Menú contextual de grupo**: clic derecho en la cabecera del grupo para **Proteger pestañas del grupo por defecto**, **Proteger todas las pestañas del grupo** o **Desproteger grupo y pestañas heredadas**.
- **Paleta de comandos** (`Ctrl+Shift+P` / `Cmd+Shift+P`): acciones rápidas de protección.
- **Workspaces (`config.toml`)**: añade `protected = true` en cualquier entrada `[[workspaces.<name>.tabs]]` (origen `WorkspaceRule`).
- **Pasarela `tmux -CC`**: si se inicia desde un panel protegido, crea un grupo con `default_protected = true` y pestañas protegidas automáticamente.

### Cero degradaciones silenciosas

Ninguna reorganización visual reduce en silencio la protección:

| Operación | Comportamiento de protección |
|---|---|
| **Dividir panel (split)** | El nuevo panel hereda al instante la `EffectiveProtection` de la pestaña. |
| **Separar panel a nueva pestaña/ventana** | La nueva pestaña materializa `ProtectionOverride::Protected` salvo que entre en un grupo protegido. |
| **Sacar pestaña de grupo protegido / Desagrupar** | Las pestañas protegidas materializan automáticamente `ProtectionOverride::Protected` (`TabOverride`). |
| **Desactivar `default_protected` en un grupo** | Las pestañas heredadas materializan `ProtectionOverride::Protected`, salvo al usar la acción explícita **Desproteger grupo y pestañas heredadas**. |
| **Cerrar y reabrir pestaña (`Ctrl+Shift+U`)** | Si estaba protegida al cerrarse, reabre con protección activa. |
| **Guardar/restaurar sesión y reconexión al daemon** | Los metadatos de protección se conservan entre reinicios y reconexiones (`protection_metadata`). |

---

## 4. Protecciones nativas

1. **Tecleo interactivo**: las pulsaciones normales van directas al PTY con **cero** confirmaciones y **cero** IPC hacia plugins.
2. **Confirmación de pegado multilínea o con caracteres de control**:
   - En pestañas protegidas, pegar texto con saltos de línea (`\n` / `\r`) o secuencias de control peligrosas (`ESC`, ASCII `< 0x20` salvo `\t`, `DEL`) abre el **modal de confirmación de pegado**.
   - Muestra una vista previa limitada y saneada (`<ESC>`, `<0x..>`, máx. 12 líneas / 1024 caracteres) y respeta `BRACKETED_PASTE`.
   - **Snippets e historial**: si un snippet o comando del historial tiene ejecución automática (`\r`), ese `\r` solo se envía tras confirmar el modal y se descarta si cancelas.
3. **Exclusión en envíos colectivos (Broadcast)**:
   - Las terminales protegidas quedan **excluidas por defecto** de envíos colectivos.
   - Si optas explícitamente por incluirlas, se muestran los destinos exactos y se revalida el `ProtectionTargetDigest` antes de escribir.
4. **Agentes IA, MCP, Control API y plugins**:
   - Las lecturas (`Describe`, `List`, `Read`, `Status`, `Wait`, lectura MCP con redacción de Secret Shield) están separadas de las escrituras.
   - Las escrituras programáticas (`Send`, `SpawnTab{cmd}`, `SpawnSplit{cmd}`, `ProposeSend`, botones rápidos de Mission Control y `terminal.send` de plugins) pasan por el `PolicyEngine` central (`Confirm` / `Deny` / `Allow`).
   - Los clientes `Control` / `MCP` reciben errores estructurados (`RequiresConfirmation` o `ProtectedDenied`) sin ejecutar comandos en silencio.
5. **Confirmación unificada de cierre**:
   - Cerrar una terminal protegida con procesos activos muestra un único diálogo con los procesos detectados y el origen de protección.

---

## 5. Referencia de `Ajustes → Seguridad`

Abre **Ajustes (`Ctrl+,` / `Cmd+,`) → Seguridad** (o edita `[security]` en `config.toml`):

```toml
[security]
confirm_protected_multiline_paste = true
confirm_all_multiline_paste = false
confirm_close_protected_running = true
exclude_protected_from_broadcast = true
require_broadcast_reconfirm = true
external_write_policy = "confirm"   # "confirm" | "deny" | "allow"
gate_spawn_cmd_on_protected = true
reduced_motion = "auto"             # "auto" | "reduced" | "full"
```

En **Políticas adicionales instaladas**, puedes revisar los hooks de política registrados por plugins autorizados (como `aws-shield`), habilitar o deshabilitar cada hook y elegir su modo de aplicación:
- **`Mandatory` (Obligatoria)**: puede devolver `Allow`, `Confirm` o `Deny`. Cualquier timeout (`1500 ms`), caída o respuesta malformada **falla en modo cerrado** (nunca `Allow`).
- **`Advisory` (Informativa)**: genera avisos o confirmaciones de ayuda. Cualquier `Deny` emitido por un plugin `Advisory` se limita a `Confirm`, y los fallos/timeouts registran una advertencia sin bloquear el flujo del host.

La precedencia es estrictamente determinista: **`DENY > CONFIRM > ALLOW`**. Ningún plugin puede anular un `Deny` del host o del usuario.

---

## 6. Integración con shells y matriz honesta de capacidades

Cuando está activa la integración opcional (`[terminal].shell_integration = true`), Edda usa telemetría `OSC 133` y `OSC 7` sin simular seguridad interceptando la tecla `Enter`:

| Shell / Entorno | Prompt e inicio (`OSC 133`) | Marcador Pre-Exec | Texto final del comando | Bloqueo pre-ejecución (`before_command`) | CWD preciso (`OSC 7`) |
|---|---|---|---|---|---|
| **Zsh** | Sí | Sí | Parcial (editor/hook) | Solo asistido por hook (no universal) | Sí |
| **Bash** | Sí | Sí (`DEBUG`/`PS0`) | Parcial (`$BASH_COMMAND`) | Limitado (frágil en tuberías/subshells) | Sí |
| **Fish** | Sí | Sí (`fish_preexec`) | Sí | Sin abortado nativo desde `fish_preexec` | Sí |
| **PowerShell (`pwsh`)** | Sí | Sí | Parcial (PSReadLine) | Solo mediante hook explícito de PSReadLine | Sí |
| **`cmd.exe`** | No | No | No | No | No |
| **SSH (remoto)** | Solo si el remoto emite `OSC 133` | Solo si el remoto lo emite | No | **No** | Solo si el remoto emite `OSC 7` |
| **WSL** | Refleja la shell Linux interna | Refleja la shell interna | Refleja la shell interna | Igual que la shell Linux interna | Sí |
| **`tmux` / `tmux -CC`** | Depende de passthrough | Depende de passthrough | No | **No** | Depende de passthrough |

Si una regla `Mandatory` en `before_command` corre en un entorno sin bloqueo pre-ejecución fiable (`cmd.exe`, `ssh`, `tmux` o integración desactivada), Edda **nunca** degrada en silencio a `Allow`: pasa a `Confirm` e informa de la limitación de la shell.

---

## 7. Solución de problemas y preguntas frecuentes

- **¿Por qué un pegado de una sola línea no pidió confirmación?**\
  El texto limpio de una sola línea sin `\n`, `\r`, `\x1b` ni caracteres de control se pega directamente para no entorpecer el flujo normal.
- **¿Cómo desactivo las animaciones del icono de escudo?**\
  Configura `[security].reduced_motion = "reduced"` en `config.toml` (o exporta `EDDA_REDUCED_MOTION=1`).
- **¿Puede un plugin impedir que active el Modo Protegido?**\
  No. En el hook `before_protection_change`, los plugins solo pueden inspeccionar o pedir confirmación al *debilitar* la protección (`true -> false`); nunca pueden bloquear su activación (`false -> true`).
