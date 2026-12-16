# Verificación posterior a la auditoría de Edda

El [informe original](performance-and-bugs.md) describe la revisión `396744f`. Estas comprobaciones corresponden al árbol de trabajo del 17 de diciembre de 2026. Cubren las suites y los escenarios indicados. Queda pendiente reproducir parte del catálogo en sus plataformas nativas.

## Correcciones revisadas en esta pasada

| Auditoría | Cambio | Cómo comprobarlo |
| --- | --- | --- |
| AUD-001 | El daemon comunica la posición final del historial. El lector conserva el estado del terminal y aplica los bytes pendientes. | Las pruebas de reconexión comprueban solapamiento, escritura posterior y una primera trama que incluye salida nueva. En Linux, el cliente siguió conectado durante una ráfaga de 100 000 líneas ANSI. |
| AUD-002, AUD-064 | Secret Shield trata las cadenas JSON, las comillas escapadas y los valores multilínea. Un marcador parcial dentro del valor ya no impide ocultarlo. | Ejecutar las pruebas de `llm::tests`, incluida la segunda pasada sobre valores ya ocultos. |
| AUD-003 | Se retiraron las excepciones de lint en código y manifiestos. Los parámetros relacionados se agrupan en tipos y se compila el código específico de cada plataforma donde se usa. | Clippy con advertencias como errores en Linux y compilación cruzada de Edda para Windows GNU. |
| AUD-004, AUD-027 | Los perfiles con secretos se preparan en segundo plano. Los resultados se limitan a la operación solicitada y se descartan si cambia la configuración del perfil durante la lectura. | Con D-Bus inaccesible, `--profile demo` informó del error y abrió una terminal de respaldo. |
| AUD-018, AUD-019 | El arranque abre una ventana por registro y consume cada registro por separado. | Prueba de persistencia de ventanas hermanas y arranque aislado con dos registros y dos paneles conectados al daemon. |
| AUD-026 | La reconexión conserva el ID de perfil de la shell viva aunque se haya eliminado de la configuración. | Revisar el aviso al recuperar el panel y el filtro por identidad de perfil en los envíos múltiples. |
| AUD-034 | Se reduce el trabajo al codificar caracteres individuales y se reserva espacio para CSI u. | Pruebas de teclado y `target/release/edda bench`. Tres ejecuciones consecutivas dieron 136,7, 94,0 y 82,5 ns por tecla. |

## Reproducción

Ejecutar desde la raíz con las dependencias disponibles, el objetivo de Windows GNU instalado y acceso a sockets locales para D-Bus y las PTY.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --all-targets --target x86_64-pc-windows-gnu -- -D warnings
cargo test --locked -- --test-threads=1
cargo test --locked -- --ignored --test-threads=1
cargo clippy --locked -p gpui-pre-linux --all-targets -- -D warnings
cargo test --locked -p gpui-pre-linux
cargo clippy --locked --manifest-path plugins/edda-arcade/Cargo.toml --all-targets -- -D warnings
cargo test --locked --manifest-path plugins/edda-arcade/Cargo.toml
cargo build --release --locked
target/release/edda bench
```

Pasaron 349 pruebas ordinarias de Edda, 3 de carga y rendimiento, 47 del backend Linux con las funciones activadas por Edda y 11 de Arcade.

## Límites

- Hace falta un daemon actualizado para recuperar por posición. Si la desconexión supera la capacidad del historial circular, el lector avisa de los bytes perdidos. Con un daemon antiguo se conserva el historial local y se omite la reproducción ambigua.
- La compilación cruzada comprueba los tipos y los lints. Quedan pendientes las pruebas nativas en Windows y macOS y una prueba con un llavero real desbloqueado.
- Linux mantiene Wayland como backend gráfico. X11 sigue desactivado según la decisión de AUD-030.
