# Indicadores de actividad

La base funcional y de reversión es la [entrega MOV aceptada en INT](INT-MOV.md), commit `c204f4b68e36f1c984e05fad4881363dddf3fa97`. Esta entrega mantiene los recorridos de UX04.1. La integración completa de herramientas avanzadas sigue en UX04.2.

| Operación | Señal y origen del estado |
| --- | --- |
| Biblioteca | Tarjetas provisionales durante la primera consulta. Las siguientes conservan las tarjetas existentes. |
| Carga | Aro al preparar, consultar bytes para reanudar y confirmar. La barra respeta el rango confirmado por el almacenamiento. La confirmación del proyecto y la solicitud de procesamiento pertenecen al mismo paso del servidor. |
| Procesamiento | El reloj corresponde a cola confirmada. Validación, transcripción y render usan el estado devuelto por el servidor. Se cuentan los clips publicados y se identifican individualmente los pendientes. |
| Edición | El guardado refleja la escritura de la revisión. La exportación y el cambio de formato muestran su propia actividad y los estados de la variante. |
| Reproductores | La espera y el desplazamiento se indican dentro del video afectado, a partir de los eventos del elemento multimedia. |
| Búsqueda, traducción y publicación | Los puntos identifican una solicitud autorizada o una operación confirmada por su registro. La preparación de una revisión de consentimiento usa un aro. |
| Pausas, audio y persona | Los mensajes indican la solicitud de análisis, preparación o render, y los estados confirmados de comparación o aprobación. |
| ZIP | El paquete indica la consulta de la selección. El mensaje final confirma que el navegador recibió la acción de iniciar la descarga. |

Los indicadores comparten estilos y conservan su texto con movimiento reducido. El progreso determinado usa un elemento `progress` en bytes. Los cambios de bytes quedan fuera de la región de anuncios. Las consultas fallidas conservan el estado conocido y la recuperación disponible. El estado por proyecto usa las solicitudes y cancelaciones existentes.

La comprobación local usa Chromium con respuestas sintéticas, eventos del reproductor y el fixture audiovisual existente. Comprueba bytes, confirmación, cola, recuperación de red, guardado, publicación progresiva, teclado y 390 px. La entrega en INT reutiliza el selector `focused_mov_upload` con el recibo MOV fijado a la base y exige una cuenta normal, un MOV breve, estados observados, reproducción y limpieza acotada. El recibo y las capturas de la candidata se publican en el artefacto de su propia corrida.

## Custodia del build

La corrida [46889822495](https://github.com/AldemaroCruz/ClipForge/actions/runs/46889822495) pasó frontend, las suites de backend, Gitleaks y Bandit. El archivo activo de Ubuntu devolvió 404 al descargar dependencias fijadas. Los cuatro archivos ausentes fueron `ca-certificates`, `libexpat1`, `libsasl2-2` y `libsasl2-modules-db`. El circuito de INT usa el [snapshot oficial de Ubuntu de 2026-12-01 a las 23:00 UTC](https://snapshot.ubuntu.com/ubuntu/20261201T230000Z/). Se descargaron los 40 paquetes de ambos locks desde el snapshot y todos coincidieron con sus SHA-256 versionados. La corrección se limita al origen de descarga de CI. La evidencia local de la interfaz y el recibo de validación de la primera corrida corresponden al commit `5ffa220d53b3a53216c09e87362ee160405c11a5`.

En la corrida [46891412747](https://github.com/AldemaroCruz/ClipForge/actions/runs/46891412747), la prueba de seguimiento buscó una casilla visible después de que la interfaz abrió la sección de la variante. La comprobación ahora espera esa navegación y verifica que la casilla del clip fuente conserva su selección aun dentro del panel oculto. Se comprueba también que sigue montado su reproductor. El ajuste corresponde al comprobador Chromium.
