# Carga de MP4 y MOV en INT

El commit `c204f4b68e36f1c984e05fad4881363dddf3fa97` se desplegó y pasó la aceptación en INT. Los jobs `frontend`, `api` y `deploy` finalizaron correctamente. El portal sirvió las revisiones `clipforge-int-beta-00093-dwp` y `clipforge-int-beta-api-00094-5zc`. Se verificaron el reintento de confirmación, la reproducción real de MP4 y MOV y la eliminación lógica de los tres proyectos sintéticos con desactivación de su cuenta. [Corrida MOV](https://github.com/AldemaroCruz/ClipForge/actions/runs/46799164707) · [Recibo MOV](https://github.com/AldemaroCruz/ClipForge/actions/runs/46799164707/artifacts/15574361263)

En UX04.1 el selector ofrecía únicamente MP4. Al entregar a Chromium un
`voz.MOV` con MIME `video/quicktime`, la validación del formulario mostraba
«Selecciona un archivo MP4» y se detenía antes de `POST /beta/uploads`.
Al pasar los mismos bytes a `ffprobe`, el guardado se habría detenido en el
worker porque la validación excluía la marca QuickTime `qt  `.

El portal admite MP4 y MOV con una pista de video H.264 y una de audio AAC
con voz. El selector reconoce las extensiones sin distinguir mayúsculas y el
MIME del navegador puede venir vacío. El servidor fija el tipo de la sesión
privada de Cloud Storage y valida sus metadatos al confirmar. El worker
inspecciona el contenedor y las pistas reales con `ffprobe`. HEVC (H.265),
ProRes y audio distinto de AAC quedan fuera del alcance.

Después de elegir un archivo, el formulario muestra el nombre y comunica
cuándo puede empezar la carga. Los límites de duración y resolución se
verifican en el worker. La lectura de metadatos tiene un límite de 30 s y
el formulario permite cargar sin esperar a que el navegador lea el original.
Los mensajes distinguen selección, transferencia, confirmación y
procesamiento. Al reintentar con el mismo archivo se conserva la reserva.
Si ya se guardaron los bytes, se reintenta la confirmación. El enlace al
proyecto pendiente permite retomarlo o eliminarlo desde el proyecto. Una
reserva incompleta deja de ocupar cupo al vencer su plazo de 24 horas.

Se conserva el original fijado a una generación de Cloud Storage. El editor
usa el mismo original con solicitudes por rango. La comprobación con Chromium
verifica reproducción, salto y SHA-256 del archivo servido. La implementación
reutiliza los mismos temporales y los límites vigentes de 2 GiB, 20–1.200 s
y 1.920 px por lado. La disponibilidad de previsualización se comprobó con
Chromium.

La aceptación protegida usa dos contenedores con el mismo video y audio de
QA, verifica un reintento de confirmación con un fallo transitorio simulado
y comprueba el rechazo de un MOV corrupto por el worker. Usa el procesamiento
habitual sin llamar a OpenAI. La limpieza elimina lógicamente sólo los
proyectos sintéticos y desactiva su cuenta. UX04.1
`85b4bb248f9cfd4672dc328733dce050ad624ff1` es la base de reversión.
[Recibo de UX04.1](https://github.com/AldemaroCruz/ClipForge/actions/runs/46783917078/artifacts/15560003038)

Bandit detectó que la revisión de `app/media.py` apuntaba al hash anterior.
Los informes nativos de UX04.1 y de la primera candidata contienen los
mismos hallazgos, con las mismas líneas y el mismo contexto. Se actualizaron
los dos hashes de fuente que vinculan los hallazgos B404 y B603 a ese archivo.
El binario verificado, sus argumentos, los protocolos y el límite de
tiempo conservan su revisión previa. [Informe del bloqueo](https://github.com/AldemaroCruz/ClipForge/actions/runs/46797606380/artifacts/15565835219)

El recibo de esta entrega es la base inmediata de [Indicadores de actividad](UX-actividad.md). La aceptación histórica conserva su SHA, sus archivos y sus tres proyectos de prueba. La candidata posterior usa un único MOV breve en el portal y publica sus propios recibos.
