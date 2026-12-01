# ClipForge INT · guía para el focus group

Ingresá al [portal de ClipForge INT](https://clipforge-int-beta-816643438938.us-central1.run.app) con tu cuenta habitual. Usá un video que puedas compartir con este grupo.

1. Subí el video y abrí el trabajo en **Mis trabajos** cuando termine de procesar.
2. Revisá los clips automáticos. En **Editar subtítulos**, corregí una palabra y comprobá la vista previa. Podés elegir el color con el selector o escribir el HEX exacto.
3. Abrí **Mis logos**. Cargá un PNG estático de hasta 5 MiB y 2048 píxeles por lado. El PNG puede tener transparencia.
4. En **Logo del clip**, activá el logo y elegí el archivo. Ajustá esquina, tamaño, opacidad y margen sobre el encuadre final. La selección inicial coloca el logo arriba a la derecha.
5. Pulsá **Guardar como estilo** junto a los controles de apariencia. Escribí el nombre y guardá el estilo de subtítulos y el logo juntos. Podés aplicar esa plantilla a otro clip desde **Estilos guardados**.
6. Abrí **Elegir fragmento del original**. Ajustá inicio y final, entrá en **Editar y subtitular** y revisá **Formato y encuadre**. Guardá el borrador y exportá.
7. Descargá el MP4 de la variante terminada. Los enlaces SRT y VTT guardan el texto y los tiempos. Para obtener un ZIP, marcá las tarjetas de los clips automáticos, recortes manuales o exportaciones de borradores que quieras incluir. El ZIP reúne los archivos disponibles de las variantes que seleccionaste.
8. Cerrá sesión, volvé a entrar y recuperá el trabajo. Para probar **Eliminar proyecto**, usá un proyecto de prueba. Al confirmarlo desaparece de **Mis trabajos**.

Reemplazar un logo crea una revisión para futuras selecciones. Los borradores, clips y plantillas que ya referencian la revisión anterior conservan su apariencia. Retirarlo quita el logo de la biblioteca y de las plantillas que se apliquen en adelante. Los usos previos y los MP4 ya exportados conservan la revisión guardada.

Enviá tus comentarios por el canal escrito acordado. Incluí el paso, el resultado y una captura si ayuda a identificar el problema.

## Buscar momentos por tema

Disponible en INT en el commit `9e49209aad98f74428b50276836719fd5bd76310`. Cada búsqueda reutiliza la transcripción guardada. Podés pedir hasta cinco propuestas de 20 a 60 segundos. El sistema devuelve las coincidencias que encuentra.

1. Abrí un proyecto completado con transcripción y desplegá **Buscar momentos por tema**. Probá una idea reconocible del video. «Cómo reparar un freno» y «Ejemplos concretos para principiantes» son ejemplos generales.
2. Si querés, agregá instrucciones como «evitá la introducción». Indicá el máximo de propuestas y abrí **Revisar texto y destino**. Revisá la transcripción y los datos que se enviarán a OpenAI. Autorizá el envío y generá las propuestas.
3. Compará **Por qué coincide según la IA** con la evidencia de la transcripción. Usá **Reproducir intervalo** para ver ese momento en el original. El panel conserva el historial y permite recuperar búsquedas anteriores. Si el tema no tiene coincidencias suficientes, probá otro enfoque.
4. Abrí una propuesta como borrador. Ajustá el recorte, el texto, el estilo, el logo y el encuadre. Exportá y marcá esa versión para el ZIP desde su tarjeta.

La prueba con voz sintética cubrió todo el video de 20 minutos, incluida una propuesta entre 19:02 y 19:41. Las capturas muestran temas presentes, un tema ausente y el recorrido hasta el ZIP. [Búsquedas y capturas](https://github.com/AldemaroCruz/ClipForge/actions/runs/46116426162/artifacts/15252033378) · [Capturas y recibos del MP4 y el ZIP](https://github.com/AldemaroCruz/ClipForge/actions/runs/46120063759/artifacts/15253603462)

## Crear clip desde la transcripción

Disponible en INT en el commit `e7145844fd9db57df9a5ad20593c8df2da00080f`. Los proyectos nuevos preparan las marcas durante el procesamiento del video.

1. Abrí un proyecto completado y desplegá **Crear clip desde la transcripción**. Reproducí un pasaje desde su tiempo en la lista.
2. Seleccioná texto consecutivo con el mouse o marcá inicio y final con los controles de selección. Los controles también funcionan con teclado y en una pantalla estrecha. Revisá el inicio, el final y la duración visible. Los recortes pueden durar de 1 a 60 segundos.
3. En proyectos anteriores, podés usar los tiempos por segmento mientras pedís **Preparar marcas por palabra**. Si el transcriptor produce una versión diferente, podés abrir la alineación adicional. La transcripción original sigue disponible. En segmentos con marcas incompletas, la selección usa los límites de la frase.
4. Reproducí la selección y escuchá los bordes. El transcriptor estima los tiempos. Usá **Crear clip con esta selección** y ajustá los bordes con **Revisar inicio** y **Revisar final** en el editor.
5. Corregí los subtítulos, aplicá un estilo o logo y guardá el borrador. Exportá y descargá MP4, SRT y VTT desde su tarjeta. También podés incluir esa versión en el ZIP junto con otros clips.

La prueba en INT llevó un pasaje del minuto 18 de una lectura humana de 20 minutos hasta un MP4 con subtítulos y logo y un ZIP con los archivos exactos. Los recibos incluyen fragmentos del audio original y del MP4 para revisar los bordes. [Lectura de LibriVox](https://librivox.org/el-ingenioso-hidalgo-by-miguel-de-cervantes-saavedra/) · [Capturas, recibos y audio](https://github.com/AldemaroCruz/ClipForge/actions/runs/46153668496/artifacts/15267434009)

## Preparar textos para publicar

Disponible en INT desde el commit `352e0f7f8fdbe6622dd5d798c7c735f43cea6274` para clips automáticos, recortes manuales y exportaciones editoriales o creadas desde la transcripción.

1. En la tarjeta de un clip o exportación terminada, abrí **Preparar textos para publicar**. Escribí un título, una descripción o hashtags. Podés cambiar el idioma de los textos.
2. Si querés sugerencias, elegí el idioma y revisá el texto que se enviará al proveedor. Autorizá el envío, pedí las sugerencias y revisá que se ajusten al audio o a los subtítulos de esa variante. Elegí el título que quieras conservar y editá los campos.
3. Pulsá **Guardar para el paquete**. Podés copiar cada campo y descargar `publicacion.txt` con el título, la descripción y los hashtags de la revisión guardada.
4. Seleccioná el clip y sus textos en el ZIP. La carpeta de esa variante reúne el archivo de publicación en UTF-8 y los archivos multimedia disponibles. Una exportación con cambios de apariencia puede recuperar los textos cuando el contenido coincide.

En la prueba desde una cuenta normal, OpenAI sugirió «Agua de lluvia para el huerto» y «Cómo ajustar el freno de una bicicleta» para dos intervalos del mismo video. La edición manual persistió tras una respuesta tardía y al volver a iniciar sesión. El ZIP reunió cinco variantes y cuatro archivos `publicacion.txt`. Los MP4, SRT y VTT coincidieron byte por byte con sus descargas individuales. [Capturas y comprobaciones](https://github.com/AldemaroCruz/ClipForge/actions/runs/46159322368/artifacts/15270171551)

## Resaltar palabra actual

Disponible en INT desde el commit `51da59c5992a88be5114fb69171dedaf9da24eb9`.

En **Subtítulos**, activá **Resaltar palabra actual** y elegí el color base y el activo con el selector o el código HEX. Reproducí el recorte o mové el cabezal para comprobar el efecto. En una pausa del habla, el texto vuelve al color base.

Pulsá **Guardar como estilo** para conservar ambos colores y la opción de resaltado en tu biblioteca. Podés aplicar la plantilla a otro borrador. Los trabajos y estilos existentes empiezan con el resaltado apagado.

Si una frase editada ya no coincide con las marcas, se mantiene estática y el editor muestra un aviso. Para un trabajo anterior sin marcas, usá **Preparar marcas por palabra** cuando esté disponible. El texto corregido se conserva.

Exportá con **Incrustar subtítulos** habilitado para ver el efecto en el MP4. Los archivos SRT y VTT conservan su texto y sus tiempos. Podés seleccionar esta variante exacta en el ZIP y reutilizar los textos de publicación si el contenido sigue siendo el mismo.

La aceptación comprobó el primer y el último término, las repeticiones, las pausas y la posición del texto en el editor y el MP4. Podés abrir las capturas y comparar las exportaciones con y sin resaltado. Los WAV conservan el audio para revisar la sincronía de oído. [Evidencia de E01](https://github.com/AldemaroCruz/ClipForge/actions/runs/46167894270/artifacts/15273392326)

## Traducir subtítulos

Disponible en INT para cuentas normales desde `a0d5a7c83f7c93f9c71136e054c7dde73c5b05ca`. La aceptación comprobó ambos idiomas en escritorio y en una pantalla estrecha, con correcciones guardadas y un ZIP que incluye las variantes originales y traducidas. [Capturas y exportaciones de INT](https://github.com/AldemaroCruz/ClipForge/actions/runs/46180247040/artifacts/15277508441)

1. En el editor o en una tarjeta terminada, abrí **Traducir subtítulos**. Elegí la revisión fuente guardada y confirmá el idioma de sus subtítulos. Podés traducir de español a inglés o de inglés a español en recortes de 1 a 60 segundos.
2. Abrí **Revisar texto y destino** para ver las frases que se enviarían. Si hay cambios sin guardar, el panel indica cuál es la revisión fuente. Autorizá el envío y pedí la traducción. El panel muestra si está en cola, en procesamiento o lista para revisar. Cada intento nuevo usa una reserva del cupo compartido, que se reinicia a medianoche UTC.
3. Revisá nombres, cifras, negaciones y legibilidad. Corregí los campos y pulsá **Guardar como variante**. El original y la variante quedan disponibles en sus tarjetas o en el selector de borradores.
4. La variante conserva el audio y los tiempos de la revisión fuente. El editor identifica los dos idiomas y mantiene estáticos los subtítulos traducidos. Podés usar los controles de estilo, el logo y el encuadre. Usá el enlace al original para volver a su borrador o a su tarjeta de exportación. Si el borrador original cambió después, el editor abre su revisión actual y te avisa. La traducción conserva la referencia y el texto de la revisión que se envió.
5. Exportá el MP4, SRT y VTT. Los archivos de la variante llevan el código del idioma. Seleccioná el original y la variante para incluirlos en el ZIP mixto. En **Preparar textos para publicar** podés reutilizar de forma explícita los textos de publicación del original en su idioma, o solicitar otros desde ese panel por separado.

## Revisar pausas

Disponible en INT para cuentas normales desde `33f565b9c7d345a46f92a447f70a5bc106fea177`. Tres creadores completaron el recorrido. En escritorio se comprobó un clip que pasó de 24,0 a 21,1 s al aprobar dos pausas. En pantalla estrecha se comprobó una variante con subtítulos traducidos estáticos. [Capturas y exportaciones del portal](https://github.com/AldemaroCruz/ClipForge/actions/runs/46195314006/artifacts/15284470857)

1. En el editor o en la tarjeta de un clip continuo, abrí **Revisar pausas**, elegí su revisión guardada y pulsá **Analizar pausas**. Se admiten recortes de 1 a 60 segundos y el análisis acústico usa la transcripción y las marcas por palabra disponibles.
2. Usá **Escuchar con contexto** y marcá exclusivamente las pausas que quieras quitar. El panel muestra los intervalos y las duraciones del original y del resultado. Podés conservar pausas expresivas, respiraciones y sonido ambiente según lo que oigas.
3. Pulsá **Preparar vista previa** y escuchá los empalmes en el MP4 generado. **Guardar y exportar variante** conserva ese mismo MP4. Desde la tarjeta de la variante podés reabrir su revisión de pausas y volver al material original.
4. Descargá el MP4, SRT y VTT o agregá la variante al ZIP mixto. El ZIP conserva los tramos de origen y sus tiempos de salida. En **Preparar textos para publicar**, podés elegir los textos ya guardados del original si siguen describiendo el resultado.

El resaltado E01 se mantiene donde las marcas remapeadas siguen siendo válidas. El resultado puede mostrar texto estático donde falten marcas verificables. Las traducciones permanecen estáticas y se conservan las pausas que atraviesan sus subtítulos. Revisar pausas funciona sin consumo de IA.

Las muestras WAV del original y del resultado permiten revisar los dos empalmes en los segundos 2,2 y 3,8 del resultado. La comparación técnica comprobó la sincronía. La escucha humana sigue pendiente. [Muestras de E03](https://github.com/AldemaroCruz/ClipForge/actions/runs/46195314006/artifacts/15284470857)

## Mejorar audio

Disponible para cuentas normales de INT en `a38a5a36969dd4fc187a3582a8049b1fbc338194`. Se comprobó en escritorio y pantalla estrecha con nivelación, reducción suave y ambas opciones, incluida una variante con dos empalmes. [Capturas y muestras del portal](https://github.com/AldemaroCruz/ClipForge/actions/runs/46203995220/artifacts/15287279340)

1. Abrí **Mis trabajos** y elegí una exportación terminada de 1 a 60 segundos. Podés usar una variante de **Revisar pausas**. En la tarjeta, abrí **Mejorar audio**.
2. Marcá **Nivelar volumen**, **Reducir ruido suavemente** o ambas. Pulsá **Preparar comparación**. Si dejás ambas apagadas, se usa la fuente tal como está.
3. Usá **Escuchar original** y **Escuchar resultado**. Ambos botones usan el mismo cabezal. Probá una sílaba suave, una respiración y un tramo con fondo. Para evaluar el ruido, ajustá el volumen de escucha para que la voz se oiga a un nivel similar.
4. Si querés conservar el resultado, pulsá **Guardar y exportar variante**. Descargá el MP4 desde su tarjeta o incluí esa variante en el ZIP. Desde **Preparar textos para publicar**, podés reutilizar los textos de la fuente si todavía la describen.
5. En **Reabrir ajustes de audio**, recuperá las opciones guardadas o volvé a la fuente. Cada conjunto de opciones se aplica sobre la misma fuente conservada.

Enviá los comentarios por escrito por el canal acordado con la variante, el segundo aproximado y las opciones utilizadas.

«E04 técnicamente comprobado; evaluación perceptiva pendiente». Los pares WAV permiten comparar los originales y resultados. Para evaluar la reducción de ruido, el archivo que termina en `nivel-comparable.wav` iguala el nivel de escucha de la muestra. [Muestras de INT](https://github.com/AldemaroCruz/ClipForge/actions/runs/46203995220/artifacts/15287279340)

## Cambiar formato

C05 está disponible en INT. La ventana de reutilización del worker quedó en 12 s tras comprobar tres cuentas normales. [Ejemplos, capturas y ZIP de INT](https://github.com/AldemaroCruz/ClipForge/actions/runs/46215010900/artifacts/15292022594)

1. En **Mis trabajos**, abrí la tarjeta de una exportación terminada y pulsá **Cambiar formato**. Se abre un borrador independiente que conserva el recorte y los subtítulos de esa exportación. También podés elegir el formato al preparar un borrador nuevo desde **Editar y subtitular**.
2. En **Formato y encuadre**, elegí **Vertical 9:16** (1080 × 1920 px), **Cuadrado 1:1** (1080 × 1080 px) u **Horizontal 16:9** (1920 × 1080 px). La resolución indica el tamaño del lienzo de salida. Si el original es pequeño, ampliar el lienzo conserva el detalle disponible en la fuente.
3. Con **Recortar para llenar**, ajustá **Posición horizontal**, **Posición vertical** y **Zoom**. Con **Encajar completo**, elegí **Negro sólido** o **Desenfocado** en **Fondo al encajar** para las áreas que queden alrededor de la imagen.
4. Pulsá **Ver encuadre en un fotograma**. Revisá dónde quedan las caras y los bordes del cuadro. En **Vista previa del subtítulo** podés comprobar el texto y el estilo en el lienzo, y el logo si está activado. Después pulsá **Guardar borrador**. Volvé a seleccionarlo en **Borrador guardado** para comprobar que recupera el formato y el encuadre. Cuando esté listo, pulsá **Aprobar y exportar**.
5. Descargá el MP4 desde la nueva tarjeta. La exportación anterior sigue disponible. Marcá los formatos y las revisiones que quieras descargar en el ZIP. En **Preparar textos para publicar**, podés reutilizar los textos de la revisión fuente si siguen describiendo el clip.

Al cambiar el formato de una exportación existente se conserva su contenido temporal. Si la fuente tiene pausas recortadas, quedan los mismos empalmes. Si ya aprobaste una mejora de audio, la variante la conserva. También conserva el resaltado por palabra cuando la fuente lo tiene y el texto fijo de las variantes traducidas.

Para comentar el encuadre, indicá por escrito qué proporción y modo usaste, el segundo del clip y si ya se veía así en la vista previa.

Las escuchas de D00/D02, E01, E03 y E04 siguen abiertas. Si encontrás una diferencia al comparar la fuente y el resultado, anotá el tramo y qué escuchaste en cada uno. [D00/D02](https://github.com/AldemaroCruz/ClipForge/actions/runs/46153668496/artifacts/15267434009) · [E01](https://github.com/AldemaroCruz/ClipForge/actions/runs/46167894270/artifacts/15273392326) · [E03](https://github.com/AldemaroCruz/ClipForge/actions/runs/46195314006/artifacts/15284470857) · [E04](https://github.com/AldemaroCruz/ClipForge/actions/runs/46203995220/artifacts/15287279340)

## Usar clips mientras se prepara el proyecto

Este recorrido está disponible en INT desde la entrega CF-032.

1. Subí un video en **Mis trabajos** y abrí su detalle. El estado indica cuántos clips están disponibles y cuántos quedan pendientes.
2. En una tarjeta que muestre **Clip disponible**, podés reproducir o descargar el MP4, corregir subtítulos o guardar un borrador. Las tarjetas nuevas aparecen mientras seguís trabajando.
3. Marcá los clips que quieras incluir en el ZIP. La descarga conserva las revisiones elegidas y los textos de publicación que marques. Si usás **Aplicar a todos** durante el procesamiento, confirmá la cantidad de clips disponibles que indica la interfaz.
4. Si al finalizar quedan errores, **Reintentar clips pendientes** recupera los resultados que falten. Las tarjetas y variantes que ya guardaste siguen disponibles.

Enviá cualquier comentario por escrito por el canal acordado. Indicá qué acción pudiste usar antes de terminar el proyecto y en qué paso encontraste una demora o pérdida de cambios. Las escuchas de D00/D02, E01, E03 y E04 siguen abiertas.

## Seguir una persona en un clip

F01 está disponible y técnicamente aceptado en INT. Abrí **Mis trabajos** y elegí **Seguir una persona** en un clip con revisión guardada. Usá **Tiempo de referencia** y **Usar este fotograma**. Dibujá el recuadro sobre una sola persona o ingresá sus cuatro medidas con el teclado.

Elegí 9:16, 1:1 o 16:9, el modo **Recortar**, la posición y el zoom fijo. Si la imagen ya cabe completa, la interfaz avisa que hace falta margen para desplazar el recorte. **Preparar seguimiento** usa un cupo del worker. Si el trabajo tiene clips automáticos pendientes, la preparación espera en la cola.

Reproducí la vista previa completa. Los intervalos marcados indican dónde el encuadre sostuvo la última posición válida o volvió a la composición manual. Para seguir a la persona después de una pérdida prolongada, un cambio de plano o un empalme, elegí otra referencia. También podés aceptar explícitamente los intervalos manuales y guardar el resultado tal como aparece. Antes del fotograma elegido se usa el encuadre manual.

**Guardar y exportar variante** guarda el MP4 que revisaste. Podés reabrirlo, elegir esa revisión para el ZIP, reutilizar sus textos de publicación o volver al encuadre manual. Conservá el link de la variante y los tiempos de cualquier pérdida si compartís feedback por el canal acordado. [Detalles y muestras](INT-F01.md)

La evaluación humana continua de la fluidez de F01 sigue pendiente. Al ver un clip completo, anotá el segundo de cualquier salto, corrección tardía o pérdida de encuadre. Las escuchas de D00/D02, E01, E03 y E04 también siguen abiertas. [Muestras de F01](https://github.com/AldemaroCruz/ClipForge/actions/runs/46547176003/artifacts/15440582587)

## Encuadrar según quién habla

F02 está en evaluación local. En INT, el recorrido disponible para probar un encuadre sobre una persona sigue siendo **Seguir una persona**. Si compartís ejemplos para una futura prueba de F02, indicá el segundo en que cambia el turno, si se ven las dos caras y dónde quedan voces superpuestas o fuera de cuadro. [Evaluación F02](INT-F02.md)

## Base de continuidad y reversión de logos

| Componente | Pin aceptado |
|---|---|
| Portal | Commit `cbfb913190f5893df371e8ba156ebc7976a2058a` |
| Frontend | `clipforge-int-beta-00058-zmf` |
| API | `clipforge-int-beta-api-00059-2jg` |
| Imagen de frontend, API y migrador | `sha256:5f12993b27e5b8977419b1027e5a1bb667dfe6abb6fedf6583ec598ac9b11378` |
| Worker | Generación `60` al verificar la base, fuente `1fdd3d61718e23e67fa4625690416c677a198722` |
| Imagen del worker | `sha256:2e419a975173295eeb1796cb0be3fd36f56cd4cad5920a5d7a8a4694ba546f3c` |
| Perfil | `fb0cd729d79fc049994f0f9c223f520f498af24e`, 4 vCPU y 4 GiB |
| IA | OpenAI, `gpt-6-luna`, 100 reservas por día UTC |

El despliegue comprueba los recibos nativos del portal y del perfil. Guarda los pines efectivos antes de una migración aditiva con el portal disponible. Si falla la aceptación, la reversión restituye los componentes identificados y conserva habilitado el acceso público. [Recibo C06](https://github.com/AldemaroCruz/ClipForge/actions/runs/46088385849/artifacts/15241015222) · [Recibo del perfil](https://github.com/AldemaroCruz/ClipForge/actions/runs/46092661387/artifacts/15241319365)
