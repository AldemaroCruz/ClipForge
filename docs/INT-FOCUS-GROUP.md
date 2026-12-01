# ClipForge INT · guía para el focus group

**Miércoles 2 de diciembre · tres creadores · 35–40 minutos.** Compartí la [guía para creadores](INT-FOCUS-GROUP-CREADORES.md) y asigná una tarea opcional a cada persona. Los tres hacen el recorrido principal. El resumen contiene la ubicación de cada acción, el resultado esperado, los límites de carga, cómo retomar el trabajo y la plantilla de feedback. [Portal INT](https://clipforge-int-beta-816643438938.us-central1.run.app)

La prueba usa un video propio de 3–5 minutos por persona. Cada cuenta conserva su trabajo y sus exportaciones. Si las tarjetas automáticas aparecen juntas, anotá el comportamiento observado. Reservá el último tramo para escribir feedback fuera de la aplicación. El envío de contenido a OpenAI sigue el consentimiento de cada creador en **Revisar texto y destino**.

## Preparación de INT · 1 de diciembre

A las 05:42:56 de Guatemala (UTC−6), las lecturas de salud y versión dieron `ok` e `e3079575e02bbe1cf9c0da3bb82a0bb16825cb3d`. La pantalla de acceso responde y los recursos de edición, encuadre y F01 están disponibles. El acceso con una cuenta normal está acreditado por la aceptación del mismo SHA. La repetición de inicio de sesión queda pendiente de disponer de una cuenta sintética por el circuito autorizado. [Aceptación de tres cuentas normales](https://github.com/AldemaroCruz/ClipForge/actions/runs/46547176003/artifacts/15440582587)

Cloud Run confirmó tráfico al 100 % en el frontend `clipforge-int-beta-00088-dr9` y la API `clipforge-int-beta-api-00089-7s5`. También confirmó el worker generación 133, el migrador generación 119, ambos digests y la configuración efectiva. El perfil conserva `10.80.0.0/25`, 4 vCPU, 4 GiB, tres cupos, capacidad de cola de cuatro y 12 s de reutilización. [Digests y configuración aceptados](INT-F02.md#base-efectiva)

El 1 de diciembre a las 05:55:06 de Guatemala (11:55:06 UTC), una consulta de sólo lectura del contador de admisión confirmó **100 reservas disponibles de 100**. Había 0 reservas para el día UTC, contando las conservadas tras eliminar proyectos. La configuración vigente es OpenAI `gpt-6-luna`, 40 s de espera y credencial versión 1. El saldo es una lectura puntual y el cupo se reinicia a las 18:00 de Guatemala (medianoche UTC). La consulta usó el canal IAP y OS Login de Noble y verificó la retirada de su clave temporal. [Recibo del perfil editorial aceptado](https://github.com/AldemaroCruz/ClipForge/actions/runs/46547176003/artifacts/15440582587)

La CI general de la guía reprodujo los diagnósticos y hallazgos históricos de la evaluación anterior. Coincidieron los 2.009 tests, el error y los tres fallos, y las huellas de Bandit y Trivy. La guía se publicó como documentación. [Corrida y resultados](https://github.com/AldemaroCruz/ClipForge/actions/runs/46639465344)

## Revisión humana pendiente

Hacé estas comparaciones breves con los archivos exportados. Para F01 y E01 reproducí cada MP4 de principio a fin con sonido. Para E03 y E04 usá auriculares si tenés. Anotá una fila por comparación.

| Función y duración | Qué comparar y qué revisar |
|---|---|
| F01 · 3,1 s con dos personas y 7,7 s en la variante con pausas y audio aprobado | Mirá `f01-two-people-export.mp4` junto a la imagen de referencia y el regreso a encuadre manual. Después reproducí el MP4 de `f01-approved-edits.zip`. ¿El encuadre mantiene a la persona seleccionada? ¿El movimiento y el empalme se sienten naturales durante la reproducción continua? [MP4, referencia, regreso manual y ZIP](https://github.com/AldemaroCruz/ClipForge/actions/runs/46547176003/artifacts/15440582587) |
| D00/D02 · recorte histórico de 10,16 s, entre 18:19,980 y 18:30,140 del original | Compará `d02-source-audio-edges.wav` y `d02-export-audio-edges.wav`, de 2,833 s cada uno. Los WAV `e01-d02-original-start.wav` y `e01-d02-original-end.wav` agregan 4 s de contexto por borde. ¿El inicio y el final conservan las palabras y el contexto esperado? [Par histórico](https://github.com/AldemaroCruz/ClipForge/actions/runs/46153668496/artifacts/15267434009) · [Contexto original](https://github.com/AldemaroCruz/ClipForge/actions/runs/46167894270/artifacts/15273392326) |
| Segundo recorte D00/D02 · alternativa de 8,608 s con 11,08 s de contexto | El audio y los límites exactos del segundo recorte histórico faltan en el archivo original. Usá como alternativa el recorte posterior de E01, `e01-late-highlight.mp4`, y `e01-new-equivalent-original-context.wav`. Compará ambos bordes con los WAV `e01-new-equivalent-*-audio-edges.wav` de 2,833 s. ¿Se entiende el contexto en ambas entradas al recorte? [Procedencia y alternativa de E01](https://github.com/AldemaroCruz/ClipForge/actions/runs/46167894270/artifacts/15273392326) |
| E01 · 8,608 s por versión, más muestra corta de 3,363 s | Compará `e01-late-highlight.mp4` con `e01-late-static.mp4`. Escuchá la primera y la última palabra, una repetición de «que» y la pausa cerca de 4,7 s. Usá `e01-short-highlight.mp4` para una segunda revisión. ¿El resaltado acompaña la palabra que se escucha y vuelve al color base en las pausas? [MP4 y audio](https://github.com/AldemaroCruz/ClipForge/actions/runs/46167894270/artifacts/15273392326) |
| E03 · muestra de 24,0 s antes y 21,1 s después | Reproducí `e03-creator-1.mp4`. Compará los pares `e03-cut-1-*.wav` y `e03-cut-2-*.wav` en 2,2 y 3,8 s del resultado. Los originales duran 2,5 y 2,6 s y cada resultado dura 1,1 s. ¿Los empalmes suenan naturales? Al repetirlo en tu clip, ¿se oyen todavía las pausas que marcaste para conservar? [MP4 y WAV](https://github.com/AldemaroCruz/ClipForge/actions/runs/46195314006/artifacts/15284470857) |
| E04 · tres pares, 6 s por archivo | Escuchá `e04-1-original.wav` y `e04-3-original.wav` frente a sus respectivos `result-nivel-comparable.wav`. Podés comparar el par 2 con los WAV original y resultado. ¿Entendés mejor la voz? ¿Aparecen efectos molestos, como respiraciones cortadas o un fondo que cambia bruscamente? [Pares con nivel equivalente](https://github.com/AldemaroCruz/ClipForge/actions/runs/46203995220/artifacts/15287279340) |

| Función y archivo | Resultado | Minuto o segundo y observación |
|---|---|---|
| | Aceptable / Requiere ajuste | |

La revisión humana continua de F01 y las escuchas de D00/D02, E01, E03 y E04 siguen pendientes hasta recibir una revisión de los archivos. Las pruebas técnicas y las capturas quedan como referencia.

## Recorridos opcionales en detalle

## Buscar momentos por tema

Aceptación histórica en `9e49209aad98f74428b50276836719fd5bd76310`. Cada búsqueda reutiliza la transcripción guardada. Podés pedir hasta cinco propuestas de 20 a 60 segundos. El sistema devuelve las coincidencias que encuentra.

1. Abrí un proyecto completado con transcripción y desplegá **Buscar momentos por tema**. Probá una idea reconocible del video. «Cómo reparar un freno» y «Ejemplos concretos para principiantes» son ejemplos generales.
2. Si querés, agregá instrucciones como «evitá la introducción». Indicá el máximo de propuestas y abrí **Revisar texto y destino**. Revisá la transcripción y los datos que se enviarán a OpenAI. Autorizá el envío y generá las propuestas.
3. Compará **Por qué coincide según la IA** con la evidencia de la transcripción. Usá **Reproducir intervalo** para ver ese momento en el original. El panel conserva el historial y permite recuperar búsquedas anteriores. Si el tema no tiene coincidencias suficientes, probá otro enfoque.
4. Abrí una propuesta como borrador. Ajustá el recorte, el texto, el estilo, el logo y el encuadre. Exportá y marcá esa versión para el ZIP desde su tarjeta.

La prueba con voz sintética cubrió todo el video de 20 minutos, incluida una propuesta entre 19:02 y 19:41. Las capturas muestran temas presentes, un tema ausente y el recorrido hasta el ZIP. [Búsquedas y capturas](https://github.com/AldemaroCruz/ClipForge/actions/runs/46116426162/artifacts/15252033378) · [Capturas y recibos del MP4 y el ZIP](https://github.com/AldemaroCruz/ClipForge/actions/runs/46120063759/artifacts/15253603462)

## Crear clip desde la transcripción

Aceptación histórica en `e7145844fd9db57df9a5ad20593c8df2da00080f`. Los proyectos nuevos preparan las marcas durante el procesamiento del video.

1. Abrí un proyecto completado y desplegá **Crear clip desde la transcripción**. Reproducí un pasaje desde su tiempo en la lista.
2. Seleccioná texto consecutivo con el mouse o marcá inicio y final con los controles de selección. Los controles también funcionan con teclado y en una pantalla estrecha. Revisá el inicio, el final y la duración visible. Los recortes pueden durar de 1 a 60 segundos.
3. En proyectos anteriores, podés usar los tiempos por segmento mientras pedís **Preparar marcas por palabra**. Si el transcriptor produce una versión diferente, podés abrir la alineación adicional. La transcripción original sigue disponible. En segmentos con marcas incompletas, la selección usa los límites de la frase.
4. Reproducí la selección y escuchá los bordes. El transcriptor estima los tiempos. Usá **Crear clip con esta selección** y ajustá los bordes con **Revisar inicio** y **Revisar final** en el editor.
5. Corregí los subtítulos, aplicá un estilo o logo y guardá el borrador. Exportá y descargá MP4, SRT y VTT desde su tarjeta. También podés incluir esa versión en el ZIP junto con otros clips.

La prueba en INT llevó un pasaje del minuto 18 de una lectura humana de 20 minutos hasta un MP4 con subtítulos y logo y un ZIP con los archivos exactos. Los recibos incluyen fragmentos del audio original y del MP4 para revisar los bordes. [Lectura de LibriVox](https://librivox.org/el-ingenioso-hidalgo-by-miguel-de-cervantes-saavedra/) · [Capturas, recibos y audio](https://github.com/AldemaroCruz/ClipForge/actions/runs/46153668496/artifacts/15267434009)

## Preparar textos para publicar

Aceptación histórica en `352e0f7f8fdbe6622dd5d798c7c735f43cea6274` para clips automáticos, recortes manuales y exportaciones editoriales o creadas desde la transcripción.

1. En la tarjeta de un clip o exportación terminada, abrí **Preparar textos para publicar**. Escribí un título, una descripción o hashtags. Podés cambiar el idioma de los textos.
2. Si querés sugerencias, elegí el idioma y revisá el texto que se enviará al proveedor. Autorizá el envío, pedí las sugerencias y revisá que se ajusten al audio o a los subtítulos de esa variante. Elegí el título que quieras conservar y editá los campos.
3. Pulsá **Guardar para el paquete**. Podés copiar cada campo y descargar `publicacion.txt` con el título, la descripción y los hashtags de la revisión guardada.
4. Seleccioná el clip y sus textos en el ZIP. La carpeta de esa variante reúne el archivo de publicación en UTF-8 y los archivos multimedia disponibles. Una exportación con cambios de apariencia puede recuperar los textos cuando el contenido coincide.

En la prueba desde una cuenta normal, OpenAI sugirió «Agua de lluvia para el huerto» y «Cómo ajustar el freno de una bicicleta» para dos intervalos del mismo video. La edición manual persistió tras una respuesta tardía y al volver a iniciar sesión. El ZIP reunió cinco variantes y cuatro archivos `publicacion.txt`. Los MP4, SRT y VTT coincidieron byte por byte con sus descargas individuales. [Capturas y comprobaciones](https://github.com/AldemaroCruz/ClipForge/actions/runs/46159322368/artifacts/15270171551)

## Resaltar palabra actual

Aceptación histórica en `51da59c5992a88be5114fb69171dedaf9da24eb9`.

En **Subtítulos**, activá **Resaltar palabra actual** y elegí el color base y el activo con el selector o el código HEX. Reproducí el recorte o mové el cabezal para comprobar el efecto. En una pausa del habla, el texto vuelve al color base.

Pulsá **Guardar como estilo** para conservar ambos colores y la opción de resaltado en tu biblioteca. Podés aplicar la plantilla a otro borrador. Los trabajos y estilos existentes empiezan con el resaltado apagado.

Si una frase editada ya no coincide con las marcas, se mantiene estática y el editor muestra un aviso. Para un trabajo anterior sin marcas, usá **Preparar marcas por palabra** cuando esté disponible. El texto corregido se conserva.

Exportá con **Incrustar subtítulos** habilitado para ver el efecto en el MP4. Los archivos SRT y VTT conservan su texto y sus tiempos. Podés seleccionar esta variante exacta en el ZIP y reutilizar los textos de publicación si el contenido sigue siendo el mismo.

La aceptación comprobó el primer y el último término, las repeticiones, las pausas y la posición del texto en el editor y el MP4. Podés abrir las capturas y comparar las exportaciones con y sin resaltado. Los WAV conservan el audio para revisar la sincronía de oído. [Evidencia de E01](https://github.com/AldemaroCruz/ClipForge/actions/runs/46167894270/artifacts/15273392326)

## Traducir subtítulos

Aceptación histórica en `a0d5a7c83f7c93f9c71136e054c7dde73c5b05ca`. La aceptación comprobó ambos idiomas en escritorio y en una pantalla estrecha, con correcciones guardadas y un ZIP que incluye las variantes originales y traducidas. [Capturas y exportaciones de INT](https://github.com/AldemaroCruz/ClipForge/actions/runs/46180247040/artifacts/15277508441)

1. En el editor o en una tarjeta terminada, abrí **Traducir subtítulos**. Elegí la revisión fuente guardada y confirmá el idioma de sus subtítulos. Podés traducir de español a inglés o de inglés a español en recortes de 1 a 60 segundos.
2. Abrí **Revisar texto y destino** para ver las frases que se enviarían. Si hay cambios sin guardar, el panel indica cuál es la revisión fuente. Autorizá el envío y pedí la traducción. El panel muestra si está en cola, en procesamiento o lista para revisar. Cada intento nuevo usa una reserva del cupo compartido, que se reinicia a medianoche UTC.
3. Revisá nombres, cifras, negaciones y legibilidad. Corregí los campos y pulsá **Guardar como variante**. El original y la variante quedan disponibles en sus tarjetas o en el selector de borradores.
4. La variante conserva el audio y los tiempos de la revisión fuente. El editor identifica los dos idiomas y mantiene estáticos los subtítulos traducidos. Podés usar los controles de estilo, el logo y el encuadre. Usá el enlace al original para volver a su borrador o a su tarjeta de exportación. Si el borrador original cambió después, el editor abre su revisión actual y te avisa. La traducción conserva la referencia y el texto de la revisión que se envió.
5. Exportá el MP4, SRT y VTT. Los archivos de la variante llevan el código del idioma. Seleccioná el original y la variante para incluirlos en el ZIP mixto. En **Preparar textos para publicar** podés reutilizar de forma explícita los textos de publicación del original en su idioma, o solicitar otros desde ese panel por separado.

## Revisar pausas

Aceptación histórica en `33f565b9c7d345a46f92a447f70a5bc106fea177`. Tres creadores completaron el recorrido. En escritorio se comprobó un clip que pasó de 24,0 a 21,1 s al aprobar dos pausas. En pantalla estrecha se comprobó una variante con subtítulos traducidos estáticos. [Capturas y exportaciones del portal](https://github.com/AldemaroCruz/ClipForge/actions/runs/46195314006/artifacts/15284470857)

1. En el editor o en la tarjeta de un clip continuo, abrí **Revisar pausas**, elegí su revisión guardada y pulsá **Analizar pausas**. Se admiten recortes de 1 a 60 segundos y el análisis acústico usa la transcripción y las marcas por palabra disponibles.
2. Usá **Escuchar con contexto** y marcá exclusivamente las pausas que quieras quitar. El panel muestra los intervalos y las duraciones del original y del resultado. Podés conservar pausas expresivas, respiraciones y sonido ambiente según lo que oigas.
3. Pulsá **Preparar vista previa** y escuchá los empalmes en el MP4 generado. **Guardar y exportar variante** conserva ese mismo MP4. Desde la tarjeta de la variante podés reabrir su revisión de pausas y volver al material original.
4. Descargá el MP4, SRT y VTT o agregá la variante al ZIP mixto. El ZIP conserva los tramos de origen y sus tiempos de salida. En **Preparar textos para publicar**, podés elegir los textos ya guardados del original si siguen describiendo el resultado.

El resaltado E01 se mantiene donde las marcas remapeadas siguen siendo válidas. El resultado puede mostrar texto estático donde falten marcas verificables. Las traducciones permanecen estáticas y se conservan las pausas que atraviesan sus subtítulos. Revisar pausas funciona sin consumo de IA.

Las muestras WAV del original y del resultado permiten revisar los dos empalmes en los segundos 2,2 y 3,8 del resultado. La comparación técnica comprobó la sincronía. La escucha humana sigue pendiente. [Muestras de E03](https://github.com/AldemaroCruz/ClipForge/actions/runs/46195314006/artifacts/15284470857)

## Mejorar audio

Aceptación histórica en `a38a5a36969dd4fc187a3582a8049b1fbc338194`. Se comprobó en escritorio y pantalla estrecha con nivelación, reducción suave y ambas opciones, incluida una variante con dos empalmes. [Capturas y muestras del portal](https://github.com/AldemaroCruz/ClipForge/actions/runs/46203995220/artifacts/15287279340)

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

Para el focus group del 2 de diciembre, el recorrido disponible en INT es F01, **Seguir una persona**. El contraste temporal de F02 cerró con cobertura insuficiente. La identificación automática de quién habla queda pendiente de una nueva evaluación técnica. [Evaluación F02](INT-F02-SYNC.md)

## Referencia histórica de C06 y logos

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
