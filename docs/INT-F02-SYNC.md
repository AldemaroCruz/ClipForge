# F02 · Contraste audiovisual con desfases

F01 sigue disponible en INT. La alternativa de contraste temporal de Light-ASD y YuNet quedó cerrada por cobertura insuficiente. Obtuvo 14,9 % en el diálogo conocido frente a 58,8 % de la configuración original y 7,3 % en la entrevista reservada. Dejó 34,52 de sus 37 s en encuadre alternativo y se abstuvo en los 78 fotogramas de las mezclas con solapamiento. Agregó 45,97 s y 116,61 s de análisis local, respectivamente. F02 queda pendiente de integración. [Evaluación anterior](INT-F02.md) · [Aceptación y pines de F01](INT-F01.md)

## Protocolo y referencias

Se recuperó y verificó `ClipForge-F02-evaluacion-34ec265.zip`, SHA-256 `a0b89242dd1afee569f05f6e879b8c11b9755ad35d93587f72ea3bbf512e814e`. El código, la selección, las anotaciones y los resultados quedaron versionados. Se descargó de nuevo la transcodificación VP9 de 360p de *Tears of Steel* y se comprobó su SHA-256. Con FFmpeg 7.1.5-0+deb13u1, las recetas reconstruyeron los siete MP4 conocidos con los mismos bytes. [Protocolo](../scripts/f02_eval/protocol.json) · [Receta](../scripts/f02_eval/build-known.sh) · [Fuente y licencia de Blender Foundation](https://commons.wikimedia.org/wiki/File:Tears_of_Steel_in_4k_-_Official_Blender_Foundation_release.webm)

La entrevista reservada fue un plano continuo de 37 s de Wikimania 2019, con Rupika Sharma a la izquierda (A) y Abhinava Srivastava a la derecha (B). Los subtítulos publicados anclan la identidad y el orden de los turnos. Se ajustaron los límites aproximados usando fotogramas espaciados 200 ms y el inicio acústico de las frases. La referencia incluye pausas breves dentro de cada turno. Los 73 fotogramas de fundido, pausas entre turnos y risa o habla de asignación incierta figuran como `unknown`. El informe incluye los 925 fotogramas de la entrevista en el tiempo de encuadre alternativo. No se confirmó un tramo de solapamiento natural con ambos hablantes, así que la evidencia de regresión de solapamiento proviene de los controles mezclados. [Fuente y licencia de Rupika Sharma](https://commons.wikimedia.org/w/index.php?title=File:Interview_by_Rupika_Sharma_with_Abhinava_Srivastava_(Partnerships_Working_Group_member).webm&oldid=1302603847) · [Subtítulos publicados](https://commons.wikimedia.org/wiki/TimedText:Interview_by_Rupika_Sharma_with_Abhinava_Srivastava_(Partnerships_Working_Group_member).webm.en.srt)

Ambas políticas de referencia usan seis ventanas de 25 a 150 fotogramas, PCM mono a 16 kHz, cuatro MFCC de 13 coeficientes por fotograma y la confirmación de ocho fotogramas consecutivos. La original usa mínimo de puntuación 0 y umbral del rival 0. La conservadora usa mínimo de 0,20 y umbral del rival −0,25. La nueva política compara por rostro la puntuación alineada con la mediana de las puntuaciones a ±6 y ±12 fotogramas (±240 y ±480 ms). Usa los mismos fotogramas, ventanas y longitudes de audio en cada comparación. Cada corte reinicia el búfer. Se dejan fuera de la **inferencia** los extremos sin audio común y se conservan en los denominadores de **evaluación**. Toda transformación ocurrió sobre copias de análisis. Los archivos de entrada se vincularon por hash.

La rejilla de 12 políticas se evaluó sólo en los casos conocidos. La selección minimizó errores de las tres clases y, en empate, maximizó aciertos en el diálogo. El resultado exigió una puntuación alineada ≥0,20 y una ventaja ≥0,10 frente a la mediana desfasada. Una decisión exclusiva requiere soporte para ambas referencias y evidencia independiente sólo para la seleccionada. Si ambas superan las condiciones, se emite `multiple` como evidencia compartida para encuadre alternativo. En los demás casos se usa `insufficient` o se deja el encuadre alternativo por silencio. Se conserva la confirmación de ocho fotogramas. Las puntuaciones y sus diferencias se usan como discriminadores experimentales.

El protocolo se congeló antes de inferir sobre la entrevista. Exigió 154 aciertos sobre los mismos 262 fotogramas conocidos, cero persona incorrecta y cero elecciones exclusivas durante solapamientos conocidos. Para la reservada se fijaron al menos 58,8 % de cobertura total, 50 % por persona, precisión A/B del 95 %, cobertura en al menos el 75 % de los turnos con dos turnos de referencia por persona y ausencia de cambios internos injustificados o decisiones exclusivas en solapamiento verificable. La prueba sólo ejecutó la política congelada sobre la reservada. [Parámetros y hashes del congelamiento](../scripts/f02_eval/freeze.json)

## Resultados automáticos

| Caso y métrica | Original | Conservadora | Contraste |
|---|---:|---:|---:|
| Diálogo conocido, 262 fotogramas (10,48 s) | 154 correctos, 58,8 % | 83 correctos, 31,7 % | 39 correctos, 14,9 % |
| Persona incorrecta en diálogo conocido | 0 | 0 | 0 |
| Encuadre alternativo en el plano conocido completo de 15,28 s | 8,60 s | 11,80 s | 13,68 s |
| Turnos conocidos completos sin decisión (3 turnos) | 0 | 0 | 1 |
| Cambios injustificados dentro de los tramos conocidos | 0 | 0 | 0 |
| Retraso de los dos cambios conocidos confirmados | 0,16 s / 0,52 s | 0,20 s / 0,68 s | 0,20 s / 1,00 s |
| Entrevista reservada, 852 fotogramas de turnos (34,08 s) | 99 correctos, 11,6 % | 78 correctos, 9,2 % | 62 correctos, 7,3 % |
| Cobertura por persona A (555) y B (297) en la reservada | 84/555 y 15/297 | 68/555 y 10/297 | 34/555 y 28/297 |
| Persona incorrecta en la reservada | 0 | 0 | 0 |
| Encuadre alternativo en los 37 s de la reservada | 33,04 s | 33,88 s | 34,52 s |
| Turnos reservados sin decisión (4 turnos) | 1 | 1 | 1 |
| Cambios injustificados dentro de los turnos reservados | 0 | 0 | 0 |
| Demora desde el inicio de cada turno reservado A / B / A / B | 0,52 s / sin decisión / 1,80 s / 2,80 s | 0,52 s / sin decisión / 1,80 s / 3,60 s | 0,56 s / sin decisión / 1,80 s / 3,60 s |

El primer turno de B en la reservada duró 0,72 s y quedó entero en el encuadre alternativo con las tres configuraciones. Las etiquetas automáticas de silencio también explican 378 fotogramas de turnos sin decisión en las tres configuraciones (15,12 s). Se mantuvo el umbral RMS heredado de 130 y el audio original de análisis quedó fijado antes de conocer el resultado. Las dos personas conservan cobertura muy inferior al 50 % con el contraste. Durante los turnos etiquetados como individuales, las tres configuraciones emitieron 123, 172 y 67 estados de posible actividad compartida. Esas emisiones llevaron a encuadre alternativo y se conservan aparte de las elecciones A/B. El máximo de aciertos de toda la rejilla conocida fue 77/262 y se obtuvo a costa de otras asignaciones incorrectas.

| Control construido y referencia | Original | Conservadora | Contraste |
|---|---:|---:|---:|
| Mezcla 1, elección exclusiva durante actividad de ambas (39, 1,56 s) | 15 (0,60 s) | 0 | 0 |
| Mezcla 2, misma condición (39, 1,56 s) | 12 (0,48 s) | 0 | 0 |
| Boca con voz ajena desfasada, control 1 (43, 1,72 s) | 5 asignaciones a A (0,20 s) | 0 | 0 |
| Boca con voz ajena desfasada, control 2 (39, 1,56 s) | 0 | 0 | 0 |
| Silencio (43, 1,72 s), voz fuera de plano (50, 2 s) y pérdida de referencia (43, 1,72 s) | 0 | 0 | 0 |
| Tramo de habla visible que antecede al corte (50, 2 s) | 24 correctos | 0 | 0 |

En las mezclas, las decisiones originales eligieron a A, que formaba parte de la mezcla. El error era el encuadre exclusivo durante actividad de ambas. En el doblaje desfasado del primer control sí hubo atribución de voz ajena al rostro A. El contraste se abstuvo en los 78 fotogramas de solapamiento evaluados. Resolver ese control mediante encuadre alternativo conserva la escena y ofrece evidencia de regresión específica de las muestras. [Resultados por caso](../scripts/f02_eval/known-results.json) · [Entrevista por turno](../scripts/f02_eval/holdout-results.json)

## Coste y continuidad

| Medición local | Plano conocido | Entrevista reservada |
|---|---:|---:|
| Decodificación y detección | 3,531 s | 7,430 s |
| Audio y análisis de referencia compartido por original y conservadora | 10,097 s | 24,132 s |
| Trabajo adicional de comparar los cinco desplazamientos, incluida la referencia con soporte común | 45,965 s y 360 inferencias | 116,605 s y 890 inferencias |
| Pico cgroup del lote correspondiente | 428 MiB, ocho casos en 94,485 s | 468 MiB, un caso en 148,225 s |

La imagen de ensayo `sha256:f28fe9302f55d92950ccb6c633a52fa66cfb0f7e1f57a2cf76c569e0476286db` ejecutó con 4 vCPU y 4 GiB sin red. El análisis aplicó los desfases sólo a MFCC de trabajo. La prueba de laboratorio no produjo exportaciones ni abrió cuentas, proyectos o trabajos de INT.

SyncNet CPU queda como investigación posterior, con un conjunto conocido y una entrevista reservada nueva. Antes de evaluarla se deben fijar utilidad, precisión A/B, errores de encuadre exclusivo en actividad compartida, cobertura por persona y tiempo máximo en 4 vCPU y 4 GiB. Los objetivos de referencia son 58,8 % de cobertura total, 50 % por persona y 95 % de precisión entre decisiones A/B. El límite de análisis se fija en función de los clips de hasta 60 s y se mide separado de la espera y el render. Revisar las condiciones de los pesos forma parte de esa investigación. [SyncNet](https://github.com/joonson/syncnet_python) · [Condiciones de Oxford](https://www.robots.ox.ac.uk/~vgg/software/lipsync/)

Para reconstruir, usá los insumos y las versiones del [manifiesto de reproducción](../scripts/f02_eval/reproduction.json). El original de Light-ASD se convierte con [convert.py](../scripts/f02_eval/convert.py) y se verifica contra PyTorch CPU. Con un entorno Linux que tenga PyAV 18.1.0, NumPy 2.5.4 y ONNX Runtime 1.31.1, montá los scripts y los insumos como lectura y ejecutá desde `/eval`. Un archivo extraído con `git archive` conserva los bytes registrados en el congelamiento.

```sh
sh /eval/build-known.sh
python -B /eval/normalize_interview.py /input/wikimania.webm /media/wikimania.mp4
python -B /eval/compare.py known --known-root /media \
  --scorer /models/light-asd-ava-25fps.onnx --detector /models/yunet.onnx \
  --protocol /eval/protocol.json
python -B /eval/compare.py holdout --holdout /media/wikimania.mp4 \
  --scorer /models/light-asd-ava-25fps.onnx --detector /models/yunet.onnx \
  --protocol /eval/protocol.json --freeze /eval/freeze.json
```

## CI general y estado de INT

La comparación de las corridas generales de `e3079575` y `34ec265` encontró los mismos 2.009 tests, un error y tres fallos con diagnósticos idénticos. La primera falla en `_load_policy` por `bandit_accepted_source_changed`. Cinco archivos históricos difieren de los hashes de la política Hito A en ambos SHA y explican el error y los tres asserts que esperaban otro diagnóstico. Los 156 hallazgos nativos de Bandit coinciden por identidad, posición y contexto (138 LOW, 18 MEDIUM). Trivy actualizó su base entre corridas. El multiconjunto de paquete, CVE, versión, corrección y severidad coincidió en las tres imágenes, con 450 hallazgos en aplicación, 452 en navegador y 155 en PostgreSQL. Los recibos declaran hallazgos en los tres casos. La limpieza de la CI y las pruebas de navegador pasaron. [CI general F01](https://github.com/AldemaroCruz/ClipForge/actions/runs/46547176829) · [CI general de la evaluación publicada](https://github.com/AldemaroCruz/ClipForge/actions/runs/46559352792/artifacts/15445642500) · [Identidades y causa](../scripts/f02_eval/ci-comparison.json)

El recibo protegido de F01 registró `passed_int_beta_review` con 141 hallazgos históricos fuera de beta y 15 de INT revisados. El informe OCI del worker registró 63 MEDIUM y 8 LOW. La revisión y los controles de Hito B conservan su alcance específico de INT. El fallo de `actionlint` de Foundation ya estaba presente en la corrida de F01, mientras que el carril general ejecutó su propio control de `actionlint` correctamente. [Validaciones Hito B](https://github.com/AldemaroCruz/ClipForge/actions/runs/46547176003) · [Foundation F01](https://github.com/AldemaroCruz/ClipForge/actions/runs/46547176918) · [Foundation 34ec265](https://github.com/AldemaroCruz/ClipForge/actions/runs/46559352757)

INT sigue sirviendo `e3079575e02bbe1cf9c0da3bb82a0bb16825cb3d` con frontend `clipforge-int-beta-00088-dr9`, API `clipforge-int-beta-api-00089-7s5` y worker generación 133. La base de reversión de F02 es F01, con migrador generación 119, 100 reservas diarias UTC y espera editorial de 40 s para `gpt-6-luna`, credencial versión 1. La subred es `10.80.0.0/25` y el worker conserva 4 vCPU, 4 GiB, 12 s de reutilización y tres cupos de admisión. CF-032 conserva su evidencia histórica. El focus group del 2 de diciembre mantiene el recorrido F01 y el feedback escrito. Siguen pendientes la revisión humana continua de fluidez de F01 y las escuchas de D00/D02, E01, E03 y E04. La inspección de esta evaluación se hizo por fotogramas y tramos de referencia. [Pines efectivos](INT-F02.md#base-efectiva) · [Guía del focus group](INT-FOCUS-GROUP.md)

## Copias temporales pendientes

El ejecutor rechazó por política el borrado adicional de estas copias de laboratorio bajo `.ci-local/f02-sync-evidence/`. El rechazo ocurrió antes de ejecutar el borrado. El registro queda separado del estado de INT.

| Grupo | Archivos |
|---|---|
| Muestras descartadas y copias preparadas | `erika.webm`, `erika-sheet.png`, `interview.mp4`, `interview.wav`, `korten.webm`, `korten-sheet.png`, `reference-film.webm` |
| Intentos de regeneración del recorte | `regen-fps-input.mp4`, `regen-fps-output.mp4`, `regen-outputrate-input.mp4`, `regen-outputrate-output.mp4` |
| Copias de recursos para verificar o anotar | `light_asd.model-check`, `yunet.model-check` y `whisper-tiny/{model.bin,config.json,tokenizer.json,vocabulary.txt}` |

Los contenedores desechables se retiraron al terminar la evaluación. El paquete de resultados y los informes versionados quedan disponibles. El borrado pendiente se conserva en este registro para su tratamiento por el canal autorizado.
