# F02 · Encuadre según el hablante visible

La combinación Light-ASD y YuNet quedó evaluada localmente. La detección y la inferencia caben en el perfil del worker. La propuesta atribuyó habla a una sola persona durante el solapamiento. El ajuste más conservador evitó ese error en las dos muestras ensayadas y redujo la cobertura útil del diálogo al 31,7 %. F02 queda pendiente de integración y la versión disponible en INT es F01.

## Base efectiva

El portal respondió saludable y sirvió `e3079575e02bbe1cf9c0da3bb82a0bb16825cb3d`. La corrida aceptada registró lo siguiente. [Portal INT](https://clipforge-int-beta-816643438938.us-central1.run.app/environment) · [Recibos de F01](https://github.com/AldemaroCruz/ClipForge/actions/runs/46547176003/artifacts/15440582587)

| Componente | Pin y configuración |
|---|---|
| Frontend | `clipforge-int-beta-00088-dr9` |
| API | `clipforge-int-beta-api-00089-7s5` |
| Web y migrador | `sha256:bc4a2b6d92558da694f8087aa7050e13500a59bee13975d887c485589d0259a3` |
| Worker | Generación 133, `sha256:141602f1072584460a88bd62a10d409fe0d5edd0eb5289b31e01c248613844c3` |
| Perfil del worker | 4 vCPU, 4 GiB, 12 s de reutilización, una tarea y paralelismo 1 por ejecución, 1.200 s de límite y cero reintentos de plataforma |
| Migrador | Generación 119, 1 vCPU, 512 MiB, una tarea y paralelismo 1, 600 s de límite y cero reintentos. Ejecuta `python -m app.cloud.migrate_beta`. |
| Admisión del portal | MP4 H.264 y AAC de hasta 2 GiB, 20–1.200 s y dimensión máxima de 1.920 px. Un proyecto activo por creador, capacidad de cola 4, tres cupos de worker y un reintento de aplicación para fallos recuperables. |
| Editorial | OpenAI, `gpt-6-luna`, 100 reservas diarias UTC, 40 s de espera y versión de credencial 1. |
| Red | `clipforge-int-base-run`, `10.80.0.0/25`. El recibo previo a F01 registró 60 IPv4 libres y dos bloques adicionales de los dos requeridos. |

F01 es la base de reversión de F02, incluidos sus pines web, worker y migrador. CF-032 conserva su recibo histórico. La evaluación local terminó sin tocar servicios, cupos, migraciones, credenciales ni cuentas de INT. [Base histórica CF-032](https://github.com/AldemaroCruz/ClipForge/actions/runs/46280980327/artifacts/15318793423)

## Componente y muestras

F01 sigue regiones con PyAV y NumPy. La evaluación añadió detección de rostro con YuNet 2023mar y asociación audiovisual con Light-ASD entrenado sobre AVA. La imagen de ensayo reproduce las versiones fijadas del worker para estas operaciones, PyAV 18.1.0, NumPy 2.5.4 y ONNX Runtime 1.31.1. PyTorch CPU 2.10.0 y ONNX 1.20.1 se usaron para convertir el modelo. Dos operaciones del encoder de audio se expresaron como max-pooling 2D equivalente para respetar el rango tensorial de ONNX. La diferencia máxima frente a PyTorch fue 0,00000334 en ventanas de 25, 50, 100 y 150 fotogramas. [Artículo Light-ASD](https://openaccess.thecvf.com/content/CVPR2023/html/Liao_A_Light_Weight_Model_for_Active_Speaker_Detection_CVPR_2023_paper.html)

| Artefacto | Procedencia y SHA-256 |
|---|---|
| Light-ASD AVA | Commit `ed38c232de5efe0261dbd68627c0ade7cdfe14eb`, `pretrain_AVA_CVPR.model`, `d44bc3ea7baa8e0946fa3921311714a630ed8b90a1928fab0dbe30d918909317`. |
| Conversión ONNX | Opset 17, `8c8ae9f353d07a760542640f0afabdb393c7ef6cabdb12d12874103ae5346c1a`, 4.109.492 bytes. |
| YuNet | OpenCV Zoo `48b10fa505aeb51fbd127fc60a5c660040e823b7`, `8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4`. |
| Fuente de evaluación | *Tears of Steel*, Blender Foundation, CC BY 3.0. Transcodificación de Wikimedia de 360p `f766df2db11c6bee4c99e95cde99debfe1b0b3686f37359931a703bf675fe7ac`. |
| Recorte de laboratorio | 00:22–00:48 del original, 25 fps y audio mono de 16 kHz, `20798185850cac10a134867997329adb4d21f62d6671bbd1bce9555e7174ccb7`. |

Light-ASD publica el checkpoint y el código con una licencia MIT en el repositorio. La licencia redactada para el software y la licencia CC BY 4.0 de las anotaciones AVA dejan por verificar las condiciones específicas de redistribución del checkpoint. Se usó el peso AVA en el ensayo. YuNet incluye una licencia MIT para su directorio de modelo. El material quedó acreditado con autor, licencia y transformaciones de laboratorio. [Licencia Light-ASD](https://github.com/Junhua-Liao/Light-ASD/blob/ed38c232de5efe0261dbd68627c0ade7cdfe14eb/LICENSE) · [AVA](https://sites.research.google/gr/ava/download/) · [Licencia YuNet](https://github.com/opencv/opencv_zoo/blob/48b10fa505aeb51fbd127fc60a5c660040e823b7/models/face_detection_yunet/LICENSE) · [Fuente y licencia de la película](https://commons.wikimedia.org/wiki/File:Tears_of_Steel_in_4k_-_Official_Blender_Foundation_release.webm)

El plano de dos personas conserva el audio y la imagen de una actuación con habla natural. A y B se anotaron por posición en ese plano, con las líneas del subtitulado de la película y las marcas acústicas de Faster Whisper como referencia independiente de Light-ASD. Se excluyeron bordes de turno del conteo de aciertos. El ensayo agregó silencio, reemplazo de la pista por otra voz de la escena fuera de sincronía, voz tras el cambio de plano, oclusión de la referencia y dos mezclas de voces con sus imágenes sincronizadas. Las perturbaciones comparten la misma película. Queda pendiente medir generalización a entrevistas independientes. [Subtitulado de referencia](https://commons.wikimedia.org/w/index.php?title=TimedText:Tears_of_Steel_in_4k_-_Official_Blender_Foundation_release.webm.en.srt&oldid=188560225)

El análisis decodificó el video en flujo y usó PTS para alinear audio de 16 kHz con rostros en gris de 112 × 112 a 25 fps. Cada fotograma recibió cuatro MFCC de 13 coeficientes. La segunda prueba suavizó las cajas con una mediana de 13 fotogramas y promedió ventanas de 1 a 6 s. El búfer y las decisiones se reiniciaron en los cortes de referencia a 3,00, 18,28 y 20,08 s del recorte. Los cortes venían anotados para esta prueba. Confirmar una persona nueva requirió ocho fotogramas consecutivos, unos 320 ms. El comprobador marcó el tramo de confirmación como encuadre alternativo. Los resultados del modelo son puntuaciones.

## Resultado

La versión de una sola ventana decidió en 126 de 262 fotogramas etiquetados del diálogo, con 102 aciertos y 24 asignaciones erróneas. El modelo con ventanas múltiples acertó las 154 decisiones que tomó sobre 262 fotogramas de referencia. Cubrió 6,68 de los 15,28 s del plano completo y dejó 4,32 s de los intervalos etiquetados en el encuadre alternativo. Hubo cero cambios A↔B dentro de un tramo etiquetado constante. Los dos cambios de turno evaluados se confirmaron a 0,16 s y 0,52 s de los inicios de voz de referencia.

| Escenario con ventanas múltiples | Resultado antes de editar |
|---|---|
| Diálogo natural, 10,48 s etiquetados | 58,8 % con decisión. 154 aciertos, cero asignaciones erróneas y 108 fotogramas indeterminados. |
| Silencio con boca en movimiento | 43 de 43 fotogramas en encuadre alternativo. |
| Boca con voz de otro tramo | 5 de 43 fotogramas atribuidos erróneamente a A en la primera prueba. Los 39 de la segunda quedaron indeterminados. |
| Voz tras el cambio de plano | 50 de 50 fotogramas sin persona visible asignada. |
| Referencia tapada con voz | 43 de 43 fotogramas indeterminados. |
| Dos voces superpuestas | Primera mezcla, 15 de 39 asignaciones erróneas a A, 14 posibles ambas y 10 indeterminadas. Segunda mezcla, 12 de 39 asignaciones erróneas a A y 27 indeterminadas. |

El veto de ambigüedad trató una segunda puntuación de al menos −0,25 como posible actividad compartida cuando la primera alcanzaba cero. Evitó la falsa elección en la primera mezcla y dejó 12 de 39 en la segunda. También retuvo el 52,7 % del diálogo etiquetado. Subir el mínimo de la primera puntuación a 0,20 evitó las elecciones incorrectas en las voces superpuestas y desfasadas del lote, con **31,7 % de cobertura** en el diálogo. Esas cifras describen este conjunto y el costo de cada política para el creador.

El ensayo final en Linux usó un contenedor sin red limitado a 4 vCPU y 4 GiB. El plano principal tomó **2,881 s de decodificación y detección** y **10,241 s de audio e inferencia**. El lote de ocho casos tomó 25,774 s. El pico de memoria del contenedor fue 396 MiB y el RSS del proceso fue 447,39 MiB. La espera en cola y el render de F02 quedan pendientes de una candidata. La inspección visual se limitó a fotogramas y cortes de la muestra. Las escuchas y la revisión humana continua de F01 siguen abiertas.

## Próxima decisión

La iteración posterior midió el contraste entre audio y rostro con desfases controlados y una entrevista reservada. La cobertura quedó por debajo del objetivo. F02 sigue pendiente de integración. [Comparación y código reproducible](INT-F02-SYNC.md)

La siguiente prueba puede conservar YuNet y contrastar la sincronía de cada pista visual con el audio original y con copias desfasadas. SyncNet provee una referencia ejecutable en CPU para evaluar si esa comparación reduce las falsas atribuciones del solapamiento. Oxford documenta sus pesos para uso de investigación. Cualquier componente para distribución necesita una verificación de derechos propia y un segundo diálogo anotado para confirmar cobertura, errores y retraso sin ajustar sobre esa muestra. [SyncNet para CPU](https://github.com/joonson/syncnet_python) · [Condiciones de los pesos de referencia](https://www.robots.ox.ac.uk/~vgg/software/lipsync/)

La integración queda pendiente de una asociación que conserve cobertura y gestione los controles negativos. El recorrido previsto parte de una revisión guardada de 1 a 60 s. El creador elige A y B, revisa y corrige intervalos con los controles temporales existentes, y conserva C05 en los tramos inciertos. Cada revisión debe guardar el resultado automático, las correcciones, el plan aprobado y su exportación. El MP4 aprobado reutiliza la vista previa exacta. La aceptación de producto debe comprobar E03 por tramo continuo, audio aprobado de E04 sin reaplicar filtros, subtítulos y logos sobre el lienzo C05, conservación de E01/E02, reutilización D03 explícita, ZIP con revisiones exactas, admisión junto a CF-032 y rechazo de resultados tardíos después del borrado.
