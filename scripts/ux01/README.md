# Prototipo local UX01

Abrí la carpeta `prototipo` del paquete entregado. Desde esa carpeta, serví los archivos en loopback:

```powershell
py -m http.server 8870 --bind 127.0.0.1
```

En el navegador abrí [Proyectos](http://127.0.0.1:8870/#proyectos). Para probar un clip que llega tarde, abrí **Cruce de la ciudad**, elegí su primer clip, editá el texto y pulsá **Simular llegada de otro clip**. **Ver biblioteca vacía** y **Restaurar ejemplos** reinician el escenario local.

Este directorio versiona la interfaz. El paquete incluye `assets/` con muestras licenciadas de procedencia y hash comprobados. La vista previa tipográfica usa la fuente de INT. Los archivos de video y ZIP del paquete están vinculados a las salidas de muestra. Los borradores y sus fichas de exportación se guardan localmente en este navegador. Las transiciones simuladas quedan identificadas en la pantalla.

[Mapa, auditoría y sistema visual](../../docs/UX-00-01.md)
