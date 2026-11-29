# Capacidad de red para la publicación progresiva en INT

## Incidente y estado observado

Durante la reversión de la corrida C05 `46212127633`, Cloud Run registró 190
errores de asignación de IP entre las 02:06:24.803395 y las 02:09:21.721450 UTC
del 29 de noviembre de 2026. Todos correspondieron a la revisión restaurada
`clipforge-int-beta-api-00080-sml` en `us-central1` y a la subred
`clipforge-int-base-run`. El mensaje nativo comienza con «Instance failed to
start because of insufficient free IP addresses». A las 02:06:29 UTC, el
workflow ya informaba que la revisión recibía el 100 % del tráfico. La falta de
IP afectó su arranque después de asignarle tráfico. El ensayo de producto que
activó la reversión había fallado por separado. Los registros de red no
identifican la reutilización de 12 s como causa.
[Corrida C05 revertida](https://github.com/AldemaroCruz/ClipForge/actions/runs/46212127633) ·
[Diagnóstico de Direct VPC](https://docs.cloud.google.com/run/docs/configuring/vpc-direct-vpc#troubleshooting)

El portal oficial devolvió el commit `ea2c424bcd17899c1ac292149af8b58791c8bbb8`.
El frontend `clipforge-int-beta-00081-vmm` no tiene interfaz VPC. La API beta
`clipforge-int-beta-api-00082-frx`, la API de Hito A, el worker generación 121
y el migrador beta generación 98 usan Direct VPC con egress para destinos
privados en `clipforge-int-base-run`. Ambas API tienen mínimo 0 y máximo 1
instancia por revisión. Los Jobs del worker y el migrador ejecutan una tarea
por ejecución. Los Jobs de migración y bootstrap de Hito A tienen la misma
interfaz. Sus últimas ejecuciones observadas fueron el 24 de noviembre. La API
de Serverless VPC Access está deshabilitada en el proyecto y ninguno de los
componentes configurados referencia un conector.
[Portal INT](https://clipforge-int-beta-816643438938.us-central1.run.app/environment) ·
[Corrida C05 aceptada](https://github.com/AldemaroCruz/ClipForge/actions/runs/46215010900)

La consulta nativa de Compute a las 12:33:08 UTC del 29 de noviembre registró
36 de 64 direcciones asignadas y 28 libres en `10.80.0.0/26`. El inventario
regional contiene dos reservas `SERVERLESS`, ambas `RESERVED`, que abarcan
`10.80.0.16/28` y `10.80.0.32/28`. En conjunto son 32 direcciones
reservadas. Las otras cuatro asignadas coinciden con la reserva de sistema
de la subred. Los contadores no distinguen cuántas IP usa un contenedor
dentro de cada bloque reservado.
[Utilización de subred en Compute](https://docs.cloud.google.com/compute/docs/reference/rest/v1/subnetworks/get) ·
[Reservas de una subred primaria](https://docs.cloud.google.com/vpc/docs/subnets#unusable-addresses-in-ipv4-subnet-ranges)

## Presupuesto para promoción y reversión

| Demanda prevista | Direcciones de tareas e instancias |
| --- | ---: |
| Instancia de la API beta e instancia de la API de Hito A, a dos IP por instancia | 4 |
| Una revisión candidata y un nuevo arranque de la revisión restaurada, reteniendo las direcciones previas | 4 |
| Tres tareas de creadores activas y hasta dos tandas de tres tareas, terminadas o de aceptación, dentro de la retención | 9 |
| Margen para una ejecución de migración y una comprobación de mantenimiento que pueda solaparse | 2 |
| Total del escenario | 19 |

Este presupuesto representa un escenario acotado. Los tres cupos de trabajo
no equivalen a tres IP del worker. Se observaron dos tandas de tres ejecuciones
que terminaron a las 12:23:27 y a las 12:29:19 UTC, con un intervalo de 5 min
52 s. Direct VPC reserva en bloques de 16 IP. Cada tarea de un Job puede
mantener su dirección 7 min después de terminar. Una revisión de servicio
puede retener sus direcciones hasta 20 min después de reducir a cero. Las
reservas son administradas por Cloud Run y Google no permite borrarlas
manualmente.
[Asignación y retención de IP en Direct VPC](https://docs.cloud.google.com/run/docs/configuring/vpc-direct-vpc#ip_address_allocation) ·
[Consulta de reservas](https://docs.cloud.google.com/run/docs/configuring/vpc-direct-vpc#view-allocated-ip-addresses)

La comprobación de promoción debe poder admitir dos bloques adicionales a
los ya observados, uno para el arranque y el pico de la candidata y otro
para la reversión mientras siga la retención. Es un margen conservador. La
asignación interna que Cloud Run pueda reutilizar dentro de los bloques
observados queda fuera de ese margen. Las 28 IP libres del `/26` no
alcanzan para esos 32 espacios adicionales. Con `/25` hay 128 direcciones
totales y 124 después de la reserva de sistema. Si sigue la ocupación
observada, quedarían 92 libres. El preflight debe releer el rango, las
reservas y la utilización real antes de desplegar. El historial disponible
documenta que la corrida aceptada de C05 eliminó sus proyectos sintéticos y
desactivó sus cuentas; esa limpieza de aplicación no libera las reservas
Direct VPC por sí misma.
[Asignación de IP en Direct VPC](https://docs.cloud.google.com/run/docs/configuring/vpc-direct-vpc#ip_address_allocation) ·
[Recibos de limpieza C05](https://github.com/AldemaroCruz/ClipForge/actions/runs/46215010900/artifacts/15292022594)

## Ampliación aplicada en INT

El 29 de noviembre a las 08:32 de Guatemala se amplió
`clipforge-int-base-run` a `10.80.0.0/25`. Antes de ampliar la subred,
se cambiaron al `/25` las dos reglas `hostssl` de los roles
`clipforge_app` y `clipforge_migrator` en Noble, se validó la recarga de
PostgreSQL y se retiró la clave temporal de OS Login. El firewall Noble
conservó TCP/5432 y su identidad destino. El firewall histórico quedó
en `10.80.0.0/26`.

La lectura de Direct VPC pasó con 36 direcciones asignadas, 92 libres
y cuatro bloques `/28` completos adicionales. Las ejecuciones
`clipforge-int-beta-migrate-c4wqq` y `clipforge-int-worker-npqgh`
comprobaron conexiones TLS 1.3 con `verify-full` a PostgreSQL Noble
`10.80.1.3`. Cloud Run les asignó direcciones `10.80.0.16` y
`10.80.0.32`, respectivamente.
[Intento 1 y control de red](https://github.com/AldemaroCruz/ClipForge/actions/runs/46265340775/artifacts/15315415240) ·
[Intento 2 del mismo SHA](https://github.com/AldemaroCruz/ClipForge/actions/runs/46265340775/attempts/2)

## Procedimiento de ampliación y reversión

La ampliación propuesta mantiene la subred `clipforge-int-base-run` y cambia
su rango primario a `10.80.0.0/25`. La VPC es regional y sólo contiene esta
subred y `clipforge-int-base-postgres` en `10.80.1.0/28`. En la lectura no
hubo rangos secundarios, peerings ni pares BGP. Las dos rutas de subred y
la ruta de salida fueron las únicas rutas de esa VPC. La NAT sólo referencia
la subred de PostgreSQL. El rango nuevo contiene el anterior y no se
superpone con la subred de PostgreSQL. No requiere renombrar la interfaz
de Cloud Run ni mover la VM Nobel `clipforge-int-db01-noble`.
[Expansión de un rango primario](https://docs.cloud.google.com/vpc/docs/create-modify-vpc-networks#expand-subnet)

1. Comprobar en la VM PostgreSQL activa `clipforge-int-db01-noble`
   (`10.80.1.3`) el archivo HBA efectivo y que las reglas de los roles
   `clipforge_app` y `clipforge_migrator` corresponden al `/26` previsto.
   Preservar una preimagen privada. Ajustar sólo el CIDR de esas dos reglas
   `hostssl` a `10.80.0.0/25`, conservando roles, TLS, SCRAM y entradas
   locales. Validar `pg_hba_file_rules`, recargar la configuración y
   comprobar una conexión de cada rol sin reiniciar PostgreSQL.
2. Ampliar la regla activa
   `clipforge-int-db01-noble-postgres-from-run` a `10.80.0.0/25` sin cambiar
   su destino de identidad, protocolo ni puerto TCP/5432. La regla
   `clipforge-int-base-pg-from-run` apunta a la VM histórica
   `10.80.1.2` y conserva `10.80.0.0/26`. Las dos API, el worker,
   el migrador beta y los Jobs de bootstrap y migración de Hito A tienen
   `CLIPFORGE_DATABASE_HOST=10.80.1.3`. La propuesta declarativa
   mantiene el CIDR histórico separado de `var.run_subnet_cidr`.
3. Ampliar el rango primario. La propiedad reside en el estado de Terraform
   `terraform/int/tf-int-01`. La propuesta usa `/25` como valor
   predeterminado de `run_subnet_cidr` y el proveedor fijado llama a
   `expandIpCidrRange` cuando ese campo cambia. El flujo beta posee otro
   estado y sólo referencia el nombre de la subred. La intervención de red,
   si se autoriza, y la reconciliación declarativa usan el alcance de
   fundación indicado más abajo.
4. Volver a medir ocupación y comprobar la conexión privada con
   `sslmode=verify-full`, el migrador y el worker. Registrar los pines
   originales y el margen de red antes de mover tráfico. Si la promoción
   falla, restaurar el tráfico a las revisiones C05 y sus digests de worker
   y migrador, conservar los 12 s de reutilización y comprobar la revisión
   servida desde el portal. La ampliación de rango de GCP es irreversible.
   Tras ampliarlo, conservar su firewall y HBA durante la reversión de la
   aplicación, ya que C05 también puede recibir IP del rango nuevo.
   Volver físicamente a una subred de ese tamaño requeriría desplegar los
   consumidores en otra subred con un CIDR distinto y su propio firewall y
   HBA. El `/26` anterior está contenido en el `/25` y no puede coexistir
   como otra subred.

`admin@ixbalam.studio` tiene autorización efectiva, comprobada por
`testIamPermissions`, para expandir esta subred, actualizar el firewall
Noble y acceder a su VM con IAP, OS Login de administrador y la identidad
de servicio prevista. La intervención del guest puede usar el patrón de
Hito A con clave efímera, pin de host y limpieza de la clave. El preflight
por IAP y OS Login humano inspeccionó el HBA vigente y verificó la retirada
de su clave temporal. El WIF de
Terraform tiene roles de red y firewall en INT. El WIF de despliegue de Cloud
Run tiene otro alcance. La ampliación y la intervención del guest son
operaciones de fundación de INT. Este informe registra observaciones de
lectura y la secuencia propuesta.
[Permisos de expansión](https://docs.cloud.google.com/compute/docs/reference/rest/v1/subnetworks/expandIpCidrRange#iam-permissions) ·
[Permisos de actualización del firewall](https://docs.cloud.google.com/compute/docs/reference/rest/v1/firewalls/patch#iam-permissions) ·
[SSH mediante IAP](https://docs.cloud.google.com/compute/docs/connect/ssh-using-iap) ·
[Proveedor Terraform 8.11.0](https://github.com/hashicorp/terraform-provider-google/blob/v8.11.0/google/services/compute/resource_compute_subnetwork.go)

### Procedimiento de comprobación

El preflight sólo requiere lectura de subred, direcciones y reglas VPC.
Desde la sesión administrativa o el WIF Terraform ya autenticado, pasar
el token por stdin y guardar el JSON en el directorio de reportes de la
corrida, con el trazado de shell apagado.

```bash
gcloud auth print-access-token --quiet |
  python -m scripts.int_progressive_network --report "$DELIVERY_DIR/reports/progressive-network.json"
```

El informe comprueba los dos firewalls por nombre, identidad destino,
protocolo, puerto y CIDR. Cuenta al menos dos bloques `/28` completos
adicionales, excluyendo las IP de sistema y las reservas conocidas. Si
la utilización informa IP sin atribuir, descuenta por prudencia un
bloque completo por cada dirección sin localizar. Con las reservas
observadas en el `/26` quedan 28 direcciones libres repartidas en los
extremos y cero bloques íntegros acreditados. Con las mismas reservas
en el `/25` el límite inferior estimado es cuatro bloques íntegros.

El pin público comprometido en el repositorio puede verse con esta
consulta local. La conexión guest debe reutilizar el alias compuesto
por nombre e ID de la VM y verificar el hash de la línea de
`known_hosts` contra el pin versionado.

```bash
rg -n -A 3 '^NOBLE_HOST_ED25519|^NOBLE_PIN|^INSTANCE(_ID)? *=' \
  scripts/int_hito_a_delivery.py scripts/int_noble_human_access.py
```

El operador de ampliación usa la cuenta humana autorizada, IAP y una
clave efímera de OS Login. Compara la preimagen y preserva propietario
y modo durante un reemplazo atómico. Debe verificar `SHOW hba_file`,
confirmar que cada regla
prevista aparece exactamente una vez y mantener la línea de loopback
`127.0.0.1/32` de Noble. Después del reemplazo, inspeccionar
`pg_hba_file_rules` para comprobar que ambas líneas tienen máscara
`255.255.255.128`, método `scram-sha-256` y cero errores de análisis.
Solicitar `pg_reload_conf()` y comprobar el avance de
`pg_conf_load_time()` con `pg_postmaster_start_time()` intacto. Una
lectura de `pg_hba_file_rules` sólo refleja el archivo en disco.
Si falla la validación antes de expandir la subred, restaurar la
preimagen y recargar. Los diarios originales de bootstrap conservan
los hashes de su propia operación.
[Reglas HBA de PostgreSQL 17](https://www.postgresql.org/docs/17/view-pg-hba-file-rules.html) ·
[Recarga de pg_hba.conf](https://www.postgresql.org/docs/17/auth-pg-hba-conf.html)

Para verificar los dos roles, ejecutar una vez el worker
`clipforge-int-worker` y una vez el migrador `clipforge-int-beta-migrate`
con sus digests y sus opciones de conexión actuales. Un override
`python -c` de sólo lectura puede usar `app.auth_db.get_engine` para
consultar `current_user`, `inet_client_addr()`, `inet_server_addr()`
y `pg_stat_ssl` de su propio PID. Validar el rol esperado, origen
dentro del `/25`, destino `10.80.1.3` y TLS 1.2 o 1.3. El motor
conserva `verify-full` y la CA montada en el Job. Si Google asigna
direcciones de la mitad original, registrar ese alcance. La consulta
no modifica el esquema ni accede a registros de usuarios.

### Coexistencia y reconciliación declarativa

La entrega beta conserva los cinco archivos IaC de la fundación en la
versión `88bb283a211d8887f93f7f0e3120cdb87b5cdbd7`, con los hashes
y la custodia exigidos por los controles históricos. La corrida
`46264526616` registró el rechazo al incorporar esos archivos a la
candidata porque sus bytes diferían de los revisados. El workflow
beta mantiene el preflight protegido de red y usa su propio estado
`terraform/int-beta`. Ese estado no administra la subred ni los
firewalls de fundación.
[Validación de la primera candidata](https://github.com/AldemaroCruz/ClipForge/actions/runs/46264526616/artifacts/15311556488)

La ampliación autorizada puede realizarse como intervención acotada,
con HBA, firewall Noble y subred en ese orden. Debe conservar sus
recibos con estado previo y posterior. Hasta reconciliar el estado
`terraform/int/tf-int-01`, mantener suspendidas las aplicaciones de la
fundación con configuración histórica: proponen el `/26` anterior.
Esto abarca cualquier repetición de la antigua entrega de Hito A cuya
entrada `_variables` fija `/26`. La promoción beta sólo puede avanzar
cuando la lectura nativa confirme el margen necesario y el acceso a
PostgreSQL haya sido comprobado. Una reversión de beta conserva el
`/25` y su acceso a PostgreSQL.

El plan nuevo de reconciliación debe refrescar el estado de fundación
y quedar ligado a la intervención. Antes de aplicarlo, comprobar que
sólo propone las dos actualizaciones in-place siguientes o que
constata esos valores si la intervención ya se ejecutó.

| Dirección del recurso | Cambio esperado |
| --- | --- |
| `google_compute_subnetwork.private["run"]` | `ip_cidr_range` pasa de `10.80.0.0/26` a `10.80.0.0/25`. |
| `google_compute_firewall.noble_postgres_from_run[0]` | `source_ranges` pasa de `["10.80.0.0/26"]` a `["10.80.0.0/25"]`. |

La propuesta recuperable fue validada con 27 tests nativos de
Terraform con proveedor simulado. Conserva la fuente
`10.80.0.0/26` del firewall histórico, deriva el CIDR de la regla
Noble del rango de Run y rechaza un intento de reducir a `/26`.
Puede reconstruirse como `int-direct-vpc-25-767cc42.patch` con esta
selección exacta.

```bash
git diff --full-index --binary --no-ext-diff --output=int-direct-vpc-25-767cc42.patch \
  88bb283a211d8887f93f7f0e3120cdb87b5cdbd7 767cc42f22b71d47e80011eb59c443484fa2401d -- \
  infra/gcp/int-base/main.tf \
  infra/gcp/int-base/tests/contracts.tftest.hcl \
  infra/gcp/int-base/variables.tf \
  infra/gcp/int-demo-a/runtime.tf \
  infra/gcp/int-demo-a/tests/noble-runtime.tftest.hcl
sha256sum int-direct-vpc-25-767cc42.patch
```

El SHA-256 esperado es
`4504cc6bb1ea24aeedd07f14a3347af47f1e83468dc71287596a9d10f560ccc0`.
Los controles y recibos originales conservan las identidades de sus
operaciones históricas. La reconciliación genera evidencias propias.
