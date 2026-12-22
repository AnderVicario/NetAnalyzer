# Guía para implementar nuevos métodos de descubrimiento (`DiscoveryMethod`)

Esta guía describe paso a paso todo lo necesario para añadir un nuevo método de escaneo a **NetAnalyzer**, desde la implementación del protocolo hasta su integración en la interfaz, la configuración persistente, los tests unitarios y la validación en red real.

Toma como implementación de referencia **`WSDiscovery`** (`app/src/main/java/com/av19/netanalyzer/discovery/WSDiscovery.java`).

---

## Requisitos previos y restricciones en Android (sin root)

El objetivo del proyecto es funcionar **sin privilegios de root** (Android API 26+ como referencia funcional; `minSdk = 24` en Gradle). Antes de diseñar el método, verifica que sea viable dentro de estas restricciones:

- **Viable sin root:**
  - `DatagramSocket` / `MulticastSocket` en puertos efímeros o `>= 1024` (ej. SSDP, WS-Discovery, NetBIOS, SNMP, Reverse DNS, CoAP).
  - `Socket` / `SocketChannel` (Java NIO) para sondeos TCP.
  - `OkHttp3` para peticiones HTTP/HTTPS locales (descripciones XML, banners).
  - `NsdManager` para servicios DNS-SD/mDNS gestionados por el sistema.
- **NO viable sin root:**
  - Raw sockets (`AF_PACKET`, `SOCK_RAW`): descarta LLDP, CDP, ARP directo o TCP SYN stealth.
  - `bind()` a puertos privilegiados (`< 1024`, ej. DHCP cliente en UDP 68).
  - Lectura de `/proc/net/arp` en Android 10+ (API 29+).
- **Permisos existentes en `app/src/main/AndroidManifest.xml`:**
  - Ya están declarados `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`, `CHANGE_WIFI_MULTICAST_STATE`, `ACCESS_FINE_LOCATION`, `ACCESS_COARSE_LOCATION`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_DATA_SYNC` y `POST_NOTIFICATIONS`.
  - Si el nuevo método añade un permiso no listado (evitarlo si no es imprescindible), habrá que declararlo y gestionarlo en tiempo de ejecución.
- **Nota sobre `MulticastLock`:** algunos dispositivos Android filtran tráfico multicast/broadcast en Wi-Fi para ahorrar batería. Si tu método depende de UDP multicast y notas pérdidas en hardware real, considera adquirir/liberar un `WifiManager.MulticastLock` durante el descubrimiento (el permiso `CHANGE_WIFI_MULTICAST_STATE` ya está presente).

---

## Paso 1 — Implementar la interfaz `DiscoveryMethod`

Crea la clase en:

```text
app/src/main/java/com/av19/netanalyzer/discovery/<Nombre>Discovery.java
```

### Contrato de la interfaz

```java
public interface DiscoveryMethod {
    String getName();

    List<DeviceInfo> discover(NetworkInfo network, CancellationToken token, ProgressCallback callback);
}
```

### Convenciones recomendadas

1. **Nombre del método (`getName()`):**
   - Devuelve una etiqueta legible para UI/logs y notificaciones (ej. `"WS-Discovery"`, `"SSDP"`, `"NetBIOS"`).
2. **Patrón de constructores (producción + tests):**
   - Constructor con `Context` para producción (almacena `context.getApplicationContext()` para evitar fugas de memoria).
   - Constructores sin `Context` que reciban los parámetros explícitamente para poder probar la clase con JUnit 4 puro sin Robolectric ni Android runtime.
   ```java
   public WSDiscovery(Context context) { ... }
   public WSDiscovery() { this(DEFAULT_TIMEOUT_TOTAL_MS, DEFAULT_SOCKET_TIMEOUT_MS, DEFAULT_PROBE_DELAY_MS, true); }
   public WSDiscovery(int timeoutTotalMs, int socketTimeoutMs, int probeDelayMs, boolean includeOnvif) { ... }
   ```
3. **Lectura y validación de parámetros:**
   - Cuando `context != null`, lee los parámetros desde `PreferencesManager(context).getMethodParam("<id_minusculas>", "<param>", String.valueOf(defaultVal))`.
   - Valida siempre los enteros con `NetUtils.parseIntOrDefault(valueStr, defaultVal, minVal, maxVal)` usando las cotas de `R.integer.*`.
   - Para booleanos usa `Boolean.parseBoolean(pm.getMethodParam("<id_minusculas>", "<param>", "true"))`.
4. **Cancelación cooperativa (`CancellationToken`):**
   - Comprueba `token != null && token.isCancelled()` al entrar en `discover(...)`, antes de cada envío de sonda y en cada iteración del bucle de lectura/escaneo.
   - Si ya llega cancelado, devuelve inmediatamente una lista vacía sin abrir sockets ni hilos.
5. **Reporte de progreso y hallazgos (`ProgressCallback`):**
   - Comprueba siempre `callback != null`.
   - Reporta progreso entero en el rango `0..100` solo cuando cambie respecto al último valor enviado (`currentProgress != lastProgress`) para evitar saturar el `LiveData` y la notificación del `ScanService`.
   - Llama a `callback.onProgress(100, null)` al finalizar el método.
   - Notifica dispositivos conforme aparecen mediante `callback.onDeviceFound(device)`.
6. **Limpieza de recursos y concurrencia:**
   - Cierra siempre `DatagramSocket` / `MulticastSocket` / `Socket` en un bloque `finally`.
   - Si usas `ExecutorService`, llama a `shutdown()` / `shutdownNow()` al terminar o cancelar.
   - Si varios hilos escriben en colecciones internas, usa estructuras thread-safe (`ConcurrentHashMap`, listas sincronizadas).
7. **Seguridad en el parseo de respuestas de red:**
   - Las respuestas provienen de dispositivos arbitrarios de la LAN y deben tratarse como datos no confiables.
   - **XML (SOAP/UPnP/etc.):** habilita `setNamespaceAware(true)` y desactiva DTD/XXE defensivamente (`disallow-doctype-decl`, `external-general-entities`, `external-parameter-entities`, `load-external-dtd`, `setXIncludeAware(false)`, `setExpandEntityReferences(false)`), envolviendo cada `setFeature` en `try/catch (Exception ignored)` para compatibilidad entre el parser de Android y Xerces en JVM.
   - **Protocolos binarios (UDP/TCP):** comprueba siempre las longitudes y `remaining()`/`available()` antes de leer arrays o avanzar cursores.
   - **URLs / strings / cabeceras:** decodifica y recorta de forma segura sin lanzar excepciones hacia arriba.

---

## Paso 2 — Poblado de `DeviceInfo` y sistema de prioridades (`PriorityValue`)

Los resultados de todos los métodos se fusionan en `ListDeviceInfo` (`app/src/main/java/com/av19/netanalyzer/data/ListDeviceInfo.java`) usando la dirección **IP** como clave primaria.

### Escala actual de prioridades

Los campos `hostname`, `os` y `model` usan `DeviceInfo.PriorityValue(int priority, String value)`. En caso de conflicto, **prevalece la prioridad estrictamente mayor** (`new > existing`):

| Prioridad | Campo(s) | Fuentes actuales |
|---:|---|---|
| `-1` | `os` | `FingerprintManager` (heurística por TTL) |
| `0` | `hostname`, `model` | `MDNSDiscovery` |
| `0` | `os` | `SSDPDiscovery` (cabecera `SERVER` sin procesar) |
| `0` | `hostname`, `model`, `os` | `WSDiscovery` (`Types` / `Scopes`) |
| `1` | `hostname` | `NetBIOSDiscovery` |
| `1` | `hostname`, `os`, `model` | `SSDPDiscovery` (enriquecimiento IA vía OpenRouter) |

### Reglas de fusión para el resto de campos (sin `PriorityValue`)

- `mac`: se establece solo si la existente está vacía.
- `vendor`: se establece si está vacío (ten cuidado: actualmente `ListDeviceInfo.merge` sobrescribe `vendor` si llega una `mac` nueva aunque `newDevice.getVendor()` sea `null`).
- `ttl`: se conserva el valor **menor**.
- `openPorts`: unión ordenada sin duplicados.
  - **Importante:** en `NetworkScanner.scanPorts(...)` actualmente se hace `device.setOpenPorts(openPorts)` sobrescribiendo los puertos descubiertos previamente por métodos como `WSDiscovery` o `SSDPDiscovery`. Tenlo en cuenta si tu método aporta puertos fuera del `top100`/`500`/`1000`.
- `isCurrent`, `isGateway`, `isDNS`: OR lógico (`true` prevalece). Los asigna `FingerprintManager.enrichDevice(...)`.
- `extraDetails`: fusión por clave en un `HashMap<String, String>` (sobrescribe si coincide la clave). Usa prefijos claros para las claves específicas del protocolo (ej. `WSD_TYPES`, `WSD_SCOPES`, `WSD_XADDRS`, `WSD_ENDPOINT`, `device_type`).

### Buenas prácticas al rellenar `DeviceInfo`

- **Normaliza la MAC** al formato `AA:BB:CC:DD:EE:FF` en mayúsculas y descarta valores inválidos o `00:00:00:00:00:00`.
- **No asignes valores vacíos ni genéricos** (`""`, `"Unknown"`, `"Desconocido"`): un `PriorityValue` vacío con mayor prioridad puede pisar un dato válido de menor prioridad.
- **Evita mutar instancias ya entregadas a `onDeviceFound(...)`:** si un mismo dispositivo envía varias respuestas (ej. múltiples `ProbeMatch` o una segunda fase de enriquecimiento), pasa un objeto nuevo o vuelve a invocar la fusión en `ListDeviceInfo` para que no se salte la lógica de prioridades ni genere inconsistencias entre hilos.

---

## Paso 3 — Registrar el método en `ScanService`

Edita `app/src/main/java/com/av19/netanalyzer/service/ScanService.java`:

1. **Importar la clase:**
   ```java
   import com.av19.netanalyzer.discovery.<Nombre>Discovery;
   ```
2. **Instanciarla en `startScan(...)`:** añade un `case` con el identificador en mayúsculas (ej. `"WSD"`):
   ```java
   case "<ID>":
       networkScanner.addMethod(new <Nombre>Discovery(this));
       break;
   ```
3. **Aceptarla en `parseMethods(...)`:**
   - **Obligatorio:** añadir `trimmed.equals("<ID>")` en el bucle que parsea métodos explícitos.
   - **Decisión de diseño:** incluir `methods.add("<ID>");` en el bloque `AUTO` y en el bloque *fallback* (cuando `methods.isEmpty()`) si debe ejecutarse por defecto.

> **Nota de estado interno:** el identificador corto en mayúsculas (`"WSD"`, `"SSDP"`, `"NETBIOS"`, `"MDNS"`, `"ICMP"`, `"TCP"`, `"ARP"`) debe ser **exactamente el mismo** en `ScanService`, `PreferencesManager`, `AdvancedSettingsBottomSheet` y `MethodConfigDialogFragment`. Para la clave de parámetros en `PreferencesManager` se usa el mismo identificador en minúsculas (`"wsd"`, `"ssdp"`, `"icmp"`, `"tcp"`).

---

## Paso 4 — Registrar el método en `PreferencesManager` (Exportar / Importar)

Edita `app/src/main/java/com/av19/netanalyzer/utils/PreferencesManager.java`:

En `importAdvancedSettings(String jsonString)`, añade `"<ID>"` a `validMethods`:

```java
List<String> validMethods = Arrays.asList("AUTO", "ARP", "TCP", "ICMP", "MDNS", "SSDP", "NETBIOS", "WSD", "<ID>");
```

Si omites este paso, la app rechazará cualquier configuración exportada/importada que incluya el nuevo método.

*(Opcional)* Ten en cuenta que `importAdvancedSettings` limita `method_params` a 50 entradas de nivel superior (una por método) y el JSON total a 100 KB; añadir un nuevo método entra holgadamente en esos límites.

---

## Paso 5 — Integrar en la interfaz de usuario (Ajustes avanzados)

### 5.1 Recursos de valores (`integers.xml`)

Edita `app/src/main/res/values/integers.xml` definiendo `default`, `min` y `max` para cada parámetro numérico:

```xml
<!-- Parámetros <Nombre> -->
<integer name="<id>_timeout_total_default">5000</integer>
<integer name="<id>_timeout_total_min">1000</integer>
<integer name="<id>_timeout_total_max">30000</integer>
```

### 5.2 Recursos de texto (los 3 idiomas)

Añade la etiqueta del botón y los textos de cada campo de configuración en **los tres archivos**:

- `app/src/main/res/values/strings.xml` (inglés / por defecto)
- `app/src/main/res/values-es/strings.xml` (español)
- `app/src/main/res/values-eu/strings.xml` (euskera)

Claves mínimas recomendadas:
- `<string name="<id>">...</string>` (etiqueta corta del botón en la matriz de 3 columnas).
- `<string name="<id>_<param>_hint">...</string>` o `<string name="<id>_<param>_label">...</string>` para cada parámetro configurable.

### 5.3 Botón en el BottomSheet de ajustes avanzados

Edita `app/src/main/res/layout/layout_advanced_settings.xml` y añade un `MaterialButton` dentro de `@+id/grid_methods`:

```xml
<com.google.android.material.button.MaterialButton
    android:id="@+id/btn_method_<id>"
    style="@style/Widget.App.MethodButton"
    android:layout_width="0dp"
    android:layout_height="wrap_content"
    android:layout_columnWeight="1"
    android:layout_margin="4dp"
    android:checkable="true"
    android:text="@string/<id>" />
```

### 5.4 Enlazar el botón en `AdvancedSettingsBottomSheet`

Edita `app/src/main/java/com/av19/netanalyzer/ui/home/AdvancedSettingsBottomSheet.java`:

1. Buscar la vista: `MaterialButton btn<Nombre> = v.findViewById(R.id.btn_method_<id>);`
2. Incluirlo en `methodButtons = Arrays.asList(..., btn<Nombre>);`
3. Si tiene menú de configuración:
   - Añadir tooltip bajo la guarda de versión:
     ```java
     if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
         btn<Nombre>.setTooltipText(getString(R.string.adv_settings_long_press));
     }
     ```
   - Asociar el listener de pulsación larga: `btn<Nombre>.setOnLongClickListener(longClickListener);`
4. Mapear el ID al string en `getMethodNameFromButton(MaterialButton btn)`:
   ```java
   if (id == R.id.btn_method_<id>) return "<ID>";
   ```

---

## Paso 6 — Crear el menú de configuración específico del método

### 6.1 Layout del diálogo

Crea `app/src/main/res/layout/dialog_<id>_config.xml` siguiendo el estilo de `dialog_ssdp_config.xml`, `dialog_icmp_config.xml` y `dialog_wsd_config.xml`:

- Contenedor raíz `LinearLayout` vertical con `android:padding="16dp"`.
- Para campos numéricos: `TextView` con `android:alpha="0.7"` y `android:textColor="?attr/colorOnSurface"` + `EditText` con `android:background="@drawable/edit_text_border"`, `android:inputType="number"`, `android:padding="12dp"` y `android:hint="@integer/<id>_<param>_default"`.
- Para opciones booleanas: fila `LinearLayout` horizontal con `TextView` (`layout_weight="1"`) y `androidx.appcompat.widget.SwitchCompat` (misma convención que `settings_item.xml` y `dialog_wsd_config.xml`, evitando `MaterialSwitch` para mantener consistencia visual).

### 6.2 Wiring en `MethodConfigDialogFragment`

Edita `app/src/main/java/com/av19/netanalyzer/ui/home/MethodConfigDialogFragment.java`:

1. **`createConfigView(String methodName, Context context)`:**
   ```java
   case "<ID>":
       return LayoutInflater.from(context).inflate(R.layout.dialog_<id>_config, null);
   ```
2. **`loadConfigValues(String methodName, View view)`:**
   - Leer los defaults de `R.integer.<id>_*_default`.
   - Cargar cada valor desde `pm.getMethodParam("<id>", "<param>", defaultValue)` en su `EditText` o `SwitchCompat`.
3. **`saveConfigValues(String methodName, View view)`:**
   - Guardar cada campo en `pm.setMethodParam("<id>", "<param>", value)` (convirtiendo booleanos con `String.valueOf(switchView.isChecked())`).

*(Si el método necesita listas dinámicas como pares puerto/timeout en `TCP`, sigue el patrón de `setupTcpConfig` y excluye el método de `loadConfigValues` en `onCreateView`.)*

---

## Paso 7 — Tests unitarios y verificación end-to-end

### 7.1 Tests unitarios del algoritmo (sin red)

Crea `app/src/test/java/com/av19/netanalyzer/discovery/<Nombre>DiscoveryTest.java`.

Para que se ejecuten rápido y sin Robolectric, mantén los helpers de construcción de sondas/paquetes y de parseo como métodos **`static` package-private** libres de llamadas a `android.util.Log`.

Cobertura mínima esperada:
- `getName()` devuelve el nombre esperado.
- Construcción de las peticiones/sondas (formato válido, campos obligatorios, identificadores únicos si aplica).
- Flags de configuración (ej. `buildProbes(true)` vs `buildProbes(false)` en `WSDiscoveryTest`).
- Parseo y mapeo a `DeviceInfo` para al menos 2–3 perfiles reales de dispositivo (hostname, OS, modelo, vendor, MAC normalizada, puertos abiertos, `extraDetails`, prioridades).
- Entradas `null`, vacías, truncadas o malformadas (deben devolver `null`/ignorar sin lanzar excepciones).
- `discover(...)` con un `CancellationToken` ya cancelado devuelve lista vacía de inmediato.

### 7.2 Test de persistencia en `PreferencesManagerTest`

En `app/src/test/java/com/av19/netanalyzer/utils/PreferencesManagerTest.java`, añade un test verificando que `importAdvancedSettings(...)` acepta `"<ID>"` en `active_methods` y conserva todos sus parámetros en `method_params["<id>"]`.

### 7.3 Ejecución de la suite de tests

```bash
./gradlew testDebugUnitTest
```

> **Nota de entorno:** si el JDK por defecto del sistema no es compatible con Gradle 8.13 (por ejemplo JDK 27), ejecuta indicando JDK 21:
> ```bash
> ./gradlew testDebugUnitTest -Dorg.gradle.java.home=/usr/lib/jvm/java-21-openjdk
> ```

### 7.4 Verificación en red real con `docker-lab/`

Los tests unitarios no validan sockets multicast en Android, timeouts reales en Wi-Fi ni la interacción paralela entre métodos. El repositorio incluye un laboratorio Docker con `macvlan` en `docker-lab/` (ver `docker-lab/README.md`):

1. Añade un servicio/responder que implemente el nuevo protocolo en `docker-lab/docker-compose.yml` (o habilítalo en uno existente) y actualiza `docker-lab/ground_truth.json` con los datos esperados (IP, MAC, puertos, hostname, OS, etc.).
2. Levanta el laboratorio y verifica detectabilidad desde la red `macvlan`:
   ```bash
   docker compose -f docker-lab/docker-compose.yml up -d --build
   docker compose -f docker-lab/docker-compose.yml --profile verify run --rm lab-verifier
   ```
3. Lanza el escaneo desde un móvil físico conectado al mismo Wi-Fi y evalúa precisión/recall contra el *ground truth*:
   ```bash
   python3 docker-lab/evaluate_phone_scan.py
   ```
   *(O con `--file scan_export.json` si exportaste el historial desde la app).*

Para añadir un nuevo responder, perfil JSON, verificación `nmap` y cobertura en el pipeline automatizado (`./gradlew labBenchmark` y el hook `pre-push`), consulta [DOCKER_LAB_METHOD_TEST_GUIDE.md](DOCKER_LAB_METHOD_TEST_GUIDE.md).

### 7.5 Documentación

Actualiza la lista de métodos soportados en `README.md` y `README.es.md` (y, si aplica, `docker-lab/README.md`).

---

## Checklist rápido de implementación / PR

- [ ] `<Nombre>Discovery.java` implementado en `discovery/` siguiendo `DiscoveryMethod`.
- [ ] Constructores con `Context` (producción) y sin `Context` (tests unitarios).
- [ ] Parámetros leídos de `PreferencesManager` y validados con `NetUtils.parseIntOrDefault`.
- [ ] `CancellationToken`, `ProgressCallback` (`0..100` sin repetidos) y cierre de recursos en `finally`.
- [ ] Parseo seguro (XXE desactivado en XML, validación de límites en binario, sin datos vacíos/`"Unknown"`).
- [ ] Prioridades `PriorityValue` coherentes y MAC normalizada (`AA:BB:CC:DD:EE:FF`).
- [ ] Registrado en `ScanService.java` (`startScan` y `parseMethods`, definiendo si entra en `AUTO`).
- [ ] Añadido a `validMethods` en `PreferencesManager.java` (`importAdvancedSettings`).
- [ ] Límites `default`/`min`/`max` añadidos en `res/values/integers.xml`.
- [ ] Strings añadidos en `values/strings.xml`, `values-es/strings.xml` y `values-eu/strings.xml`.
- [ ] Botón añadido en `res/layout/layout_advanced_settings.xml`.
- [ ] Botón enlazado en `AdvancedSettingsBottomSheet.java` (`methodButtons`, tooltip API 26+, long-click, `getMethodNameFromButton`).
- [ ] Layout `res/layout/dialog_<id>_config.xml` creado (usando `SwitchCompat` para booleanos).
- [ ] Casos añadidos en `MethodConfigDialogFragment.java` (`createConfigView`, `loadConfigValues`, `saveConfigValues`).
- [ ] `<Nombre>DiscoveryTest.java` creado con tests de construcción, parseo, malformados, flags y cancelación.
- [ ] Test de `importAdvancedSettings` añadido en `PreferencesManagerTest.java`.
- [ ] `./gradlew testDebugUnitTest` ejecutado con 0 fallos.
- [ ] *(Recomendado)* Validado en dispositivo físico contra `docker-lab/` y evaluado con `evaluate_phone_scan.py`.
- [ ] `README.md` y `README.es.md` actualizados.
