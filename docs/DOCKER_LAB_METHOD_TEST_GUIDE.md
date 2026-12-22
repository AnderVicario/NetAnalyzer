# Guía y checklist para añadir tests Docker (`docker-lab/`) de un nuevo método de escaneo

Esta guía complementa a [DISCOVERY_METHOD_GUIDE.md](DISCOVERY_METHOD_GUIDE.md) y describe paso a paso cómo añadir cobertura real en el laboratorio Docker `macvlan` (`docker-lab/`) cuando implementes un nuevo `DiscoveryMethod` en **NetAnalyzer**.

El objetivo es que cualquier método nuevo quede cubierto por:
1. Un dispositivo simulado en red real (`macvlan`) alcanzable desde el móvil físico.
2. Verificación independiente con `nmap` / sondas dentro de `macvlan` (`lab-verifier`).
3. Perfiles JSON nativos importables desde la propia app (`docker-lab/profiles/`).
4. Validación automática en JVM (`LabProfilesValidationTest`), en móvil real (`LabBenchmarkInstrumentedTest`) y obligatoria en local mediante el hook `pre-push` (mientras que GitHub Actions ejecuta solo `ci.yml`).

---

## Arquitectura del laboratorio y flujo de verificación

```text
docker-lab/
├── .env                          # Interfaz padre (enp0s31f6), subred y LAB_IP_RANGE
├── docker-compose.yml            # Servicios simulados (macvlan) + perfil verify (lab-verifier)
├── ground_truth.json             # Verdad conocida: IPs, MACs, TTL, ICMP, puertos y metadatos
├── device/
│   ├── Dockerfile                # Imagen Alpine con python3 y avahi-daemon
│   ├── entrypoint.sh             # Arranque de avahi-daemon (si MDNS_SERVICES) + device_sim.py
│   └── device_sim.py             # Responders TCP, WS-Discovery, SSDP y NetBIOS
├── verifier/
│   ├── Dockerfile                # Imagen Alpine con nmap, nmap-scripts, python3 e iputils
│   └── verify_lab.py             # Suite PASS/FAIL independiente dentro de macvlan
├── profiles/
│   ├── *.json                    # Perfiles nativos compatibles con PreferencesManager.importAdvancedSettings
│   └── expectations.json         # Aserciones por perfil (must_find, must_not_find, etc.)
├── run_benchmark.sh              # Orquestador: unit tests -> Docker -> nmap -> móvil -> reporte -> down
├── format_benchmark_report.py    # Convierte latest_report.json en Markdown + CSV histórico
└── evaluate_phone_scan.py        # Evaluación manual de un escaneo previo vía ADB o JSON exportado
```

Cuando añades un método nuevo (por ejemplo, **`SNMP`** o **`CoAP`**), sigue los pasos siguientes en orden.

---

## Paso 1 — Simular el protocolo en `docker-lab/device/`

### Opción A (recomendada): Responder ligero en Python (`device_sim.py`)
Usa esta opción para protocolos UDP/TCP/multicast sencillos (ej. WS-Discovery, SSDP, NetBIOS, SNMPv1/v2c, CoAP, Reverse DNS).

1. Abre `docker-lab/device/device_sim.py`.
2. Lee las nuevas variables de entorno en `main()` (siguiendo el patrón existente):
   ```python
   enable_snmp = get_env_bool("ENABLE_SNMP", False)
   snmp_community = os.getenv("SNMP_COMMUNITY", "public").strip()
   ```
3. Implementa una función `run_<protocolo>_responder(...)` y lánzala en un `threading.Thread(..., daemon=True)`.

### Opción B: Daemon real en el contenedor (`Dockerfile` + `entrypoint.sh`)
Usa esta opción cuando ya exista un paquete ligero y fiable en Alpine (como se hizo con `avahi` para mDNS).

1. Añade el paquete en `docker-lab/device/Dockerfile` (`apk add --no-cache ...`).
2. Configúralo y arráncalo en segundo plano en `docker-lab/device/entrypoint.sh` condicionado a una variable de entorno (para no activarlo en los contenedores que no lo necesiten).

### Reglas clave para que funcione en `macvlan`
- **Multicast:** haz `sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)` y únete al grupo usando la IP concreta del contenedor (`DEVICE_IP`), no `0.0.0.0`:
  ```python
  mreq = struct.pack("4s4s", socket.inet_aton(MCAST_GROUP), socket.inet_aton(ip))
  sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
  ```
- **Respuestas:** contesta siempre por **unicast** al remitente (`sock.sendto(reply, addr)`), igual que hacen los dispositivos reales.
- **Control de ICMP y TTL:** usa `sysctls` en `docker-compose.yml` (`net.ipv4.ip_default_ttl` y `net.ipv4.icmp_echo_ignore_all: 1`) si quieres validar un dispositivo invisible a ping (como `onvif-camera` o `stealth-web`).
- **Diseña al menos un caso positivo y uno negativo (o flag):**
  - *Ejemplo real (`WSDiscovery`):* `onvif-camera` solo responde cuando la sonda incluye `NetworkVideoTransmitter`. Así un único contenedor sirve para probar tanto `wsd_onvif_on` (debe aparecer) como `wsd_onvif_off` (NO debe aparecer).
  - *Ejemplo para SNMP:* un host con comunidad `public` (detectado por defecto) y otro con comunidad privada o sin SNMP (no debe aparecer).

---

## Paso 2 — Registrar el dispositivo en `docker-compose.yml` y `ground_truth.json`

### 2.1 Elegir una IP libre
En `docker-lab/.env`, `LAB_IP_RANGE` es `192.168.0.192/26` (`.192`–`.255`). Actualmente están asignadas:
- `.221`–`.227`: los 7 dispositivos simulados.
- `.229`: `lab-verifier`.

Antes de asignar una IP nueva (ej. `192.168.0.228` o `192.168.0.230`), comprueba que no la use ningún equipo real de tu LAN:
```bash
nmap -sn 192.168.0.228-235
```

### 2.2 Añadir o actualizar el servicio en `docker-lab/docker-compose.yml`
Puedes **reutilizar un contenedor existente** (si encaja con su rol, ej. habilitar SNMP en `cisco-switch` o `linux-nas`) o **añadir un servicio nuevo**:

```yaml
  snmp-router:
    build: ./device
    container_name: lab-snmp-router
    hostname: snmp-router
    restart: unless-stopped
    mac_address: 02:42:ac:10:00:08
    sysctls:
      net.ipv4.ip_default_ttl: 255
    environment:
      DEVICE_IP: 192.168.0.228
      DEVICE_MAC: 02:42:AC:10:00:08
      DEVICE_HOSTNAME: snmp-router
      TCP_PORTS: 80,443
      ENABLE_SNMP: "true"
      SNMP_COMMUNITY: public
    networks:
      lan_lab:
        ipv4_address: 192.168.0.228
```

### 2.3 Actualizar `docker-lab/ground_truth.json`
Añade o actualiza la entrada correspondiente con los datos exactos esperados:

```json
{
  "name": "snmp-router",
  "ip": "192.168.0.228",
  "mac": "02:42:AC:10:00:08",
  "ttl": 255,
  "icmp": true,
  "expected_ports": [80, 443],
  "protocols": ["ICMP", "TCP", "SNMP"],
  "expected_hostname": "snmp-router",
  "expected_os": "Solaris / AIX / Cisco",
  "expected_model": null,
  "expected_vendor": "Cisco",
  "expected_device_type": null
}
```

---

## Paso 3 — Añadir verificación independiente en `lab-verifier`

Antes de probar la app Android, `lab-verifier` debe confirmar desde dentro de la red `macvlan` que el nuevo protocolo realmente responde bien en red.

1. Si necesitas herramientas CLI adicionales (ej. `net-snmp-tools` para `snmpget`), añádelas en `docker-lab/verifier/Dockerfile`.
2. En `docker-lab/verifier/verify_lab.py`:
   - Añade una función `check_<protocolo>(devices)` que filtre los hosts con `"<PROTOCOLO>" in d["protocols"]`.
   - Siempre que sea posible, valida con **script NSE de `nmap`** (ej. `nmap -sU -Pn -p 161 --script snmp-info <ip>`) y/o una sonda Python directa.
   - Registra el check en la lista `results` dentro de `main()`:
     ```python
     results = [
         ("ICMP/TTL", check_icmp(devices)),
         ("TCP Ports", check_tcp_ports(devices)),
         ("NetBIOS", check_netbios(devices)),
         ("WS-Discovery", check_wsd(devices)),
         ("SSDP/UPnP", check_ssdp(devices)),
         ("mDNS", check_mdns(devices)),
         ("<Protocolo>", check_<protocolo>(devices)),
     ]
     ```
   - Asegúrate de que la función devuelva `True` solo si todos los hosts esperados pasan la comprobación.

---

## Paso 4 — Crear perfiles JSON y expectativas (`docker-lab/profiles/`)

### 4.1 Crear el perfil nativo `<id>_only.json`
El archivo **debe** respetar exactamente el esquema de `PreferencesManager.importAdvancedSettings(...)` (`version: 1`, `active_methods`, `method_params`, `scan_level`), de modo que también pueda importarse manualmente desde la app:

```json
{
  "version": 1,
  "active_methods": ["SNMP"],
  "method_params": {
    "snmp": {
      "community": "public",
      "timeout": "1000"
    }
  },
  "scan_level": "100"
}
```

Si el método tiene un **flag de comportamiento importante** (como `include_onvif` en `WSD`), crea dos perfiles: `<id>_<flag>_on.json` y `<id>_<flag>_off.json`.

### 4.2 Actualizar perfiles agregados existentes
- Añade el ID del método a `active_methods` (y sus parámetros si aplica) en `docker-lab/profiles/all_1000.json`.
- Si el método es multicast, añádelo a `docker-lab/profiles/multicast_only.json`.
- Si el método se incluye en `AUTO` dentro de `ScanService.parseMethods(...)`, revisa `docker-lab/profiles/auto.json` (y sus expectativas).

### 4.3 Actualizar `docker-lab/profiles/expectations.json`
Añade la entrada para tu perfil nuevo (y para cada variante que hayas creado):

```json
{
  "name": "snmp_only",
  "description": "SNMP only with default public community",
  "must_find": ["192.168.0.228"],
  "must_not_find": [
    "192.168.0.221",
    "192.168.0.222",
    "192.168.0.223",
    "192.168.0.224",
    "192.168.0.225",
    "192.168.0.226",
    "192.168.0.227"
  ],
  "check_ports": false,
  "check_metadata": false,
  "check_ttl": false,
  "expected_fields": {
    "192.168.0.228": {
      "hostname": "snmp-router",
      "vendor": "Cisco"
    }
  },
  "max_duration_sec": 60
}
```

> **Importante:** si añadiste una **IP nueva** al laboratorio (ej. `.228`), repasa las listas `must_find` y `must_not_find` de **todos** los perfiles existentes en `expectations.json` (`all_1000`, `auto`, `icmp_only`, `tcp_only`, `wsd_onvif_on`, `wsd_onvif_off`, `multicast_only`) para que no se produzcan falsos fallos por *unexpected IP*.

---

## Paso 5 — Revisar Gradle y tests automatizados

En la mayoría de los casos **no necesitas tocar código Java ni Gradle** para añadir un perfil nuevo:

- `syncLabBenchmarkAssets` en [app/build.gradle.kts](../app/build.gradle.kts) copia automáticamente `docker-lab/ground_truth.json` y `docker-lab/profiles/*.json` al sourceSet `androidTest` (nunca al APK de producción).
- [LabProfilesValidationTest.java](../app/src/test/java/com/av19/netanalyzer/utils/LabProfilesValidationTest.java) recorre automáticamente todos los perfiles de `expectations.json` y valida que existan y pasen `PreferencesManager.importAdvancedSettings(...)`.
- [LabBenchmarkInstrumentedTest.java](../app/src/androidTest/java/com/av19/netanalyzer/LabBenchmarkInstrumentedTest.java) ejecuta automáticamente todos los perfiles (o solo el indicado con `-Pprofile=<nombre>`).

Solo necesitas editar `LabBenchmarkInstrumentedTest.java` si tu método añade un campo nuevo de primer nivel en `DeviceInfo` (fuera de `hostname`, `os`, `model`, `vendor`, `mac` y `extraDetails`). En ese caso, añádelo al `switch` de `extractDeviceField(...)`.

---

## Paso 6 — Actualizar documentación y `ci.yml`

1. Actualiza las tablas de dispositivos y perfiles en [docker-lab/README.md](../docker-lab/README.md).
2. Los nuevos archivos Python/JSON en `docker-lab/` y los perfiles listados en `expectations.json` se validan automáticamente tanto en local (`pre-push`) como en [.github/workflows/ci.yml](../.github/workflows/ci.yml) (no hace falta configurar ningún workflow self-hosted).

---

## Paso 7 — Flujo de ejecución y depuración

Ejecuta estas comprobaciones en orden:

1. **Validar sintaxis Python y JSON (rápido, sin Docker):**
   ```bash
   python3 -m py_compile docker-lab/device/device_sim.py docker-lab/verifier/verify_lab.py docker-lab/format_benchmark_report.py docker-lab/evaluate_phone_scan.py
   python3 -c "import glob, json; [json.load(open(f)) for f in glob.glob('docker-lab/**/*.json', recursive=True)]; print('JSON OK')"
   ```
2. **Validar los perfiles en JVM (incluye `LabProfilesValidationTest`):**
   ```bash
   ./gradlew testDebugUnitTest -Dorg.gradle.java.home=/usr/lib/jvm/java-21-openjdk
   ```
3. **Reconstruir contenedores y verificar con `lab-verifier` (`nmap`):**
   ```bash
   docker compose -f docker-lab/docker-compose.yml up -d --build
   docker compose -f docker-lab/docker-compose.yml --profile verify run --rm --build lab-verifier
   ```
4. **Probar primero solo el perfil nuevo en el móvil (rápido):**
   ```bash
   ./gradlew labBenchmark -Pprofile=<nuevo_perfil> -PskipUnitTests=true -PskipNmap=true
   ```
   *(O directamente `./docker-lab/run_benchmark.sh --profile <nuevo_perfil> --skip-unit-tests --skip-nmap`.)*
5. **Ejecutar la regresión completa de todos los perfiles:**
   ```bash
   ./gradlew labBenchmark
   ```
   Revisa el resultado generado en `docker-lab/reports/latest_report.md` (y el histórico en `docker-lab/reports/history.csv`).

### Problemas frecuentes

| Síntoma | Causa probable | Solución |
|---|---|---|
| No puedo hacer `ping` a los contenedores desde el PC host | Limitación estándar de `macvlan` en Linux (el host no alcanza sus propias interfaces hijas) | Verifica siempre desde `lab-verifier` (dentro de `macvlan`) o desde el móvil con `adb shell ping` |
| `nmap -sn -PE` marca como *Up* un host que bloquea ICMP | Dentro de la misma LAN, `nmap` con root hace ARP ping por defecto | Añade `--disable-arp-ping` al comando ICMP en `verify_lab.py` |
| `lab-verifier` ve el dispositivo, pero el móvil Android no | Aislamiento de clientes Wi-Fi (*AP Isolation*) o filtrado multicast del dispositivo Android | Prueba `adb shell ping <ip>` desde el móvil; si hay ping pero falta multicast, considera usar `WifiManager.MulticastLock` |
| Perfil existente falla por *Unexpected IP found* | Se añadió un contenedor nuevo sin actualizar `must_not_find`/`must_find` en otros perfiles | Revisa y actualiza todas las entradas de `docker-lab/profiles/expectations.json` |
| `testDebugUnitTest` falla en `LabProfilesValidationTest` | El ID del método aún no está en `validMethods` de `PreferencesManager` o el JSON tiene sintaxis/tipos erróneos | Añade el ID en `PreferencesManager.importAdvancedSettings(...)` y revisa que `scan_level` sea string (`"100"`, `"500"` o `"1000"`) |
| `docker-lab/reports/latest_report.json` vacío o ausente | El test no llegó a emitir el log `LAB_BENCHMARK_REPORT` (crash previo o app sin permisos) | Revisa la salida de `connectedDebugAndroidTest` y prueba `adb logcat -d -s LAB_BENCHMARK_REPORT:I` |

---

## Checklist rápida para PR / revisión

- [ ] Responder/daemon del protocolo añadido en `docker-lab/device/` (`device_sim.py` o `Dockerfile` + `entrypoint.sh`).
- [ ] Al menos un caso positivo y un caso negativo/control (o flag on/off) diseñados para validar precisión.
- [ ] IP estática libre comprobada y servicio configurado en `docker-lab/docker-compose.yml` (`macvlan`, `mac_address`, `sysctls`, `env`).
- [ ] `docker-lab/ground_truth.json` actualizado con los valores esperados exactos.
- [ ] `check_<protocolo>(devices)` añadido en `docker-lab/verifier/verify_lab.py` y registrado en `main()` (y herramientas añadidas en `verifier/Dockerfile` si aplicaba).
- [ ] Perfil(es) JSON `<id>_only.json` (y variantes de flags si existen) creados en `docker-lab/profiles/` siguiendo el formato nativo de `importAdvancedSettings`.
- [ ] Perfiles agregados actualizados (`all_1000.json`, y `auto.json` / `multicast_only.json` si corresponde).
- [ ] `docker-lab/profiles/expectations.json` actualizado (incluyendo `must_find`/`must_not_find` en perfiles existentes si hay una IP nueva).
- [ ] `LabBenchmarkInstrumentedTest.java` revisado si se añadió un campo nuevo en `DeviceInfo`.
- [ ] `docker-lab/README.md` actualizado con los nuevos dispositivos y perfiles.
- [ ] Sintaxis Python/JSON validada (también cubierta por `.github/workflows/ci.yml`).
- [ ] `./gradlew testDebugUnitTest` en verde (incluye `LabProfilesValidationTest`).
- [ ] `lab-verifier` (`nmap`) en verde para todas las categorías.
- [ ] `./gradlew labBenchmark -Pprofile=<nuevo_perfil>` y regresión completa `./gradlew labBenchmark` en verde en móvil físico.
