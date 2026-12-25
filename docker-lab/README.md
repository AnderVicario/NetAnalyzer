# Laboratorio Docker (`macvlan`) para NetAnalyzer

Entorno de simulación con 10 dispositivos "reales" en la LAN local (`192.168.0.221`–`192.168.0.228`, `.230`–`.231`) usando Docker `macvlan`, accesible directamente desde un móvil físico conectado al mismo Wi-Fi.

## Dispositivos simulados

| Dispositivo | IP | MAC | TTL | ICMP | Puertos TCP | Protocolos |
|---|---|---|---:|---:|---|---|
| `win-workstation` | `192.168.0.221` | `02:42:AC:10:00:01` | 128 | Sí | 445, 3389, 5357 | ICMP, TCP, NetBIOS (`WORKSTATION-01`), WSD (`pub:Computer`) |
| `onvif-camera` | `192.168.0.222` | `02:42:AC:10:00:02` | 64 | **No** | 80, 554, 8080 | TCP, WSD ONVIF (`NetworkVideoTransmitter`, solo si `include_onvif=true`), HTTP `405`→`GET` en `:8080` |
| `wsd-printer` | `192.168.0.223` | `02:42:AC:10:00:03` | 64 | Sí | 80, 443, 631, 9100 | ICMP, TCP, WSD (`PrintDeviceType`), mDNS (`_ipp._tcp`, `_http._tcp`), HTTPS autofirmado en `:443` |
| `smart-tv` | `192.168.0.224` | `02:42:AC:10:00:04` | 64 | Sí | 23, 8008, 8443 | ICMP, SSDP (`MediaRenderer:1`, `dial:1`, XML Sony `BRAVIA-XR-55`), mDNS (`_googlecast._tcp`), Telnet silencioso Denon/Marantz AVR en `:23`, HTTPS autofirmado en `:8443` |
| `linux-nas` | `192.168.0.225` | `02:42:AC:10:00:05` | 64 | Sí | 22, 80, 443, 445, 5000 | ICMP, TCP, OpenSSH real (`publickey` + banner) en `:22`, HTTP `HEAD 200` en `:80`, HTTPS autofirmado en `:443`, mDNS (`_smb`, `_ssh`, `_http`), SSDP (`ContentDirectory:1`), NetBIOS (`SYNOLOGY-NAS`), SNMPv1 (`labprivate`), Reverse DNS (`PTR` UDP 53) |
| `cisco-switch` | `192.168.0.226` | `02:42:AC:10:00:06` | **255** | Sí | 22, 23, 80, 443 | ICMP (TTL=255), TCP, OpenSSH real (`publickey`+`password`) en `:22`, Telnet IAC + ANSI + `Username:` en `:23`, HTTPS autofirmado en `:443`, SNMPv2c/v1 (`public`) |
| `stealth-web` | `192.168.0.227` | `02:42:AC:10:00:07` | 64 | **No** | 80, 443 | **Solo TCP** (control), HTTP `301` → `https://` en `:80`, HTTPS autofirmado en `:443` |
| `android-phone` | `192.168.0.228` | `02:42:AC:10:00:08` | 64 | Sí | — | ICMP, mDNS Quick Share (`_FC9F5ED42C8A._tcp`, nombre opaco `I1hDTUz8n14AAA` + TXT `n`) |
| `apple-iphone` | `192.168.0.230` | `02:42:AC:10:00:09` | 64 | **No** | — | mDNS `_companion-link._tcp` (ignora `_services._dns-sd._udp.local`, TXT `rpMd=iPhone16,1`) |
| `silent-ipad` | `192.168.0.231` | `02:42:AC:10:00:0A` | 64 | **No** | — | mDNS **solo Reverse `PTR`** (`.in-addr.arpa` -> `iPad-de-Lab.local`) |

## Uso

### 1. Configurar `.env` y levantar el laboratorio
En un clon nuevo, copia la plantilla y ajusta tu interfaz de red / subred si hace falta:
```bash
cp docker-lab/.env.example docker-lab/.env
```
Luego levanta el laboratorio:
```bash
docker compose -f docker-lab/docker-compose.yml up -d --build
```

### 2. Verificar detectabilidad con `nmap` (desde dentro de `macvlan`)
En Linux, el host no puede comunicarse directamente con sus propios contenedores `macvlan`. Para verificar los 10 dispositivos con `nmap` y sondas reales:
```bash
docker compose -f docker-lab/docker-compose.yml --profile verify run --rm lab-verifier
```

### 3. Probar desde el móvil y medir eficiencia
1. Abre **NetAnalyzer** en el móvil conectado al Wi-Fi de la misma LAN.
2. Lanza un escaneo (`AUTO` o seleccionando métodos concretos como `WSD`, `TCP`, etc.).
3. Evalúa el último escaneo automáticamente por ADB contra `ground_truth.json`:
   ```bash
   python3 docker-lab/evaluate_phone_scan.py
   ```
   O usando un JSON exportado desde la app:
   ```bash
   python3 docker-lab/evaluate_phone_scan.py --file scan_export.json
   ```

### 4. Benchmark automático completo (1 comando)
Incluye tests unitarios JVM, arranque del laboratorio Docker, verificación `nmap`, ejecución de los **13 perfiles de configuración avanzada** reales en el móvil (`LabBenchmarkInstrumentedTest`), tabla Markdown de resultados y limpieza automática:

```bash
./gradlew labBenchmark
# o directamente:
./docker-lab/run_benchmark.sh
```

Para ejecutar un único perfil rápido (por ejemplo, al tocar `WSDiscovery`):
```bash
./gradlew labBenchmark -Pprofile=wsd_onvif_on
# o:
./docker-lab/run_benchmark.sh --profile wsd_onvif_on
```

Opciones útiles: `--probes-only` (solo `PortProbesInstrumentedTest` para puertos 22, 23 y HTTP/HTTPS), `--skip-unit-tests`, `--skip-nmap`, `--keep-lab` (o `-PskipUnitTests=true`, `-PskipNmap=true`, `-PkeepLab=true`).

Los reportes se generan en `docker-lab/reports/latest_report.md`, `latest_report.json` e histórico acumulado en `history.csv` (ignorados por Git).

### Pruebas específicas de sondas (HTTP/HTTPS, SSH 22, Telnet/AVR 23)
- `linux-nas` (`192.168.0.225`): OpenSSH real (`publickey` + banner) en `:22`, HTTP `HEAD 200` en `:80`, HTTPS autofirmado en `:443` y `/description.xml` en `:5000`.
- `cisco-switch` (`192.168.0.226`): OpenSSH real (`publickey` + `password`, sin banner) en `:22` y Telnet IAC + banner ANSI + `Username:` en `:23`.
- `smart-tv` (`192.168.0.224`): Telnet silencioso Denon/Marantz AVR (`PW?`, `ZM?`, `SI?`, `MV?`) en `:23` y HTTPS autofirmado en `:8443`.
- `onvif-camera` (`192.168.0.222`): HTTP que devuelve `405` a `HEAD` en `:8080` para validar el fallback automático a `GET`.
- `stealth-web` (`192.168.0.227`): HTTP `301` → `https://192.168.0.227/` en `:80` (sin seguir redirección) y HTTPS autofirmado en `:443`.

Para ejecutar únicamente las pruebas instrumentadas de sondas contra el laboratorio:
```bash
./docker-lab/run_benchmark.sh --probes-only
```

### 5. Perfiles incluidos (`docker-lab/profiles/`)
Todos los archivos JSON son **100 % compatibles** con el botón **Importar** de la configuración avanzada de la app:
- `all_1000.json` — todos los métodos + top 1000 puertos (espera 10/10, puertos y metadatos)
- `auto.json` — modo `AUTO` (espera 9/10; `stealth-web` excluido)
- `wsd_onvif_on.json` — solo `WSD` con ONVIF activo (espera 3/10 incl. `onvif-camera`)
- `wsd_onvif_off.json` — solo `WSD` con ONVIF desactivado (espera 2/10; `onvif-camera` **no** debe aparecer)
- `icmp_only.json` — solo `ICMP` (espera 6/10 incl. `android-phone` con TTL exactos)
- `tcp_only.json` — solo `TCP` en puerto 80 (espera 5/10 incl. `stealth-web`)
- `multicast_only.json` — `MDNS`, `SSDP`, `WSD` (espera 8/10)
- `snmp_only.json` — solo `SNMP` v2c con comunidad `public` (espera 1/10: `cisco-switch`; excluye `linux-nas` v1/`labprivate`)
- `snmp_v1_private.json` — solo `SNMP` con comunidades `public,labprivate` y `try_v1=true` (espera 2/10: `cisco-switch` v2c y `linux-nas` v1)
- `ssdp_only.json` — solo `SSDP` verificando el parser determinista offline de XML (`smart-tv` y `linux-nas`)
- `mdns_full.json` — solo `MDNS` con `probe_known_services=true` y `reverse_lookup=true` (espera 6/10 incl. `android-phone`, `apple-iphone` y `silent-ipad`)
- `mdns_basic.json` — solo `MDNS` con ambos flags en `false` (control: espera 4/10 incl. `android-phone`; excluye `apple-iphone` y `silent-ipad`)
- `rdns_only.json` — solo `RDNS` contra el responder UDP 53 de `linux-nas` (espera 4/10: `.221`, `.228`, `.230`, `.231`; `stealth-web` devuelve `NXDOMAIN`)

Las aserciones de cada perfil viven por separado en `docker-lab/profiles/expectations.json`.

### 6. Git hook `pre-push`
Para ejecutar el benchmark automáticamente antes de cada `git push`:
```bash
./scripts/install-hooks.sh
```
Si en algún push puntual no tienes el móvil conectado, puedes ejecutar solo los tests unitarios:
```bash
SKIP_LAB_BENCHMARK=1 git push
```

### 7. GitHub Actions
El repositorio incluye únicamente [ci.yml](../.github/workflows/ci.yml) en `ubuntu-latest` para cada `push` y `pull_request` (valida JSON/Python, ejecuta `testDebugUnitTest` incl. `LabProfilesValidationTest` y compila el APK debug).

Las pruebas reales de red con Docker `macvlan` y el móvil físico se ejecutan en local mediante `./gradlew labBenchmark` y se exigen automáticamente en cada `git push` gracias al hook `pre-push`.

### 8. Apagar y limpiar manualmente
```bash
docker compose -f docker-lab/docker-compose.yml down
```
