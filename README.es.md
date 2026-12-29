# NetAnalyzer

![Android](https://img.shields.io/badge/Android-3DDC84?logo=android&logoColor=white)
![Java](https://img.shields.io/badge/Java-ED8B00?logo=openjdk&logoColor=white)
![API](https://img.shields.io/badge/API-26%2B-brightgreen?)
![Android Studio](https://img.shields.io/badge/Android%20Studio-1976D2?logo=androidstudio&logoColor=fff)
![Gradle](https://img.shields.io/badge/Gradle-02303A?logo=gradle&logoColor=white)

[🇬🇧 English](README.md) · [🇪🇸 Spanish](README.es.md)

**NetAnalyzer** es una aplicación Android nativa para la auditoría de redes locales sin necesidad de privilegios de superusuario (root). Permite descubrir dispositivos activos, identificar sus características principales (IP, MAC, fabricante, sistema operativo estimado, hostname) y detectar servicios expuestos mediante el escaneo de puertos, todo ello desde un dispositivo móvil.

## ¿Qué problema resuelve?

Las herramientas de auditoría de red tradicionales (Nmap, Wireshark, Nessus) requieren un equipo de escritorio y, en muchos casos, privilegios elevados. En Android, las aplicaciones existentes suelen presentar limitaciones importantes: algunas exigen root, otras ofrecen funcionalidades reducidas o dependen de servicios externos.

NetAnalyzer cubre ese hueco proporcionando una herramienta **portable, ligera y funcional sin root**, capaz de realizar análisis preliminares de seguridad directamente desde un smartphone. Está orientada a administradores de sistemas, técnicos de soporte, estudiantes de redes y usuarios avanzados que necesiten inspeccionar su red doméstica o corporativa.

## ¿Cómo funciona?

El funcionamiento se articula en torno a un flujo de descubrimiento, análisis y enriquecimiento:

1. **Descubrimiento de dispositivos.** Se ejecutan simultáneamente varios mecanismos activos y pasivos:
   - **ARP**: lectura de la tabla ARP del sistema (solo en versiones donde está permitido).
   - **ICMP**: ping nativo para detectar hosts accesibles.
   - **TCP**: conexiones a puertos comunes para inferir actividad.
   - **mDNS/DNS-SD**: consultas multicast para resolver nombres `.local` y servicios anunciados, incluyendo sondeo opcional de servicios móviles comunes (Apple Companion/AirPlay/Google Cast/ADB), decodificación TXT de Quick Share, filtrado de nombres opacos, mapeo de modelos Apple y resolución inversa mDNS (`PTR`) opcional.
   - **SSDP (UPnP)**: envío de `M-SEARCH` y parseo offline de las descripciones XML UPnP mediante un parser determinista integrado (fabricante, modelo, SO, número de serie, MAC, puertos y servicios).
   - **NetBIOS**: consultas NBSTAT para entornos Windows.
   - **WS-Discovery**: sondeos SOAP multicast para detectar equipos Windows, impresoras WSD y cámaras IP ONVIF.
   - **SNMP**: consultas UDP 161 (SNMPv2c con reintento opcional en SNMPv1) para leer el grupo `system` de MIB-2 en routers, switches, impresoras y NAS.
   - **Reverse DNS (`RDNS`)**: consultas `PTR` directas por UDP 53 a los servidores DNS locales/privados para recuperar nombres DHCP (incluidos móviles silenciosos).

2. **Fusión y correlación de información.** Los resultados de todos los métodos se consolidan en una colección thread-safe (`ListDeviceInfo`) que utiliza la dirección IP como clave primaria. Cada campo (sistema operativo, hostname, modelo, fabricante) se encapsula en un `PriorityValue` con un nivel de confianza, de modo que la información más fiable prevalece sobre la menos fiable, independientemente del orden de llegada de los datos.

3. **Fingerprinting.** Se infiere información adicional a partir de:
   - El **TTL** de las respuestas ICMP/TCP (estimación del sistema operativo).
   - Los **prefijos OUI** de las direcciones MAC (fabricante) y la detección del **bit LAA** (MAC privadas/aleatorias de móviles, evitando consultas OUI inútiles).
   - Puertos delatores de móvil (p. ej. TCP `62078` `lockdownd` para iOS/iPadOS) y **banners** de servicios (SSH, HTTP, etc.).

4. **Enriquecimiento con IA (fallback opcional).** Tras ejecutar el parser determinista offline de SSDP/UPnP, si el usuario ha configurado una clave API de OpenRouter.ai y aún faltan campos clave, las cabeceras y los XML se pueden enviar al modelo de lenguaje como segundo nivel para completar los datos restantes.

5. **Escaneo de puertos.** Una vez identificados los hosts activos, se lanza un escaneo TCP concurrente con Java NIO sobre un conjunto configurable de puertos (top 100, 500 o 1000).

6. **Presentación reactiva.** Todo el estado del escaneo (fase activa, progreso, dispositivos descubiertos, información de red) se centraliza en un `ScanRepository` y se propaga a la interfaz mediante `ViewModel` y `LiveData`.

## Características principales

- **Detección múltiple de dispositivos**: ARP, ICMP, TCP, mDNS, SSDP, NetBIOS, WS-Discovery, SNMP y Reverse DNS (`RDNS`), ejecutados en paralelo.
- **Fusión inteligente de datos**: evita duplicados y resuelve contradicciones mediante prioridades.
- **Fingerprinting**: estimación de sistema operativo por TTL, fabricante por MAC y banner grabbing.
- **Enriquecimiento con IA**: parseo semántico de dispositivos UPnP/SSDP vía OpenRouter (opcional).
- **Escaneo de puertos concurrente** con NIO y cancelación cooperativa.
- **Historial**: hasta 20 escaneos anteriores persistidos localmente.
- **Configuración avanzada**: selección de métodos, nivel de puertos y parámetros específicos (pings, timeouts, hilos, etc.).
- **Interfaz moderna**: temas claro/oscuro, tres idiomas (español, euskera, inglés) y animaciones.
- **Servicio en primer plano**: el escaneo continúa en segundo plano con notificación y opción de cancelación.

## Arquitectura y tecnologías

La aplicación sigue una arquitectura modular inspirada en **Clean Architecture** y el patrón **MVVM**:

- **Capa de presentación**: `Single-Activity` con `Fragments`, `RecyclerView` y Material Design.
- **Capa de estado**: `ScanViewModel` + `LiveData` + `ScanRepository` como fuente única de verdad.
- **Capa de servicio**: `ScanService` (ForegroundService) orquesta el escaneo y la cancelación.
- **Núcleo de red**: `NetworkScanner` coordina las implementaciones de `DiscoveryMethod` y el escaneo de puertos.
- **Modelos de datos**: `NetworkInfo`, `DeviceInfo`, `ScanState`.

**Tecnologías principales**:
- Java + Android SDK (API 26+)
- Java NIO (`SocketChannel` + `Selector`)
- `NsdManager` y `MulticastSocket` para mDNS/SSDP/WS-Discovery
- `OkHttp3` para llamadas HTTP (macvendors.com y OpenRouter)
- `Gson` y `SharedPreferences` para persistencia ligera

## Requisitos y permisos

- **Android 7.0 (API 24)** o superior (`targetSdk 36`; preparado para Android 17 / API 37).
- Permisos normales: `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`, `CHANGE_WIFI_MULTICAST_STATE`, `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_DATA_SYNC` (tipo de servicio en primer plano obligatorio en Android 14+, con soporte `onTimeout` para Android 15+).
- Permisos en tiempo de ejecución (solicitados en el primer arranque con un diálogo explicativo):
  - `ACCESS_FINE_LOCATION` y `ACCESS_COARSE_LOCATION` (para leer SSID/BSSID del Wi-Fi conectado).
  - Android 13+ (API 33+): `NEARBY_WIFI_DEVICES` y `POST_NOTIFICATIONS`.
  - Android 17+ (API 37+): `ACCESS_LOCAL_NETWORK` (declarado en el manifest y solicitado en tiempo de ejecución en Android 17+ independientemente de `targetSdk`).
- **No requiere root** en ninguna versión.

## Uso

1. Abre la aplicación: se muestra la información de la red actual (IP, máscara, gateway, DNS).
2. Pulsa **SCAN** para iniciar el análisis. La interfaz muestra el progreso en tiempo real y los dispositivos detectados a medida que aparecen.
3. Accede a la pestaña **Dispositivos** para consultar la lista completa y ver el detalle de cada uno (puertos abiertos, servicios, metadatos).
4. En **Ajustes** puedes cambiar el tema, el idioma, seleccionar los métodos de descubrimiento, configurar el nivel de puertos y establecer tu clave API de OpenRouter.

## Limitaciones importantes

- **Acceso a la tabla ARP**: bloqueado a partir de Android 10 sin root. El método ARP solo funciona en versiones anteriores o en dispositivos rooteados; en el resto, el descubrimiento depende de ICMP, TCP y sondeos multicast.
- **Captura pasiva de tráfico**: no es posible sin root. Solo puede inspeccionarse el tráfico generado por el propio dispositivo mediante `VpnService`.
- **Escaneo UDP**: limitado por la naturaleza sin conexión del protocolo y la falta de control sobre mensajes ICMP de error; en la práctica se restringe a puertos conocidos (DNS, NTP, SNMP, SSDP).
- **Ping ICMP real y escaneo SYN**: requieren sockets raw y, por tanto, root.
- **Aleatorización de MAC**: en Android 10+ la MAC puede no corresponder al fabricante real del hardware, afectando a la identificación por OUI.

Estas limitaciones son consecuencia del modelo de seguridad de Android y condicionan el alcance del análisis, pero la combinación de múltiples mecanismos permite obtener una visión útil y fiable de la red en la mayoría de escenarios.

## Licencia

NetAnalyzer se publica bajo la licencia [PolyForm Noncommercial License 1.0.0](LICENSE). Puedes ver, hacer fork, modificar y usar el código para fines no comerciales, pero no está permitido su uso comercial ni su monetización por terceros sin autorización expresa del titular del copyright.

Las contribuciones son bienvenidas: consulta [CONTRIBUTING.md](CONTRIBUTING.md) para ver las pautas y los términos de licencia para contribuciones.
