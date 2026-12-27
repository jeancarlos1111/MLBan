# MLBan — Detección Inteligente Multi-Servicio (`HTTP` + `SSH` + `SMTP` + `FTP` + `VPN`) en Julia para `fail2ban` y `CrowdSec` (Cloudflare CDN)

**MLBan** (`v1.0.0`) es un daemon ligero de Machine Learning escrito 100% en **Julia** que se integra nativamente con **`fail2ban`** y **`CrowdSec` Local API (LAPI)** para detectar y mitigar ataques sofisticados y de baja velocidad (*low-and-slow*) sobre **HTTP/HTTPS** (Nginx, Apache, Caddy), **SSH** (OpenSSH), **SMTP/Correo** (Postfix + Dovecot), **FTP** (vsftpd, ProFTPD, Pure-FTPd) y **VPN** (OpenVPN + WireGuard) en tiempo real con una latencia mediana de **~0.15 ms** por evaluación. Incluye **modelos secuenciales (`GRU`/`LSTM`) 100% Julia**, **arquitectura multi-host (`agent` + `collector`)**, **API REST v1 + OpenAPI 3.1**, **Dashboard SVG con gráficos**, **multi-tenancy**, **plugins comunitarios** y **modo enterprise con auditoría SHA-256 + RBAC**.

En lugar de reemplazar tu firewall local o tu CDN, **MLBan opera pipelines ML aislados por servicio**: analiza el comportamiento estadístico y temporal de cada IP sobre ventanas deslizantes adaptadas a cada protocolo, aplica bloqueos en el host Debian (`fail2ban` o `crowdsec-firewall-bouncer`) **y/o en el borde CDN de Cloudflare (`crowdsec-cloudflare-bouncer`, con soporte para `ban` duro o desafío Turnstile `captcha`)**, y **aprende automáticamente de los desbaneos del administrador** (Feedback Loop bidireccional).

---

## Tabla de Contenidos

1. [¿Qué servicios y ataques cubre MLBan?](#qué-servicios-y-ataques-cubre-mlban)
2. [Beneficios Clave](#beneficios-clave)
3. [¿Por qué Julia y no Python o Rust?](#por-qué-julia-y-no-python-o-rust)
4. [Arquitectura Multi-Servicio](#arquitectura-multi-servicio)
5. [Capturas de la Web UI (v1.0.0)](#capturas-de-la-web-ui-v100)
6. [Inicio Rápido y Pruebas en Docker Aislado](#inicio-rápido-y-pruebas-en-docker-aislado)
7. [Uso del CLI (`mlban`) y Daemon (`mlband`)](#uso-del-cli-mlban-y-daemon-mlband)
8. [Documentación Detallada](#documentación-detallada)
9. [Estructura del Proyecto](#estructura-del-proyecto)

---

## ¿Qué servicios y ataques cubre MLBan?

| Servicio | Fuentes Soportadas | Ataques que Detecta (que evaden regex simples) | Protección Anti-Falsos Positivos |
|---|---|---|---|
| **`http`** | Nginx / Apache Combined (`+$request_time`), Caddy JSON, Nginx JSON | DDoS Capa 7 (HTTP Flood), *cache-busting* (`?rnd=...`), *scraping* masivo, **Slowloris / RUDY** (`408`/`499` / peticiones lentas), bots con cadencia robótica ($CV_{\text{IAT}} \approx 0$) | **Flash-Crowd Guard** ("Efecto Super Bowl" con EWMA amortiguada) + ratio `ip_vs_global` |
| **`ssh`** | `/var/log/auth.log`, `/var/log/secure` (RFC3164 e ISO-8601) y `journalctl -f` | **Password Spraying lento** (1 intento cada 20–60 s probando decenas de usuarios distintos), agotamiento de `MaxStartups` (`[preauth]` disconnects), *banner timeouts*, enumeración de cuentas | **Office-NAT Guard (`zero_success_flag`)**: protege desarrolladores/oficinas con logins `Accepted` válidos ante un error aislado de contraseña |
| **`smtp`** | Postfix + Dovecot en `/var/log/mail.log` (RFC3164 e ISO-8601) y `journalctl -f` | **Credential Stuffing / Password Spraying SASL** cruzado (SMTP + IMAP + POP3), **Directory Harvesting** (`NOQUEUE: reject: 550 User unknown`), sondeo Open Relay (`554`), abuso de protocolo (`too many errors`, `pipelining`, pre-auth disconnects) | **Office-NAT Mail Guard (`zero_success_flag`)**: protege gateways de oficina con cuentas válidas activas aunque un dispositivo tenga una clave caducada |
| **`ftp`** | `vsftpd` (`/var/log/vsftpd.log` nativo o syslog), `ProFTPD`, `Pure-FTPd` y `journalctl -f` | **Fuerza bruta y Password Spraying FTP** (`530` / `FAIL LOGIN`), enumeración de cuentas y abuso `anonymous`/`ftp`, abuso de protocolo (`Illegal PORT`, `500/502/550/553`, `too many connections`), desconexiones TLS pre-auth y timeouts (`421`) | **Office-NAT FTP Guard (`zero_success_flag`)**: protege clientes corporativos con sesiones `OK LOGIN` / `Login successful` válidas frente a un fallo puntual |
| **`vpn`** | **OpenVPN** (log nativo o syslog) y **WireGuard** (`journalctl -kf`, syslog kernel, `dmesg`) | Sondeo de llaves estáticas (`tls-crypt`/`tls-auth` HMAC fail, WireGuard `Invalid MAC1`), *password/cert spraying* OpenVPN (`AUTH_FAILED`, `VERIFY ERROR`), floods de `Invalid handshake initiation`, `unallowed src IP` y timeouts | **Roaming / Office-NAT VPN Guard (`zero_tunnel_flag`)**: protege clientes móviles con túneles establecidos frente a reconexiones o timeouts transitorios |

---

## Beneficios Clave

- **Inferencia sub-milisegundo y 0 asignaciones en Isolation Forest:** Mediana de **0.14–0.15 ms** por evaluación completa (`extract_features` + `IsolationForest` + `EvoTrees`), usando un único ring-buffer `isbits` (`CompactEvent`) compartido por los 4 protocolos.
- **Aislamiento total por servicio:** Cada servicio (`http`, `ssh`, `smtp`, `ftp`) entrena y persiste su propio modelo híbrido (`hybrid_http.jls`, `hybrid_ssh.jls`, `hybrid_smtp.jls`, `hybrid_ftp.jls`), sus propias ventanas temporales (`10s/60s` en HTTP vs `30s/300s` en SSH/SMTP/FTP) y su propio jail en `fail2ban` o scenario en `CrowdSec`.
- **Cero datos etiquetados al inicio + filtro anti-envenenamiento:** Arranca en modo **Cold-Start No Supervisado** filtrando ataques evidentes durante el warmup para que un flood o *password spray* activo al arrancar no ciegue al modelo.
- **GeoIP (`.mmdb` 100% Julia) + Threat Intel Feeds CIDR (`enrich` / `hybrid` / `block`):** Lector binario nativo de bases MaxMind GeoLite2 / DB-IP Lite vía `Mmap` (sin librerías C) combinado con árboles de intervalos CIDR IPv4/IPv6 lock-free ($O(\log N)$) para feeds locales o remotos (ej. Spamhaus DROP, FireHOL), con `score_boost`, bloqueo en primer evento malicioso y políticas por país.
- **Forense instantáneo (`mlban explain <IP>`) y Alertas Asíncronas (Telegram + Webhooks):** Diagnóstico en tiempo real (texto legible o `--json` para SIEM/SOAR) con GeoIP/ASN, Threat Intel, evaluación en vivo del ensemble, *top signals*, estado de subred e historial SQLite; notificaciones no bloqueantes a **Telegram Bot API** y **Webhooks (`json`, `slack`, `discord`)** con deduplicación, rate-limit y resumen `digest`.
- **Actuador nativo para CrowdSec + Cloudflare CDN (`mode = "crowdsec"` o `"both"`):** Publica alertas y decisiones directamente en CrowdSec LAPI (`POST /v1/alerts`) con caché JWT y lectura automática de `/etc/crowdsec/local_api_credentials.yaml`. Permite mitigar ataques HTTP L7 *low-and-slow* en el edge de Cloudflare mediante **Turnstile (`decision_type = "captcha"`)** con escalado automático a `ban` para scores extremos, además de detectar desbaneos externos (`cscli decisions delete`) como Feedback FP.
- **Feedback Loop inteligente sin envenenamiento por expiración:** Distingue determinísticamente entre un desbaneo manual del administrador (`mlban unban`, `fail2ban-client unbanip` o `cscli decisions delete` → etiqueta **Falso Positivo** + inmunidad 1 h) y la **expiración natural de `bantime`** (ignorada para nunca etiquetar ataques reales expirados como falsos positivos).
- **Modelos Secuenciales (`GRU` / `LSTM`) 100% Julia (`SequenceModel.jl`):** 5.º miembro del ensemble sobre secuencias ordenadas de `CompactEvent` ($T \le 24$, $D = 8$, `0 allocs` en inferencia vía `LinearAlgebra`/BLAS sin dependencias externas), entrenado con BPTT analítico + AdamW para detectar ataques temporales evasivos (dilución alternada `ok/fail`, cadencia IAT bimodal y escalado multi-etapa).
- **Arquitectura Multi-Host (`agent` + `collector` en `Cluster.jl`):** Inferencia y bloqueo en el borde (`agent`) con sincronización asíncrona firmada con HMAC-SHA256 hacia un `collector` central, propagación de baneos globales (*fleet-wide bans*), desbaneos FP y aprendizaje compartido entre hosts.
- **UI Web & Dashboard SVG con Gráficos (`WebUI.jl`, `:9180`):** Dashboard SPA embebido (0 dependencias JS externas, 100% offline), **read-only por defecto** en loopback, con 4 gráficos SVG interactivos (timeline multi-servicio apilada, donut de miembros del ensemble, barras Top GeoIP e histograma de scores), selector de tenant, visor de auditoría con verificación criptográfica, gestor de plugins y acciones administrativas protegidas por Bearer Token / API Key.
- **API REST v1 Completa (`RestAPI.jl` + OpenAPI 3.1):** CRUD versionado para bans, whitelists dinámicas, tenants, plugins, analítica y auditoría (`GET /api/v1/openapi.json`), paginación y rate-limiting deslizante (`429 Too Many Requests`).
- **Multi-Tenancy Lógico (`[tenants.<id>]`):** Pipelines, modelos (`hybrid_<tenant>_<service>.jls`), whitelists, SQLite y alcance de API Keys aislados por `tenant_id` (retrocompatible con `"default"`).
- **Plugins Comunitarios (`Plugins.jl`):** Manifiestos declarativos `plugin.toml` (`parser`, `enricher` CIDR/HTTP, `actuator` webhook) y módulos `.jl` opt-in verificados por **SHA-256 allowlist** antes de cargar.
- **Modo Enterprise y Auditoría Tamper-Evident (`Audit.jl`):** Log de auditoría encadenado con **SHA-256** (HMAC opcional) verificable vía `mlban audit-verify` / `GET /api/v1/audit/verify`, exportación **JSONL / CSV / CEF** para SIEM y **RBAC** (`viewer`, `operator`, `auditor`, `admin`).
- **Binarios nativos standalone sin Julia en producción:** Distribución por defecto como binarios compilados (`mlban` + `mlband` vía `PackageCompiler.create_app`, `linux-x86_64` y `linux-aarch64`) con arranque sin cold-start JIT; ejecución desde código fuente con Julia disponible como modo opcional de desarrollo.

---

## ¿Por qué Julia y no Python o Rust?

- **Vs Python (`fail2ban` clásico / daemons ML con `scikit-learn`):** MLBan es órdenes de magnitud más rápido (**~0.15 ms** por evaluación completa) y corre con concurrencia nativa **sin el GIL**. Su ruta crítica opera sobre estructuras inmutables `isbits` (`CompactEvent`, `FeatureVector`) con **0 asignaciones de memoria (`0 allocs`) en la inferencia**, evitando cuellos de botella de CPU y picos de GC en pleno DDoS de Capa 7.
- **Vs Rust:** Julia resuelve el *"problema de los dos lenguajes"*: permite diseñar, validar e iterar modelos matemáticos y estadísticos complejos (**`Isolation Forest` + `EvoTrees` Gradient Boosting + reentrenamiento online en caliente**, todo en el mismo proceso sin FFI ni exportar a ONNX) mucho más rápido durante el desarrollo, mientras que **`PackageCompiler`** entrega un **binario nativo standalone** (`linux-x86_64` / `linux-aarch64`, sin instalar Julia en el servidor) con rendimiento cercano a Rust en producción.

---

## Arquitectura Multi-Servicio

```mermaid
flowchart LR
    subgraph Fuentes["1. Captura Multi-Fuente"]
        F_HTTP["Nginx / Apache / Caddy Logs"]
        F_SSH["auth.log / journalctl -u ssh"]
        F_SMTP["mail.log / journalctl -u postfix -u dovecot"]
        F_FTP["vsftpd.log / ProFTPD / Pure-FTPd"]
    end

    subgraph Intel["Enriquecimiento & Intel"]
        GEO["GeoIP (.mmdb) + Threat Intel CIDR"]
    end

    subgraph Pipelines["2 & 3. Pipelines ML Aislados"]
        P_HTTP["ServicePipeline(:http)\n10s/60s + HybridDetector(:http)"]
        P_SSH["ServicePipeline(:ssh)\n30s/300s + HybridDetector(:ssh)"]
        P_SMTP["ServicePipeline(:smtp)\n30s/300s + HybridDetector(:smtp)"]
        P_FTP["ServicePipeline(:ftp)\n30s/300s + HybridDetector(:ftp)"]
    end

    F_HTTP --> P_HTTP
    F_SSH --> P_SSH
    F_SMTP --> P_SMTP
    F_FTP --> P_FTP
    GEO --> P_HTTP & P_SSH & P_SMTP & P_FTP

    subgraph Jails["4. Actuadores (fail2ban / CrowdSec CDN)"]
        J_HTTP["mlban-http / CrowdSec (80,443 + Cloudflare)"]
        J_SSH["mlban-ssh / CrowdSec (22)"]
        J_SMTP["mlban-smtp / CrowdSec (25,465,587,143,993,110,995)"]
        J_FTP["mlban-ftp / CrowdSec (21,20,990,989)"]
    end

    P_HTTP --> J_HTTP
    P_SSH --> J_SSH
    P_SMTP --> J_SMTP
    P_FTP --> J_FTP

    subgraph Control["5. SQLite WAL + Alertas + CLI"]
        DB[("Storage.jl\n(aislado por service)")]
        ALERTS["Alerts.jl\n(Telegram / Webhooks)"]
        CLI["bin/mlban (explain, status, unban...)"]
    end

    J_HTTP & J_SSH & J_SMTP & J_FTP <--> DB
    J_HTTP & J_SSH & J_SMTP & J_FTP --> ALERTS
    CLI <--> DB
```

---

## Inicio Rápido y Pruebas en Docker Aislado

Para ejecutar los **896 tests unitarios y de regresión**, el benchmark de latencia (`~0.1516 ms` mediana, `0 bytes` en Isolation Forest y `GRU`/`LSTM`) y la prueba **End-to-End real con Nginx + OpenSSH + Postfix/Dovecot + vsftpd + OpenVPN/WireGuard + 5 jails reales en `fail2ban` + endpoint CrowdSec LAPI + REST API v1 / OpenAPI 3.1 + Dashboard SVG 4 gráficos (`:9180`) + Audit Chain + CLI 100% Julia** sin instalar nada ni modificar tu máquina de desarrollo:

```bash
docker compose -f docker-compose.test.yml run --rm --build mlban-test
```

---

## Uso del CLI (`mlban`) y Daemon (`mlband`)

```bash
# Iniciar el daemon multi-servicio
./bin/mlband --config config/mlban.toml

# Estado global y desglose por servicio (http, ssh, smtp, ftp)
mlban status
mlban status --service ftp

# Últimas decisiones (todas o filtradas por servicio)
mlban recent 20
mlban recent 10 --service smtp

# Diagnóstico forense completo de una IP (GeoIP, Threat Intel, scores en vivo, top signals, historial)
mlban explain 203.0.113.45
mlban explain 203.0.113.45 --service ssh --json

# Revertir falso positivo (en un servicio específico o en todos donde figure bloqueada la IP)
mlban unban 198.51.100.42 --service ssh
mlban unban 198.51.100.42

# Bloquear manualmente un atacante en un servicio y registrar Verdadero Positivo (TP)
mlban ban 203.0.113.99 --service smtp

# Reentrenar en caliente un servicio o todos
mlban retrain
mlban retrain --service http

# Recargar bases GeoIP (.mmdb) y Threat Intel feeds en caliente
mlban intel-reload

# Enviar alerta de prueba a canales configurados (Telegram / Webhooks)
mlban alert-test

# Verificar conectividad y autenticación JWT con CrowdSec LAPI
mlban crowdsec-status

# Ver estado del cluster multi-host (rol agent/collector y nodos conectados)
mlban cluster-status

# Banear o desbanear propagando política global a toda la flota (en collector)
mlban ban 203.0.113.99 --service vpn --global
mlban unban 198.51.100.42 --service vpn --global

# Multi-tenancy, plugins comunitarios y auditoría enterprise (v1.0.0)
mlban tenants
mlban plugins
mlban plugins-reload
mlban audit-verify
mlban audit-recent 20 --tenant default
```

---

## Capturas de la Web UI (`v1.0.0`)

Dashboard SPA embebido en `:9180` (**0 dependencias JS externas**, SVG nativo, read-only por defecto y acciones/auditoría protegidas por API Key RBAC):

### Overview y Gráficos SVG Interactivos
KPIs en vivo, timeline apilada multi-servicio (`http`, `ssh`, `smtp`, `ftp`, `vpn`), donut de miembros del ensemble (`hybrid`, `sequence`, `robust`, `subnet`, `vote`, `intel`, `cluster`), Top GeoIP, histograma de scores y estado de los 5 servicios.

![Dashboard Overview y Gráficos SVG](docs/images/webui-overview.png)

### Tabla de Decisiones Multi-Servicio
Historial paginado y filtrable por servicio, acción y nodo del cluster, con scores `[IF / Sup / Seq / Final]`, GeoIP/ASN y razón forense.

![Tabla de Decisiones Multi-Servicio](docs/images/webui-decisions.png)

### Auditoría Enterprise SHA-256
Log inmutable encadenado criptográficamente con verificación de integridad (`VALID`), exportación `JSONL`/`CSV`/`CEF` y trazabilidad por rol y tenant.

![Auditoría Enterprise SHA-256](docs/images/webui-audit.png)

---

## Documentación Detallada

- **[Arquitectura Interna y Motor ML Multi-Servicio](docs/ARCHITECTURE_AND_ML.md):** Diseño de `ServicePipeline`, tablas completas de las **16 features de HTTP, 16 de SSH, 16 de SMTP y 16 de FTP**, matemática de `IsolationForest` + `EvoTrees`, motor **GeoIP (`.mmdb`) + Threat Intel**, explicabilidad forense (`mlban explain`), alertas asíncronas (`Telegram`/`Webhooks`), guardia Office-NAT (`zero_success_flag`), Flash-Crowd Guard y manejo de expiración de `bantime`.
- **[Guía de Instalación, Configuración y Operación](docs/INSTALLATION_AND_CONFIG.md):** Instalación en Linux, lectura desde archivos syslog y `journalctl -f`, configuración de Nginx/OpenSSH/Postfix/Dovecot/vsftpd/ProFTPD/Pure-FTPd, jails en `fail2ban`, **CrowdSec + Cloudflare CDN**, **GeoIP + Threat Intel feeds**, **Alertas Telegram/Webhooks**, `systemd` y referencia completa de `mlban.toml`.

---

## Estructura del Proyecto

```text
MLBan/
├── Project.toml                         # Dependencias Julia (producción + extras de test)
├── README.md                            # Visión general multi-servicio
├── docs/
│   ├── ARCHITECTURE_AND_ML.md           # Arquitectura interna, features HTTP/SSH/SMTP/FTP, GeoIP/Intel, Explain y Alertas
│   └── INSTALLATION_AND_CONFIG.md       # Manual de instalación, configuración (fail2ban, CrowdSec, GeoIP, Alertas) y CLI
├── config/
│   ├── mlban.toml                       # Configuración multi-servicio ([defaults.*], [services.*], [crowdsec], [geoip], [intel], [alerts])
│   ├── systemd/mlband.service           # Servicio systemd endurecido
│   └── fail2ban/
│       ├── jail.d/mlban.local           # Jails dedicados mlban-http, mlban-ssh, mlban-smtp y mlban-ftp
│       └── action.d/mlban-hook.conf     # Hook parametrizado por servicio (service=http|ssh|smtp|ftp)
├── bin/
│   ├── mlband                           # Daemon Julia persistente
│   └── mlban                            # Cliente CLI 100% Julia (Sockets + JSON3, soporte sysimage)
├── scripts/
│   ├── compile_sysimage.jl              # Compilación standalone por defecto (`--mode=app`, `--portable`) y sysimage opcional
│   ├── install.sh                       # Instalador standalone en Linux (sin requerir Julia)
│   ├── precompile_cli_workload.jl       # Workload liviano solo CLI (~30–45 s)
│   └── precompile_workload.jl           # Workload completo daemon + CLI + Prometheus
├── .github/workflows/release.yml        # CI/CD Releases automáticos (`linux-x86_64` + `linux-aarch64`)
├── src/                                 # Código fuente modular 100% Julia (incl. GeoIP.jl, ThreatIntel.jl, Alerts.jl, CrowdSec.jl)
├── test/                                # 699 tests deterministas (StableRNGs) + benchmark
└── docker/                              # Builder standalone (`Dockerfile.build`) y E2E aislado (`Dockerfile.test`)
```
