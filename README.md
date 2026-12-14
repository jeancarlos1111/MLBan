# MLBan — Detección Inteligente Multi-Servicio (`HTTP` + `SSH` + `SMTP`) en Julia para `fail2ban`

**MLBan** es un daemon ligero de Machine Learning escrito 100% en **Julia** que **complementa a `fail2ban`** para detectar y mitigar ataques sofisticados y de baja velocidad (*low-and-slow*) sobre **HTTP/HTTPS** (Nginx, Apache, Caddy), **SSH** (OpenSSH) y **SMTP/Correo** (Postfix + Dovecot) en tiempo real con una latencia mediana de **~0.15 ms** por evaluación.

En lugar de reemplazar los firewalls (`nftables`/`iptables`) y filtros de `fail2ban`, **MLBan opera pipelines ML aislados por servicio**: analiza el comportamiento estadístico y temporal de cada IP sobre ventanas deslizantes adaptadas a cada protocolo, delega los bloqueos en jails dedicados por puerto (`mlban-http`, `mlban-ssh`, `mlban-smtp`) y **aprende automáticamente de los desbaneos del administrador** (Feedback Loop).

---

## Tabla de Contenidos

1. [¿Qué servicios y ataques cubre MLBan?](#qué-servicios-y-ataques-cubre-mlban)
2. [Beneficios Clave](#beneficios-clave)
3. [Arquitectura Multi-Servicio](#arquitectura-multi-servicio)
4. [Inicio Rápido y Pruebas en Docker Aislado](#inicio-rápido-y-pruebas-en-docker-aislado)
5. [Uso del CLI (`mlban`) y Daemon (`mlband`)](#uso-del-cli-mlban-y-daemon-mlband)
6. [Documentación Detallada](#documentación-detallada)
7. [Estructura del Proyecto](#estructura-del-proyecto)

---

## ¿Qué servicios y ataques cubre MLBan?

| Servicio | Fuentes Soportadas | Ataques que Detecta (que evaden regex simples) | Protección Anti-Falsos Positivos |
|---|---|---|---|
| **`http`** | Nginx / Apache Combined (`+$request_time`), Caddy JSON, Nginx JSON | DDoS Capa 7 (HTTP Flood), *cache-busting* (`?rnd=...`), *scraping* masivo, **Slowloris / RUDY** (`408`/`499` / peticiones lentas), bots con cadencia robótica ($CV_{\text{IAT}} \approx 0$) | **Flash-Crowd Guard** ("Efecto Super Bowl" con EWMA amortiguada) + ratio `ip_vs_global` |
| **`ssh`** | `/var/log/auth.log`, `/var/log/secure` (RFC3164 e ISO-8601) y `journalctl -f` | **Password Spraying lento** (1 intento cada 20–60 s probando decenas de usuarios distintos), agotamiento de `MaxStartups` (`[preauth]` disconnects), *banner timeouts*, enumeración de cuentas | **Office-NAT Guard (`zero_success_flag`)**: protege desarrolladores/oficinas con logins `Accepted` válidos ante un error aislado de contraseña |
| **`smtp`** | Postfix + Dovecot en `/var/log/mail.log` (RFC3164 e ISO-8601) y `journalctl -f` | **Credential Stuffing / Password Spraying SASL** cruzado (SMTP + IMAP + POP3), **Directory Harvesting** (`NOQUEUE: reject: 550 User unknown`), sondeo Open Relay (`554`), abuso de protocolo (`too many errors`, `pipelining`, pre-auth disconnects) | **Office-NAT Mail Guard (`zero_success_flag`)**: protege gateways de oficina con cuentas válidas activas aunque un dispositivo tenga una clave caducada |

---

## Beneficios Clave

- **Inferencia sub-milisegundo y 0 asignaciones en Isolation Forest:** Mediana de **0.14–0.15 ms** por evaluación completa (`extract_features` + `IsolationForest` + `EvoTrees`), usando un único ring-buffer `isbits` (`CompactEvent`) compartido por los 3 protocolos.
- **Aislamiento total por servicio:** Cada servicio (`http`, `ssh`, `smtp`) entrena y persiste su propio modelo híbrido (`hybrid_http.jls`, `hybrid_ssh.jls`, `hybrid_smtp.jls`), sus propias ventanas temporales (`10s/60s` en HTTP vs `30s/300s` en SSH/SMTP) y su propio jail en `fail2ban`.
- **Cero datos etiquetados al inicio + filtro anti-envenenamiento:** Arranca en modo **Cold-Start No Supervisado** filtrando ataques evidentes durante el warmup para que un flood o *password spray* activo al arrancar no ciegue al modelo.
- **Feedback Loop inteligente sin envenenamiento por expiración:** Distingue determinísticamente entre un desbaneo manual del administrador (`mlban unban` o `fail2ban-client unbanip` → etiqueta **Falso Positivo** + inmunidad 1 h) y la **expiración natural de `bantime`** en `fail2ban` (ignorada para nunca etiquetar ataques reales expirados como falsos positivos).
- **Binarios nativos standalone sin Julia en producción:** Distribución por defecto como binarios compilados (`mlban` + `mlband` vía `PackageCompiler.create_app`, `linux-x86_64` y `linux-aarch64`) con arranque sin cold-start JIT; ejecución desde código fuente con Julia disponible como modo opcional de desarrollo.

---

## Arquitectura Multi-Servicio

```mermaid
flowchart LR
    subgraph Fuentes["1. Captura Multi-Fuente"]
        F_HTTP["Nginx / Apache / Caddy Logs"]
        F_SSH["auth.log / journalctl -u ssh"]
        F_SMTP["mail.log / journalctl -u postfix -u dovecot"]
    end

    subgraph Pipelines["2 & 3. Pipelines ML Aislados"]
        P_HTTP["ServicePipeline(:http)\n10s/60s + HybridDetector(:http)"]
        P_SSH["ServicePipeline(:ssh)\n30s/300s + HybridDetector(:ssh)"]
        P_SMTP["ServicePipeline(:smtp)\n30s/300s + HybridDetector(:smtp)"]
    end

    F_HTTP --> P_HTTP
    F_SSH --> P_SSH
    F_SMTP --> P_SMTP

    subgraph Jails["4. Actuadores & Jails fail2ban"]
        J_HTTP["mlban-http (80,443)"]
        J_SSH["mlban-ssh (22)"]
        J_SMTP["mlban-smtp (25,465,587,143,993,110,995)"]
    end

    P_HTTP --> J_HTTP
    P_SSH --> J_SSH
    P_SMTP --> J_SMTP

    subgraph Control["5. SQLite WAL + CLI Socket"]
        DB[("Storage.jl\n(aislado por service)")]
        CLI["bin/mlban --service ..."]
    end

    J_HTTP & J_SSH & J_SMTP <--> DB
    CLI <--> DB
```

---

## Inicio Rápido y Pruebas en Docker Aislado

Para ejecutar los **308 tests unitarios y de regresión**, el benchmark de latencia (`< 1 ms`, `0 bytes` en Isolation Forest) y la prueba **End-to-End real con Nginx + OpenSSH logs + Postfix/Dovecot logs + 3 jails reales en `fail2ban` + CLI 100% Julia** sin instalar nada ni modificar tu máquina de desarrollo:

```bash
docker compose -f docker-compose.test.yml run --rm --build mlban-test
```

---

## Uso del CLI (`mlban`) y Daemon (`mlband`)

```bash
# Iniciar el daemon multi-servicio
./bin/mlband --config config/mlban.toml

# Estado global y desglose por servicio (http, ssh, smtp)
mlban status
mlban status --service ssh

# Últimas decisiones (todas o filtradas por servicio)
mlban recent 20
mlban recent 10 --service smtp

# Revertir falso positivo (en un servicio específico o en todos donde figure bloqueada la IP)
mlban unban 198.51.100.42 --service ssh
mlban unban 198.51.100.42

# Bloquear manualmente un atacante en un servicio y registrar Verdadero Positivo (TP)
mlban ban 203.0.113.99 --service smtp

# Reentrenar en caliente un servicio o todos
mlban retrain
mlban retrain --service http
```

---

## Documentación Detallada

- **[Arquitectura Interna y Motor ML Multi-Servicio](docs/ARCHITECTURE_AND_ML.md):** Diseño de `ServicePipeline`, tablas completas de las **16 features de HTTP, 16 de SSH y 16 de SMTP**, matemática de `IsolationForest` + `EvoTrees`, guardia Office-NAT (`zero_success_flag`), Flash-Crowd Guard y manejo de expiración de `bantime`.
- **[Guía de Instalación, Configuración y Operación](docs/INSTALLATION_AND_CONFIG.md):** Instalación en Linux, lectura desde archivos syslog y `journalctl -f`, configuración de Nginx/OpenSSH/Postfix/Dovecot, configuración de los 3 jails en `fail2ban`, `systemd` y referencia completa de `mlban.toml`.

---

## Estructura del Proyecto

```text
MLBan/
├── Project.toml                         # Dependencias Julia (producción + extras de test)
├── README.md                            # Visión general multi-servicio
├── docs/
│   ├── ARCHITECTURE_AND_ML.md           # Arquitectura interna y catálogo de features HTTP/SSH/SMTP
│   └── INSTALLATION_AND_CONFIG.md       # Manual de instalación, configuración y operación
├── config/
│   ├── mlban.toml                       # Configuración multi-servicio ([defaults.*] + [services.*])
│   ├── systemd/mlband.service           # Servicio systemd endurecido
│   └── fail2ban/
│       ├── jail.d/mlban.local           # Jails dedicados mlban-http, mlban-ssh y mlban-smtp
│       └── action.d/mlban-hook.conf     # Hook parametrizado por servicio (service=http|ssh|smtp)
├── bin/
│   ├── mlband                           # Daemon Julia persistente
│   └── mlban                            # Cliente CLI 100% Julia (Sockets + JSON3, soporte sysimage)
├── scripts/
│   ├── compile_sysimage.jl              # Compilación standalone por defecto (`--mode=app`, `--portable`) y sysimage opcional
│   ├── install.sh                       # Instalador standalone en Linux (sin requerir Julia)
│   ├── precompile_cli_workload.jl       # Workload liviano solo CLI (~30–45 s)
│   └── precompile_workload.jl           # Workload completo daemon + CLI + Prometheus
├── .github/workflows/release.yml        # CI/CD Releases automáticos (`linux-x86_64` + `linux-aarch64`)
├── src/                                 # Código fuente modular 100% Julia
├── test/                                # 308 tests deterministas (StableRNGs) + benchmark
└── docker/                              # Builder standalone (`Dockerfile.build`) y E2E aislado (`Dockerfile.test`)
```
