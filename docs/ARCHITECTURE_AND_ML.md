# Arquitectura Interna y Motor ML Multi-Servicio de MLBan

Este documento describe en detalle cómo funciona **MLBan** para proteger simultáneamente **HTTP/HTTPS**, **SSH (OpenSSH)**, **SMTP/Correo (Postfix + Dovecot)** y **FTP (`vsftpd`, `ProFTPD`, `Pure-FTPd`)**: su pipeline multi-fuente, la ingeniería de 16 características específicas por protocolo, el motor híbrido (`IsolationForest` + `EvoTrees`), el enriquecimiento **GeoIP + Threat Intel**, la explicabilidad forense (`mlban explain`), las alertas asíncronas (`Telegram` / `Webhooks`) y sus salvaguardas contra falsos positivos.

---

## 1. Aislamiento por Servicio (`ServicePipeline`)

El tráfico HTTP, las autenticaciones SSH, las transacciones de correo SMTP/IMAP y los logins FTP tienen escalas temporales y distribuciones completamente distintas:
- En **HTTP**, un navegador legítimo envía 30 peticiones en 2 segundos; un flood envía cientos por segundo.
- En **SSH**, **SMTP** o **FTP**, un atacante de *Password Spraying* lento puede enviar apenas **1 intento cada 25 segundos** probando distintos usuarios durante 5 minutos para no activar jamás el `maxretry` clásico de `fail2ban`.

Por ello, `MLBanDaemon` instancia un **`ServicePipeline` independiente** por cada servicio habilitado (`:http`, `:ssh`, `:smtp`, `:ftp`), cada uno con:
1. Sus propios lectores (`LogTailer` para archivos con rotación `inode`/`copytruncate` y/o `JournalTailer` para `journalctl -f -o short-iso`).
2. Su propio `SlidingWindowStore` (ej. ventanas de `10s / 60s` en HTTP frente a `30s / 300s` en SSH, SMTP y FTP) usando un único struct concreto `isbits` (`CompactEvent`, 48 bytes) libre de asignaciones en heap.
3. Su propio `HybridDetector` (`IsolationForest` + `EvoTrees` persistido en `hybrid_http.jls`, `hybrid_ssh.jls`, `hybrid_smtp.jls`, `hybrid_ftp.jls`).
4. Su propio `BanActuator` apuntando a su jail específico de `fail2ban` (`mlban-http`, `mlban-ssh`, `mlban-smtp`, `mlban-ftp`) y/o a **CrowdSec LAPI** (`mlban/http`, `mlban/ssh`, `mlban/smtp`, `mlban/ftp`), de modo que un atacante web solo es bloqueado en `80/443` (o en Cloudflare Edge), un atacante SSH en `22`, uno de correo en `25/465/587/143/993/110/995` y uno FTP en `21/20/990/989`.

---

## 2. Captura y Parsers Sin Regex Vulnerables (`Tailer.jl` & `Parser.jl`)

- **Archivos y Rotación (`LogTailer`):** Detecta tanto cambios de `inode` (`mv` + nuevo archivo) como truncados en sitio (`copytruncate`), reabriendo automáticamente el archivo.
- **Systemd Journal (`JournalTailer`):** Ejecuta `journalctl -f -n 0 -o short-iso -u <unidades>` en segundo plano con reconexión automática y cierre limpio del subproceso al detener el daemon.
- **Cabeceras Syslog Universales (`parse_syslog_header`) y Formato Nativo FTP (`_parse_vsftpd_native_header`):** Soporta tanto **RFC3164** clásico (`Dec 13 09:15:46` y días de un dígito `Dec  3 ...`), **RFC5424 / ISO-8601** (`2026-12-13T09:15:46.500000-04:00` o `Z`) con conversión exacta a Unix epoch UTC, como el formato nativo de `vsftpd.log` (`Sun Dec 13 09:15:46 2026 [pid 1234] ...`) además de los tags syslog/journald de `vsftpd`, `ProFTPD` y `Pure-FTPd` (`format = "syslog_ftp"` o `"vsftpd"`).
- **Separación de Ruido Benigno (`ignored_lines` vs `parse_errors`):** Líneas ajenas en logs compartidos (como `CRON` o `sudo` en `/var/log/auth.log`, o procesos internos `postfix/qmgr` y `postfix/cleanup` en `/var/log/mail.log`) se contabilizan como `ignored_lines` en vez de contaminar `parse_errors`.
- **Seguridad Anti-Adversarial:** Toda IP extraída (IPv4, IPv6, `[IPv6]:port` o notación Postfix `[IPv6:2001:db8::1]`) se valida estrictamente con `Sockets.parse(IPAddr, ...)` antes de ingresar al motor.

---

## 3. Catálogo de las 16 Features por Servicio (`Features.jl`)

Los cuatro extractores producen un `FeatureVector = NTuple{16, Float32}` cuyas ranuras mantienen una **direccionalidad coherente** (las ranuras `1..12` y `15` crecen con la maliciosidad; la ranura `14` `iat_cv` decrece hacia `0` cuando la cadencia es robótica):

### A. Servicio `HTTP` (Ventanas por defecto: `10 s` / `60 s`)
| # | Feature | Qué detecta |
|---|---|---|
| 1–4 | `req_rate_10s`, `req_rate_60s`, `burst_ratio`, `ip_vs_global_rate_ratio` | Floods HTTP, micro-ráfagas y separación de pico viral global |
| 5–6 | `err_4xx_ratio`, `err_5xx_ratio` | Escaneo de rutas/fuzzing L7 y agotamiento de backend |
| 7–9 | `unique_path_ratio`, `path_entropy`, `avg_query_length` | *Scraping* masivo y *cache-busting* (`?rnd=...`) |
| 10–12 | `post_head_ratio`, `ua_diversity`, `empty_ua_ratio` | Floods `POST`/`HEAD`, rotación de UA y bots sin `User-Agent` |
| 13–14 | `iat_mean_ms`, `iat_cv` | Velocidad y periodicidad robótica ($CV \approx 0$) |
| 15–16 | `slow_req_ratio`, `bytes_per_req_log` | **Slowloris / RUDY** (`408`/`499` o duración $\ge 5$ s) y respuestas abortadas |

### B. Servicio `SSH` — OpenSSH (Ventanas por defecto: `30 s` / `300 s`)
| # | Feature | Qué detecta |
|---|---|---|
| 1–4 | `event_rate_short`, `event_rate_med`, `burst_ratio`, `ip_vs_global_rate_ratio` | Fuerza bruta rápida y presión sostenida en ventana de 5 minutos |
| 5 | `auth_fail_ratio` | Proporción total de fallos (`Failed password`, `Invalid user`, `max_tries`) |
| 6 | `invalid_user_ratio` | Enumeración de usuarios inexistentes (`Invalid user <user>`) |
| 7 | `unique_user_ratio` | **Password Spraying** ($\ge 2$ usuarios distintos fallidos / total eventos) |
| 8 | `user_entropy` | Entropía de Shannon de las cuentas atacadas (`root`, `git`, `postgres`...) |
| 9 | `root_target_ratio` | Fracción de fallos dirigidos a `root` / `admin` / `administrator` |
| 10 | `preauth_disconnect_ratio` | Escáneres y agotamiento `MaxStartups` (`Connection closed ... [preauth]`) |
| 11 | `max_tries_exceeded_ratio` | `maximum authentication attempts exceeded` (fuerza bruta de claves/passwords) |
| 12 | `zero_success_flag` | `1.0` si **no** hay ningún `Accepted` en la ventana y $\ge 2$ eventos sospechosos; `0.0` si hay sesiones válidas |
| 13–14 | `iat_mean_ms`, `iat_cv` | Bots *low-and-slow* con temporizador fijo |
| 15 | `banner_timeout_ratio` | `Did not receive identification string` / `Timeout before authentication` |
| 16 | `port_churn_log` | $\ln(1 + \text{puertos\_origen\_únicos})$ |

### C. Servicio `SMTP` — Postfix + Dovecot (Ventanas por defecto: `30 s` / `300 s`)
| # | Feature | Qué detecta |
|---|---|---|
| 1–4 | `event_rate_short`, `event_rate_med`, `burst_ratio`, `ip_vs_global_rate_ratio` | Ráfagas SMTP/IMAP y campañas SASL lentas en 5 minutos |
| 5 | `sasl_auth_fail_ratio` | Fallos de login en Postfix (`SASL ... authentication failed`) y Dovecot (`auth failed`) |
| 6 | `rcpt_reject_5xx_ratio` | **Directory Harvesting** (`550 User unknown`) y sondeo Open Relay (`554`) |
| 7 | `unique_account_ratio` | **SASL Password Spraying / Harvesting** ($\ge 2$ buzones distintos fallidos / eventos) |
| 8 | `account_entropy` | Entropía de Shannon de buzones probados (`info@`, `ceo@`, `billing@`...) |
| 9 | `tempfail_4xx_ratio` | Insistencia agresiva frente a rechazos temporales `450/451/454` |
| 10 | `lost_conn_preauth_ratio` | Postfix `lost connection after AUTH/EHLO` + Dovecot `Disconnected (no auth attempts)` |
| 11 | `protocol_abuse_ratio` | `too many errors`, `improper command pipelining`, comandos no-SMTP |
| 12 | `zero_success_flag` | `1.0` si `0` envíos/logins exitosos (`client=` / `Login:`) con $\ge 2$ fallos |
| 13–14 | `iat_mean_ms`, `iat_cv` | Periodicidad robótica de botnets de spam/credential stuffing |
| 15 | `slow_timeout_ratio` | `timeout after ...` y `Disconnected: Inactivity` |
| 16 | `multi_proto_flag` | `1.0` si la misma IP ataca simultáneamente Postfix y Dovecot |

### D. Servicio `FTP` — `vsftpd` + `ProFTPD` + `Pure-FTPd` (Ventanas por defecto: `30 s` / `300 s`)
| # | Feature | Qué detecta |
|---|---|---|
| 1–4 | `event_rate_short`, `event_rate_med`, `burst_ratio`, `ip_vs_global_rate_ratio` | Fuerza bruta rápida y campañas FTP lentas en ventana de 5 minutos |
| 5 | `auth_fail_ratio` | Proporción total de fallos (`FAIL LOGIN`, `530`, `Login failed`, `Authentication failed`) |
| 6 | `invalid_user_ratio` | Enumeración de usuarios inexistentes (`No such user`) y abuso `anonymous`/`ftp` |
| 7 | `unique_user_ratio` | **Password Spraying FTP** ($\ge 2$ usuarios distintos fallidos / total eventos) |
| 8 | `user_entropy` | Entropía de Shannon de los usuarios atacados |
| 9 | `priv_anon_target_ratio` | Fracción de fallos dirigidos a cuentas privilegiadas o anónimas (`root`, `admin`, `ftp`, `anonymous`) |
| 10 | `preauth_disconnect_ratio` | Fallos/cortes TLS pre-autenticación y desconexiones sin sesión (`?@IP` en Pure-FTPd) |
| 11 | `protocol_abuse_ratio` | `Illegal PORT`, respuestas `500/502/550/553`, `maximum login attempts`, `too many connections` |
| 12 | `zero_success_flag` | `1.0` si **no** hay ningún login válido (`OK LOGIN` / `Login successful` / `is now logged in`) con $\ge 2$ eventos sospechosos |
| 13–14 | `iat_mean_ms`, `iat_cv` | Bots *low-and-slow* con intervalos periódicos ($CV \approx 0$) |
| 15 | `timeout_ratio` | Timeouts de sesión (`421` / `timeout`) |
| 16 | `port_churn_log` | $\ln(1 + \text{fuentes\_secundarias\_únicas})$ |

---

## 4. Motor ML Híbrido y Salvaguardas Anti-Falsos Positivos

1. **Cold-Start (`IsolationForest.jl`) + Filtro Anti-Envenenamiento de Warmup:**
   - Cada servicio entrena su propio bosque de árboles planos (`IsoTree`, **0 bytes asignados en inferencia**) con escalas base calibradas por protocolo (`HTTP_SCALE_FLOORS`, `SSH_SCALE_FLOORS`, `SMTP_SCALE_FLOORS`, `FTP_SCALE_FLOORS`).
   - `_is_obvious_warmup_outlier(fv, service)` impide que ataques evidentes en curso al arrancar entren al buffer de entrenamiento inicial.
2. **Office-NAT Guard (`zero_success_flag == 0`) en SSH, SMTP y FTP:**
   - Si una IP cuenta con logins/transacciones exitosas verificadas en la ventana (`Accepted publickey/password`, `postfix client=`, `dovecot Login:`, `OK LOGIN` / `Login successful`) y los errores representan menos del 50% de su actividad, el motor atenúa el score no supervisado (`0.55x`) y exige $\ge 2$ cuentas fallidas distintas antes de activar ratios de *spraying*. Así, un desarrollador que se equivoca una vez de clave o una oficina con un cliente mal configurado jamás son bloqueados.
3. **Flash-Crowd Guard en HTTP ("Efecto Super Bowl"):**
   - Amortigua la adaptación de `ewma_rate` (`0.005`) durante picos globales con ratio `2xx >= 80%`, protegiendo visitantes distribuidos sanos mientras sigue bloqueando atacantes reales durante el evento viral.
4. **Fusión Supervisada (`EvoTrees.jl`) + Gestión Exacta de `mlban-hook`:**
   - Los desbaneos administrativos (`mlban unban` o `fail2ban-client set <jail> unbanip <IP>` antes de expirar `bantime`) registran **Falsos Positivos** con peso `2.5x` y decaimiento temporal exponencial ($e^{-0.05 \cdot \text{días}}$) en SQLite, activando la fusión híbrida $S(x) = (1-\alpha)s_{\text{IF}}(x) + \alpha P_{\text{EvoTrees}}(x)$.
   - Las expiraciones naturales de `bantime` en `fail2ban` se detectan mediante `last_ban_timestamp(store, service, ip)` y `fail2ban_bantime_sec`, ignorándose (`ban_expired_ignored`) para nunca contaminar el entrenamiento con ataques reales expirados.
5. **Protección Multicapa contra Envenenamiento de Datos (*Data Poisoning*):**
   - **Buffer con Reservoir Sampling y Cuotas por IP/Subred (`TrainingBuffer.jl`):** Cada IP aporta como máximo `poison_per_ip_cap` (16) muestras y cada subred (`/24` IPv4, `/48` IPv6, incluyendo IPv4-mapped `::ffff:`) como máximo `poison_per_subnet_cap` (64) sobre `normal_buffer_size` (4096).
   - **Admisión Estricta + Purga al Banear:** Solo tráfico claramente normal (`s_final < poison_admit_score`, default `0.55`) fuera de *flash-crowd* entra al buffer. Al banear (automático o manual), `purge_ip!` elimina en $O(k)$ todas las muestras previas de esa IP.
   - **Anchor Set + Sanitización (Trim) + Envolvente Robusta:** Se mezcla una fracción (`anchor_fraction = 0.25`) del baseline limpio inicial, se recorta la cola más anómala (`retrain_trim_fraction = 0.02`) y `IsolationForest` calcula envolventes por cuantiles (`0.5%`/`99.5%`) en vez de `min/max` crudos.
   - **Guardia de Deriva y Canarios de Ataque:** Antes de hacer *hot-swap*, el candidato debe cumplir deriva máxima de medianas (`max_retrain_drift = 1.5`) y mantener recall $\ge$ `canary_min_recall` (`0.90`) sobre ataques confirmados de SQLite + canarios sintéticos por protocolo. Si falla, se conserva el modelo anterior (`:rejected_poison_guard`). El administrador puede aceptar un cambio legítimo de tráfico con `mlban retrain --force`.
   - **Deduplicación de Feedback por IP + Integridad HMAC-SHA256:** `fetch_feedback_rows` limita a `poison_feedback_per_ip_cap` (8) entradas recientes por `(ip, label)`. Los snapshots `.jls` se firman con HMAC-SHA256 (`MLBN1` + MAC) y se verifican en tiempo constante **antes** de llamar a `deserialize`; modelos sin firma, alterados o legacy se descartan de forma segura para re-warmup.
6. **Resistencia a Evasión Adversarial (Ensemble + Señales Robustas):**
   - **Side-Channel `RobustSignals` (8 señales monótonas en ventana larga):** Sin alterar el `FeatureVector` de 16 dimensiones ni invalidar modelos/feedback, calcula conteos absolutos en `long_window_sec`, destinos fallidos distintos, tasa de fallos/min y peor sub-bucket 10–30 s.
   - **Evaluación Anticipada (`early_eval_bad_events`):** Evita evasión por volumen bajo por debajo de `min_requests_to_score`.
   - **Ensemble de 4 Miembros (Soft-OR + Votación 2-de-3 a `0.75`):**
     - **M1 (`IsolationForest` por subespacios aleatorios `subspace_k=10`):** Dificulta el mimetismo de envolvente.
     - **M2 (`EvoTrees` con veto acotado `max_sup_suppression=0.20`):** Suprime FPs sin poder anular un score extremo de IF.
     - **M3 (`RobustDetector`):** Scorer monótono no entrenable; añadir tráfico benigno de relleno jamás baja el score.
     - **M4 (`SubnetDetector` + `SubnetAggregator`):** Agrega fallos por `/24` IPv4 y `/48` IPv6; nunca banea IPs limpias en subredes compartidas y permite escalado opcional a ban CIDR (`subnet_ban_cidr = true`) respetando whitelist.
   - **Office-NAT Guard endurecido (`nat_guard_max_fails=5`) + Anti-Oráculo (`threshold_jitter=0.015`, `ban_jitter_sec=0.35`):** Bloquea abuso con credencial válida y dificulta el sondeo binario del umbral.

---

## 5. Enriquecimiento GeoIP (`GeoIP.jl`) y Motor Threat Intel (`ThreatIntel.jl`)

- **Lector `.mmdb` 100% Julia (`GeoIP.jl`):** Decodifica directamente bases binarias MaxMind GeoLite2 (Country y ASN) y DB-IP Lite mediante `Mmap` zero-copy, sin depender de `libmaxminddb` ni bindings C. Detecta cambios de `mtime` y soporta recarga atómica en caliente (`mlban intel-reload`).
- **Árboles de Intervalos CIDR Lock-Free (`ThreatIntel.jl`):** Parsea hasta **64 feeds** simultáneos (archivos locales `paths` y/o URLs remotas `[[intel.feeds]]` con caché persistente en disco `data/intel_cache`) en rangos fusionados `IntervalV4` y `IntervalV6` con máscara de bits `UInt64`, resolviendo pertenencia en $O(\log N)$ sin locks en la ruta crítica mediante intercambio atómico de snapshot (`IntelSnapshot`).
- **Políticas combinadas (`mode = "enrich" | "hybrid" | "block"`):**
  - `enrich`: enriquece decisiones SQLite, `mlban explain`, alertas y `Source` de CrowdSec (`cn`/`as_number`) sin alterar el score ML.
  - `hybrid` *(por defecto)*: suma `feed_score_boost` (`+0.25`) ante match en feed —o dispara bloqueo inmediato (`member = :intel`) al primer evento malicioso si `ban_on_bad_event = true`—, suma `country_score_boost` (`+0.08`) en `high_risk_countries` y fuerza bloqueo ante evento malicioso en `blocked_countries`.
  - `block`: fuerza bloqueo inmediato ante cualquier coincidencia en feeds o `blocked_countries`.

---

## 6. Explicabilidad Forense en Tiempo Real (`mlban explain <IP>`)

`mlban explain <IP> [--service S] [--json]` consulta en vivo al daemon a través del Unix Domain Socket ejecutando una **evaluación sin efectos secundarios** (`explain_ip`):
- Muestra subred (`/24` o `/48`) y contexto completo **GeoIP / ASN / Threat Intel** (`country`, `AS...`, feeds coincidentes, `policy_mode`, `score_boost`, `force_ban`).
- Para cada servicio activo (`HTTP`, `SSH`, `SMTP`, `FTP`), reporta:
  - Estado del motor (`warming_up`, `cold_start`, `hybrid`) y del actuador (`jail`, `mode`, estado `CrowdSec`, `whitelisted`, `currently_banned` + segundos restantes, `immune` + segundos restantes).
  - Ocupación de la ventana deslizante (`events_in_window / min_requests_to_score` y `last_seen_ago`).
  - **Live Eval:** acción proyectada (`would_action`), miembro ganador (`hybrid`, `robust`, `subnet`, `vote`, `intel`, `geoip`), desglose exacto de scores `[if, sup, robust, subnet, boost]` frente al umbral (`thr`) y **`Top Signals`** (las features más influyentes por protocolo).
  - Señales colectivas de subred (`bad_ips / tau_ips`, `bad_events / tau_events`, `distinct_ips`) e historial SQLite (`decisions`, `feedback_tp`, `feedback_fp`).
- Con `--json`, emite el payload estructurado completo para integración con SIEM/SOAR o dashboards.

---

## 7. Pipeline Asíncrono de Alertas (`Alerts.jl`) y Actuación Dual (`fail2ban` / `CrowdSec`)

- **Despacho no bloqueante (`AlertManager`):** Usa un `Channel{AlertEvent}(256)` acotado con worker asíncrono para que la latencia de red hacia APIs externas jamás bloquee el parseo de logs ni la ejecución de baneos.
- **Canales nativos:** **Telegram Bot API** (formato HTML enriquecido con GeoIP/ASN/feeds y soporte de `thread_id` para grupos con tópicos) y múltiples **Webhooks** (`json`, `slack` con bloques estructurados y `discord` con *embeds* coloreados por severidad, más headers HTTP personalizados).
- **Control anti-tormenta:** Deduplicación por `(kind, service, ip)` (`dedup_window_sec = 300 s`), límite de tasa por minuto (`max_alerts_per_minute = 20`) con emisión automática de un mensaje resumen `:digest` al recuperarse la ventana, y reintentos con backoff (`max_retries = 2`).
- **Actuación Dual (`Actuator.jl` + `CrowdSec.jl`):** Soporta `dry-run`, `fail2ban`, `crowdsec` y `both` (`fail2ban` + `CrowdSec` en paralelo con degradación parcial segura), con sincronización periódica de desbaneos externos desde LAPI (`reconcile_crowdsec_unbans!`) y métricas Prometheus completas (`mlban_intel_entries`, `mlban_intel_hits_total`, `mlban_alerts_total`, `mlban_crowdsec_decisions_total`, `mlban_crowdsec_errors_total`).

---

## 8. Novedades `v0.3.0`: VPN (`:vpn`), Modelos Secuenciales (`GRU`/`LSTM`), Cluster Multi-Host y Web UI

1. **Servicio `:vpn` (OpenVPN + WireGuard):**
   - Parser sin regex (`parse_vpn_result`) para OpenVPN (syslog + nativo `/var/log/openvpn/*.log`) y WireGuard (syslog kernel, `dmesg`, `journalctl -kf` vía `journal_kernel = true`).
   - 16 features específicas (`VPN_FEATURE_NAMES`: `handshake_fail_ratio`, `auth_fail_ratio`, `tls_crypt_mac_fail_ratio`, `zero_tunnel_flag`, `port_proto_churn_log`, etc.) y `VPN_SCALE_FLOORS`.
2. **Modelos Secuenciales (`SequenceModel.jl` — `GRU` / `LSTM` 100% Julia):**
   - 5.º miembro del ensemble sobre secuencias ordenadas de `CompactEvent` ($D=8$, $T \le 24$), implementado en `Float32` con `LinearAlgebra.mul!` y `SequenceScratch` preasignado (**0 bytes asignados en inferencia**).
   - Entrenado con BPTT analítico + AdamW durante `retrain_hybrid!` y persistido bajo firma HMAC-SHA256 (`MLBN2`).
3. **Arquitectura Multi-Host (`Cluster.jl` — `agent` + `collector`):**
   - Inferencia y bloqueo en el borde (`agent`) sin dependencia crítica de red; sincronización periódica firmada con HMAC-SHA256 (`POST /api/v1/cluster/sync`) hacia `collector`.
   - Promoción y propagación de `global_ban` y `global_unban` (respetando whitelists locales) y compartición de feedback supervisado.
4. **UI Web de Observabilidad (`WebUI.jl`):**
   - SPA embebido en loopback (`127.0.0.1:9180`), **read-only por defecto** (`POST /api/v1/actions/*` responde `403`), con acciones admin opcionales protegidas por Bearer Token en tiempo constante.

---

## 9. Novedades `v1.0.0`: API REST v1, Dashboard SVG, Multi-Tenancy, Plugins y Auditoría Enterprise

1. **Multi-Tenancy Lógico (`tenant_id`):**
   - `MLBanDaemon` indexa pipelines por `(tenant_id, service)` (`tenant_pipelines`), manteniendo `pipelines` para `"default"` (retrocompatible).
   - Aislamiento de modelos (`hybrid_<tenant>_<service>.jls`), whitelists dinámicas (`tenant_whitelists`), decisiones/feedback/model_runs/audit_log en SQLite WAL y alcance de API Keys RBAC.
2. **Modo Enterprise y Auditoría Inmutable (`Audit.jl`):**
   - Tabla `audit_log` con cadena criptográfica SHA-256 / HMAC-SHA256 (`prev_hash` → `entry_hash`) bajo `storage.lock`.
   - Verificación determinista (`verify_audit_chain` / `GET /api/v1/audit/verify` / `mlban audit-verify`) y exportación compliance en **JSONL**, **CSV** y **CEF**.
   - **RBAC** con API keys hasheadas en SHA-256 y comparación en tiempo constante: `viewer`, `operator`, `auditor` y `admin` con scope por `tenant_id` o `*`.
3. **Plugins Comunitarios (`Plugins.jl`):**
   - Manifiestos declarativos `plugin.toml` (`parser` sin ReDoS, `enricher` CIDR/HTTP, `actuator` webhook asíncrono) + hot reload y enable/disable en caliente.
   - Módulos nativos `.jl` deshabilitados por defecto (`allow_julia_plugins = false`); solo se cargan en un `Module` aislado con `Base.invokelatest` si su hash SHA-256 coincide en tiempo constante con `allowed_sha256`.
4. **API REST v1 Completa (`RestAPI.jl`) y Dashboard SVG (`WebUI.jl`):**
   - CRUD completo sobre `/api/v1/` (`overview`, `decisions` paginado, `timeseries`, `analytics`, `explain`, `nodes`, `bans`, `whitelists`, `tenants`, `plugins`, `audit`, `models/retrain`), especificación **OpenAPI 3.1** (`GET /api/v1/openapi.json`) y rate limiter deslizante (`429 Too Many Requests`).
   - SPA embebida (0 dependencias externas) con 4 gráficos SVG interactivos (`ts-chart` apilado multi-servicio, `member-donut`, `geo-chart` y `score-hist`), selector de tenant, visor de plugins y consola de auditoría.

---

## 10. Rendimiento y Validación

En contenedor Docker aislado (`docker/run_e2e.sh`):
- **Suite completa:** **896 / 896 tests en verde** (`1m10.2s`) cubriendo los 5 protocolos (`HTTP`, `SSH`, `SMTP`, `FTP`, `VPN`), modelos secuenciales `GRU`/`LSTM` (verificación BPTT + 0 alocaciones + persistencia `MLBN2`), cluster multi-host (`1 collector + 2 agents` + HMAC-SHA256), multi-tenancy, auditoría SHA-256/HMAC + RBAC, plugins declarativos y allowlisted `.jl`, REST API v1 / OpenAPI 3.1 / rate limiter, Dashboard SVG (4 gráficos), GeoIP `.mmdb`, Threat Intel CIDR, alertas Telegram/Webhooks, `mlban explain`, CrowdSec LAPI y defensas anti-envenenamiento/evasión.
- **Latencia mediana de evaluación híbrida:** **0.1516 ms** por evaluación (`0 bytes` asignados en `anomaly_score` y en `predict_sequence_prob!`).
