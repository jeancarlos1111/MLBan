# Arquitectura Interna y Motor ML Multi-Servicio de MLBan

Este documento describe en detalle cómo funciona **MLBan** para proteger simultáneamente **HTTP/HTTPS**, **SSH (OpenSSH)** y **SMTP/Correo (Postfix + Dovecot)**: su pipeline multi-fuente, la ingeniería de 16 características específicas por protocolo, el motor híbrido (`IsolationForest` + `EvoTrees`) y sus salvaguardas contra falsos positivos.

---

## 1. Aislamiento por Servicio (`ServicePipeline`)

El tráfico HTTP, las autenticaciones SSH y las transacciones de correo SMTP/IMAP tienen escalas temporales y distribuciones completamente distintas:
- En **HTTP**, un navegador legítimo envía 30 peticiones en 2 segundos; un flood envía cientos por segundo.
- En **SSH** o **SMTP**, un atacante de *Password Spraying* lento puede enviar apenas **1 intento cada 25 segundos** probando distintos usuarios durante 5 minutos para no activar jamás el `maxretry` clásico de `fail2ban`.

Por ello, `MLBanDaemon` instancia un **`ServicePipeline` independiente** por cada servicio habilitado (`:http`, `:ssh`, `:smtp`), cada uno con:
1. Sus propios lectores (`LogTailer` para archivos con rotación `inode`/`copytruncate` y/o `JournalTailer` para `journalctl -f -o short-iso`).
2. Su propio `SlidingWindowStore` (ej. ventanas de `10s / 60s` en HTTP frente a `30s / 300s` en SSH y SMTP) usando un único struct concreto `isbits` (`CompactEvent`, 48 bytes) libre de asignaciones en heap.
3. Su propio `HybridDetector` (`IsolationForest` + `EvoTrees` persistido en `hybrid_http.jls`, `hybrid_ssh.jls`, `hybrid_smtp.jls`).
4. Su propio `BanActuator` apuntando a su jail específico de `fail2ban` (`mlban-http`, `mlban-ssh`, `mlban-smtp`), de modo que un atacante web solo es bloqueado en `80/443`, un atacante SSH en `22` y un atacante de correo en `25/465/587/143/993/110/995` (o en un jail global si el administrador así lo configura).

---

## 2. Captura y Parsers Sin Regex Vulnerables (`Tailer.jl` & `Parser.jl`)

- **Archivos y Rotación (`LogTailer`):** Detecta tanto cambios de `inode` (`mv` + nuevo archivo) como truncados en sitio (`copytruncate`), reabriendo automáticamente el archivo.
- **Systemd Journal (`JournalTailer`):** Ejecuta `journalctl -f -n 0 -o short-iso -u <unidades>` en segundo plano con reconexión automática y cierre limpio del subproceso al detener el daemon.
- **Cabeceras Syslog Universales (`parse_syslog_header`):** Soporta tanto **RFC3164** clásico (`Dec 13 09:15:46` y días de un dígito `Dec  3 ...`) como **RFC5424 / ISO-8601** (`2026-12-13T09:15:46.500000-04:00` o `Z`) con conversión exacta de huso horario a Unix epoch UTC.
- **Separación de Ruido Benigno (`ignored_lines` vs `parse_errors`):** Líneas ajenas en logs compartidos (como `CRON` o `sudo` en `/var/log/auth.log`, o procesos internos `postfix/qmgr` y `postfix/cleanup` en `/var/log/mail.log`) se contabilizan como `ignored_lines` en vez de contaminar `parse_errors`.
- **Seguridad Anti-Adversarial:** Toda IP extraída (IPv4, IPv6, `[IPv6]:port` o notación Postfix `[IPv6:2001:db8::1]`) se valida estrictamente con `Sockets.parse(IPAddr, ...)` antes de ingresar al motor.

---

## 3. Catálogo de las 16 Features por Servicio (`Features.jl`)

Los tres extractores producen un `FeatureVector = NTuple{16, Float32}` cuyas ranuras mantienen una **direccionalidad coherente** (las ranuras `1..12` y `15` crecen con la maliciosidad; la ranura `14` `iat_cv` decrece hacia `0` cuando la cadencia es robótica):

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

---

## 4. Motor ML Híbrido y Salvaguardas Anti-Falsos Positivos

1. **Cold-Start (`IsolationForest.jl`) + Filtro Anti-Envenenamiento de Warmup:**
   - Cada servicio entrena su propio bosque de árboles planos (`IsoTree`, **0 bytes asignados en inferencia**) con escalas base calibradas por protocolo (`HTTP_SCALE_FLOORS`, `SSH_SCALE_FLOORS`, `SMTP_SCALE_FLOORS`).
   - `_is_obvious_warmup_outlier(fv, service)` impide que ataques evidentes en curso al arrancar entren al buffer de entrenamiento inicial.
2. **Office-NAT Guard (`zero_success_flag == 0`) en SSH y SMTP:**
   - Si una IP cuenta con logins/transacciones exitosas verificadas en la ventana (`Accepted publickey/password`, `postfix client=`, `dovecot Login:`) y los errores representan menos del 50% de su actividad, el motor atenúa el score no supervisado (`0.55x`) y exige $\ge 2$ cuentas fallidas distintas antes de activar ratios de *spraying*. Así, un desarrollador que se equivoca una vez de clave o una oficina con un teléfono desconfigurado jamás son bloqueados.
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

## 5. Rendimiento y Validación

En contenedor Docker aislado (`docker/run_e2e.sh`):
- **Suite completa:** **284 / 284 tests en verde** (~27.8 s) cubriendo parsers RFC3164/ISO-8601/IPv6, rotación de archivos, `JournalTailer`, aislamiento SQLite multi-servicio, Slowloris, Flash-Crowd, Password Spraying SSH, Credential Stuffing/Harvesting SMTP, protección Office-NAT, deduplicación exacta de hooks y expiración de `bantime`.
- **Latencia mediana de evaluación híbrida:** **~0.147 ms** por evaluación (`0 bytes` asignados en `anomaly_score`).
