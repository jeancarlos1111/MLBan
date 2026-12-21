# Guía de Instalación, Configuración y Operación Multi-Servicio (`HTTP` + `SSH` + `SMTP` + `FTP`)

Este manual detalla cómo instalar y configurar **MLBan** en un servidor Linux para proteger simultáneamente **servidores web (Nginx, Apache, Caddy)**, **OpenSSH**, **servidores de correo (Postfix + Dovecot)** y **servidores FTP (`vsftpd`, `ProFTPD`, `Pure-FTPd`)** integrados con `fail2ban` y/o **CrowdSec (Cloudflare CDN)**, incluyendo **GeoIP + Threat Intel feeds**, **alertas Telegram/Webhooks** y diagnóstico forense con **`mlban explain <IP>`**.

---

## 1. Requisitos Previos

- **Linux** (`x86_64` o `aarch64`: Debian 12+, Ubuntu 24.04+, RHEL/Rocky/Alma 9+, Arch, Fedora).
- **`fail2ban`** activo (cuando se usa `mode = "fail2ban"`).
- **Sin dependencia de Julia ni Python en producción**: los binarios compilados (`mlban` y `mlband`) son 100% autocontenidos.

---

## 2. Instalación en Servidor Linux (Binario Compilado — Por Defecto)

### Opción A: Instalar desde Release Precompilado (Recomendado)
Descarga el tarball para tu arquitectura (`x86_64` o `aarch64`) desde GitHub Releases y ejecuta `install.sh`:

```bash
ARCH="$(uname -m)" # x86_64 o aarch64
VER="0.2.0"

tar -xzf "mlban-${VER}-linux-${ARCH}.tar.gz"
cd "mlban-${VER}-linux-${ARCH}"

# Instala /opt/mlban/bin/{mlban,mlband} + symlinks en /usr/local/bin + /etc/mlban/mlban.toml
# Añade --with-fail2ban --with-systemd para instalar también jails y servicio systemd
sudo ./install.sh --with-fail2ban --with-systemd
```

### Opción B: Compilar el Tarball Standalone Localmente (Reproducible con Docker)
Si prefieres compilar tu propio binario sin instalar Julia en el servidor:

```bash
# Genera ./dist/mlban-0.2.0-linux-<arch>.tar.gz y SHA256SUMS (portables)
docker build -f docker/Dockerfile.build --target export --output type=local,dest=./dist .
```

*(Para compilar directamente con Julia local optimizado para tu CPU: `julia --project=. scripts/compile_sysimage.jl` genera `build/mlban_app/bin/{mlban,mlband}`; luego `sudo ./scripts/install.sh`.)*

---

### Modo Opcional (Desarrollo / Desde Código Fuente con Julia)
Solo si quieres modificar el código fuente o depurar sin recompilar el binario (requiere **Julia 1.10 LTS o 1.11+**):

```bash
sudo mkdir -p /opt/mlban /etc/mlban /var/lib/mlban/models /run/mlban
sudo cp -r Project.toml src bin scripts config /opt/mlban/
sudo chmod +x /opt/mlban/bin/mlban /opt/mlban/bin/mlband
sudo ln -sf /opt/mlban/bin/mlban /usr/local/bin/mlban
sudo ln -sf /opt/mlban/bin/mlband /usr/local/bin/mlband
sudo julia --project=/opt/mlban -e 'using Pkg; Pkg.instantiate(); Pkg.precompile()'

# Opcional en modo fuente: sysimage rápido solo para CLI (~30-45 s) o completo
sudo julia -e 'using Pkg; Pkg.add("PackageCompiler")'
sudo julia --project=/opt/mlban /opt/mlban/scripts/compile_sysimage.jl --target=cli
# o sysimage completo: --target=all --mode=sysimage
```

---

## 3. Preparar Fuentes de Logs por Servicio

### A. HTTP (Nginx / Apache / Caddy)
En Nginx (`/etc/nginx/nginx.conf`), añade `$request_time` al final del formato Combined para máxima precisión ante ataques lentos (Slowloris/RUDY):
```nginx
log_format combined_rt '$remote_addr - $remote_user [$time_local] '
                       '"$request" $status $body_bytes_sent '
                       '"$http_referer" "$http_user_agent" $request_time';

access_log /var/log/nginx/access.log combined_rt;
```
*(También soporta Apache `combined` estándar y logs JSON nativos de Caddy v2 con `format = "auto"` o `"caddy_json"`).*

### B. SSH (OpenSSH)
Puedes elegir cualquiera de las dos fuentes (o ambas):
1. **Archivo syslog:** `/var/log/auth.log` (Debian/Ubuntu) o `/var/log/secure` (RHEL/Rocky), tanto con timestamps clásicos `Dec 13 09:15:46` como ISO-8601 `2026-12-13T09:15:46-04:00`.
2. **Systemd Journal (`journalctl -f`)** *(ideal en Debian 12+ / Fedora / Arch sin `rsyslog`)*:
   En `[services.ssh]` configura `paths = []` y `journal_units = ["ssh.service", "sshd.service"]`.

### C. SMTP / Correo (Postfix + Dovecot)
1. **Archivo syslog:** `/var/log/mail.log` o `/var/log/maillog`.
2. **Systemd Journal:** `paths = []` y `journal_units = ["postfix.service", "postfix@-.service", "dovecot.service"]`.

### D. FTP (`vsftpd` / `ProFTPD` / `Pure-FTPd`)
1. **Archivo nativo `vsftpd`:** `/var/log/vsftpd.log` (el parser `format = "syslog_ftp"` autodetecta tanto el formato nativo `Sun Dec 13 09:15:46 2026 [pid 123] ...` como syslog).
2. **Archivo syslog (`ProFTPD` / `Pure-FTPd` / `vsftpd`):** `/var/log/syslog`, `/var/log/auth.log` o `/var/log/proftpd/proftpd.log`.
3. **Systemd Journal:** `paths = []` y `journal_units = ["vsftpd.service"]` (o `proftpd.service` / `pure-ftpd.service`).

---

## 4. Configurar los Jails Dedicados en `fail2ban`

Copia el hook parametrizado por servicio y la definición de los 4 jails (`mlban-http`, `mlban-ssh`, `mlban-smtp`, `mlban-ftp`):

```bash
sudo cp /opt/mlban/config/fail2ban/action.d/mlban-hook.conf /etc/fail2ban/action.d/mlban-hook.conf
sudo cp /opt/mlban/config/fail2ban/jail.d/mlban.local /etc/fail2ban/jail.d/mlban.local
```

Si ejecutas el daemon bajo `systemd` con socket en `/run/mlban/mlban.sock`, ajusta `actionunban` en `/etc/fail2ban/action.d/mlban-hook.conf`:

```ini
[Definition]
actionstart =
actionstop =
actioncheck =
actionban =
actionunban = /usr/local/bin/mlban --socket /run/mlban/mlban.sock notify-unban <ip> --service <service> || true

[Init]
service = http
```

Recarga `fail2ban` y verifica los 4 jails:
```bash
sudo fail2ban-client reload
sudo fail2ban-client status mlban-http
sudo fail2ban-client status mlban-ssh
sudo fail2ban-client status mlban-smtp
sudo fail2ban-client status mlban-ftp
```

> [!TIP]
> **¿Prefieres bloquear todos los puertos cuando una IP ataca cualquier servicio?**
> Basta con apuntar `jail_name = "mlban"` en los tres bloques `[services.*.actuator]` y definir un único jail `[mlban]` con `action = %(banaction_allports)s` en `mlban.local`.

---

## 4b. Integración Nativa con CrowdSec y Cloudflare CDN (`mode = "crowdsec"` o `"both"`)

MLBan incluye un cliente REST nativo en Julia para **CrowdSec Local API (LAPI)** sin requerir scripts intermedios ni subprocesos. Esto permite bloquear ataques tanto en el firewall local de Debian (`crowdsec-firewall-bouncer-nftables`) como en el **Edge de Cloudflare** (`crowdsec-cloudflare-bouncer` / Cloudflare Workers), deteniendo ataques DDoS L7 y *low-and-slow* antes de que consuman recursos del servidor origen.

### 1. Credenciales Zero-Config en Debian
Si `mlband` corre como `root` en el mismo servidor donde está instalado CrowdSec, **no necesitas copiar contraseñas**: MLBan lee automáticamente `url`, `login` y `password` de `/etc/crowdsec/local_api_credentials.yaml`.

Si prefieres registrar una identidad dedicada para MLBan (recomendado para auditoría clara en CrowdSec):
```bash
sudo cscli machines add mlban --auto --file /etc/crowdsec/mlban_credentials.yaml
sudo chmod 600 /etc/crowdsec/mlban_credentials.yaml
```

### 2. Configurar `[crowdsec]` y Remediación Turnstile (`captcha` -> `ban`) en `mlban.toml`
- **`mode = "crowdsec"`**: Envía todas las decisiones a CrowdSec LAPI (ideal si usas `crowdsec-firewall-bouncer` en Debian + `crowdsec-cloudflare-bouncer` en Cloudflare).
- **`mode = "both"`**: Bloquea simultáneamente en `fail2ban` local **y** en CrowdSec LAPI.

```toml
[defaults.actuator]
mode = "crowdsec"                 # O "both" para combinar fail2ban + CrowdSec
fail2ban_bantime_sec = 3600.0

[crowdsec]
credentials_path = "/etc/crowdsec/mlban_credentials.yaml" # O "/etc/crowdsec/local_api_credentials.yaml"
decision_type = "ban"             # Bloqueo duro por defecto para SSH/SMTP/FTP
bantime_sec = 14400.0             # Opcional: 4h de bloqueo en CrowdSec / Cloudflare (0.0 hereda fail2ban_bantime_sec)
origin = "mlban"
scenario_prefix = "mlban"         # Publica scenarios "mlban/http", "mlban/ssh", etc.
sync_external_unbans = true       # Detecta `cscli decisions delete` externos como Falsos Positivos (FP)

# En HTTP detrás de Cloudflare: presentar Turnstile/Challenge ante anomalías moderadas
# y escalar automáticamente a bloqueo duro ("ban") en ataques severos (score >= 0.97)
[services.http.crowdsec]
decision_type = "captcha"
captcha_escalate_score = 0.97
```

### 3. Verificar Conectividad LAPI y Decisiones
```bash
# Verifica login JWT contra LAPI y muestra la política activa por servicio
sudo mlban crowdsec-status

# Inspecciona decisiones creadas por MLBan en CrowdSec
sudo cscli decisions list --origin mlban
```

> [!NOTE]
> **Feedback Loop Bidireccional con CrowdSec**
> - Ejecutar `sudo mlban unban <IP>` elimina automáticamente la decisión en CrowdSec LAPI (`DELETE /v1/decisions`), otorga inmunidad y registra Falso Positivo (FP).
> - Si eliminas una decisión directamente con `sudo cscli decisions delete -i <IP>` o desde CrowdSec Console antes de que expire su `bantime`, el bucle periódico de MLBan lo detecta y registra automáticamente el FP e inmunidad local (ignorando expiraciones naturales y fallos transitorios de red).

---

## 5. Configuración Multi-Servicio (`/etc/mlban/mlban.toml`)

El archivo `mlban.toml` utiliza herencia limpia en dos niveles: `[defaults.*]` define valores compartidos y cada `[services.<http|ssh|smtp|ftp>]` habilita/deshabilita el servicio (`enabled = true/false`) y ajusta sus ventanas o umbrales:

```toml
[daemon]
socket_path = "/run/mlban/mlban.sock"
db_path = "/var/lib/mlban/mlban.sqlite"
model_dir = "/var/lib/mlban/models"
gc_interval_sec = 30.0

[metrics]
enabled = true
host = "127.0.0.1"                # Endpoint Prometheus: http://127.0.0.1:9108/metrics (+ /healthz)
port = 9108
textfile_path = ""                # Opcional: archivo .prom atómico para node_exporter
collect_process = true            # ProcessCollector (/proc/self)
collect_gc = true                 # GCCollector (Julia GC)

[defaults.actuator]
mode = "dry-run"                  # Cambiar a "fail2ban" tras validar en dry-run
max_bans_per_minute = 30
circuit_breaker_override_score = 0.98
ban_cooldown_sec = 300.0
fail2ban_bantime_sec = 3600.0     # Debe coincidir con `bantime` de mlban.local
unban_immunity_sec = 3600.0
whitelist = [
    "127.0.0.1/8",
    "::1/128",
    "10.0.0.0/8",
    "192.168.0.0/16",
]

[defaults.ml]
if_n_trees = 128
if_sample_size = 256
if_contamination = 0.01
retrain_interval_minutes = 60
fp_sample_weight = 2.5
# Protección contra envenenamiento (data poisoning)
poison_admit_score = 0.55
poison_per_ip_cap = 16
poison_per_subnet_cap = 64
normal_buffer_size = 4096
anchor_fraction = 0.25
retrain_trim_fraction = 0.02
max_retrain_drift = 1.5
canary_min_recall = 0.90
poison_feedback_per_ip_cap = 8

[defaults.ensemble]
enabled = true
subspace_k = 10
max_sup_suppression = 0.20
robust_threshold = 0.95
subnet_threshold = 0.95
vote_threshold = 0.75
vote_k = 2
nat_guard_max_fails = 5
threshold_jitter = 0.015
ban_jitter_sec = 0.35
subnet_ban_cidr = false           # Opcional: banear /24 o /48 completo en botnets severas
subnet_ban_cidr_min_bad_ips = 12

# --- HTTP / HTTPS ---
[services.http]
enabled = true
paths = ["/var/log/nginx/access.log"]
journal_units = []
format = "auto"                   # "auto" | "combined" | "caddy_json"

[services.http.windows]
short_window_sec = 10.0
medium_window_sec = 60.0

[services.http.ml]
ban_threshold = 0.92
min_requests_to_score = 15
warmup_samples = 200

[services.http.actuator]
jail_name = "mlban-http"

# --- SSH (OpenSSH) ---
[services.ssh]
enabled = true
paths = ["/var/log/auth.log"]     # O dejar [] y usar journal_units = ["ssh.service"]
journal_units = []
format = "syslog_ssh"

[services.ssh.windows]
short_window_sec = 30.0
medium_window_sec = 300.0         # Ventana de 5 min para capturar password spraying lento

[services.ssh.ml]
ban_threshold = 0.90
min_requests_to_score = 5
warmup_samples = 100

[services.ssh.actuator]
jail_name = "mlban-ssh"
max_bans_per_minute = 20

# --- SMTP / Correo (Postfix + Dovecot) ---
[services.smtp]
enabled = true
paths = ["/var/log/mail.log"]     # O dejar [] y usar journal_units = ["postfix.service", "dovecot.service"]
journal_units = []
format = "syslog_smtp"

[services.smtp.windows]
short_window_sec = 30.0
medium_window_sec = 300.0

[services.smtp.ml]
ban_threshold = 0.90
min_requests_to_score = 6
warmup_samples = 100

[services.smtp.actuator]
jail_name = "mlban-smtp"
max_bans_per_minute = 20

# --- FTP (vsftpd / ProFTPD / Pure-FTPd) ---
[services.ftp]
enabled = false                   # Cambiar a true si expones FTP/FTPS
paths = ["/var/log/vsftpd.log"]   # O syslog / journal_units = ["vsftpd.service"]
journal_units = []
format = "syslog_ftp"             # Autodetecta vsftpd nativo + syslog vsftpd/proftpd/pure-ftpd

[services.ftp.windows]
short_window_sec = 30.0
medium_window_sec = 300.0

[services.ftp.ml]
ban_threshold = 0.90
min_requests_to_score = 5
warmup_samples = 100

[services.ftp.actuator]
jail_name = "mlban-ftp"
max_bans_per_minute = 20
```

> Si tu servidor no ofrece correo SMTP o FTP, simplemente deja `enabled = false` en `[services.smtp]` o `[services.ftp]`.

---

## 5b. Configurar GeoIP (`.mmdb`) y Threat Intel Feeds (`[geoip]` + `[intel]`)

MLBan incorpora un lector `.mmdb` 100% Julia (`Mmap`, compatible con **MaxMind GeoLite2** y **DB-IP Lite**) y un motor de listas CIDR IPv4/IPv6 lock-free para feeds locales y remotos:

```toml
[geoip]
enabled = true
country_db_path = "/var/lib/mlban/GeoLite2-Country.mmdb"
asn_db_path = "/var/lib/mlban/GeoLite2-ASN.mmdb"

[intel]
enabled = true
mode = "hybrid"                   # "enrich" (solo contexto) | "hybrid" (boost + ban en bad event) | "block" (ban inmediato)
cache_dir = "/var/lib/mlban/intel_cache"
refresh_interval_minutes = 360    # Refresco periódico automático de feeds remotos
timeout_sec = 15.0
feed_score_boost = 0.25           # Boost aplicado al score en modo "hybrid"
ban_on_bad_event = true           # Ban inmediato si la IP está en un feed y genera 1 evento malicioso
country_score_boost = 0.08
high_risk_countries = []          # Códigos ISO-3166-1 alpha-2, ej. ["KP", "IR"]
blocked_countries = []            # Países bloqueados en modo "block" o ante evento malicioso en "hybrid"
paths = []                        # Listas CIDR/IP locales opcionales (ej. ["/etc/mlban/custom_blocklist.txt"])

[[intel.feeds]]
name = "spamhaus_drop"
url = "https://www.spamhaus.org/drop/drop.txt"
```

Para recargar las bases `.mmdb` y refrescar los feeds en caliente sin reiniciar el daemon:
```bash
sudo mlban intel-reload
```

---

## 5c. Configurar Sistema de Alertas Asíncronas (`[alerts]`: Telegram y Webhooks)

MLBan envía notificaciones no bloqueantes ante baneos, activación de *circuit breaker* o alertas del guardia anti-envenenamiento (`poison_guard`), con deduplicación por IP, límite por minuto y mensaje resumen (`digest`):

```toml
[alerts]
enabled = true
events = ["ban", "circuit_break", "poison_guard"]   # Opcional: añadir "dry_ban"
dedup_window_sec = 300.0
max_alerts_per_minute = 20
max_retries = 2

[alerts.telegram]
enabled = true
bot_token = ""                    # Recomendado: usar variable de entorno MLBAN_TELEGRAM_BOT_TOKEN
chat_id = ""                      # Recomendado: usar variable de entorno MLBAN_TELEGRAM_CHAT_ID
thread_id = 0                     # Opcional: ID de tópico en supergrupos con Forum Topics
timeout_sec = 5.0

[[alerts.webhooks]]
name = "ops-slack"
enabled = true
url = ""                          # O variable de entorno MLBAN_WEBHOOK_URL
format = "slack"                  # "json" | "slack" | "discord"
timeout_sec = 5.0
# [alerts.webhooks.headers]
# Authorization = "Bearer <token>"
```

> [!TIP]
> Para no guardar secretos en `/etc/mlban/mlban.toml`, define `MLBAN_TELEGRAM_BOT_TOKEN`, `MLBAN_TELEGRAM_CHAT_ID` y/o `MLBAN_WEBHOOK_URL` mediante `systemctl edit mlband` (`EnvironmentFile=/etc/mlban/secrets.env` con permisos `600`).

Verifica todos los canales configurados de inmediato con:
```bash
sudo mlban alert-test
```

---

## 6. Servicio `systemd` y Comandos Operativos del CLI

```bash
sudo cp /opt/mlban/config/systemd/mlband.service /etc/systemd/system/mlband.service
echo 'export MLBAN_SOCKET=/run/mlban/mlban.sock' | sudo tee /etc/profile.d/mlban.sh
sudo systemctl daemon-reload
sudo systemctl enable --now mlband
```

### Referencia Rápida del CLI (`mlban`)
- **Estado global o de un servicio:**
  ```bash
  sudo mlban status
  sudo mlban status --service ssh
  ```
- **Auditar decisiones recientes y features explicables:**
  ```bash
  sudo mlban recent 25
  sudo mlban recent 15 --service smtp
  ```
- **Diagnóstico forense en vivo de una IP (`mlban explain <IP>`):**
  ```bash
  # Reporte legible con GeoIP/ASN, Threat Intel, evaluación en vivo, top signals, subred e historial SQLite
  sudo mlban explain 203.0.113.45

  # Filtrado por servicio o en JSON estructurado para SIEM/SOAR
  sudo mlban explain 203.0.113.45 --service ssh --json
  ```
  Ejemplo de salida:
  ```text
  === MLBan Forensic Explain: 203.0.113.45 (subnet: 203.0.113.0/24) ===
  GeoIP / Intel : country=RU | asn=AS64500 (Example Net) | feeds=spamhaus_drop | mode=hybrid | boost=0.25 | force_ban=false

  --- Service: SSH (engine=hybrid) ---
    Actuator    : jail=mlban-ssh mode=both cs_type=ban cs_tracked=true whitelisted=false banned=true (3540.0s) immune=false (0.0s)
    Window      : events=12/5 last_seen_ago=4.2s
    Live Eval   : would=ban member=hybrid final=0.964 (thr=0.90) [if=0.91, sup=0.94, robust=0.88, subnet=0.20, boost=0.25]
    Top Signals : unique_user_ratio=0.75, auth_fail_ratio=1.0, zero_success_flag=1.0
    Subnet      : bad_ips=1/8 bad_events=12/20 distinct_ips=1
    History     : decisions=1 feedback_tp=0 feedback_fp=0
  ```
- **Recargar GeoIP / Threat Intel, probar Alertas y verificar CrowdSec LAPI:**
  ```bash
  sudo mlban intel-reload
  sudo mlban alert-test
  sudo mlban crowdsec-status
  ```
- **Desbanear un falso positivo:**
  ```bash
  # En un servicio concreto:
  sudo mlban unban 198.51.100.25 --service ssh

  # O búsqueda automática en todos los servicios donde esa IP haya sido bloqueada:
  sudo mlban unban 198.51.100.25
  ```
- **Bloquear manualmente un atacante y registrar Verdadero Positivo (TP):**
  ```bash
  sudo mlban ban 203.0.113.80 --service smtp
  ```
- **Forzar reentrenamiento en caliente:**
  ```bash
  sudo mlban retrain
  sudo mlban retrain --service ssh
  ```

---

## 7. Suite de Pruebas Multi-Servicio en Docker Aislado

Ejecuta los **699 tests**, el benchmark de latencia y el escenario E2E completo con **Nginx + OpenSSH + Postfix/Dovecot + vsftpd + 4 jails reales en `fail2ban` + endpoint CrowdSec LAPI + `mlban explain` + CLI 100% Julia** sin afectar la máquina anfitriona:

```bash
docker compose -f docker-compose.test.yml run --rm --build mlban-test
```
