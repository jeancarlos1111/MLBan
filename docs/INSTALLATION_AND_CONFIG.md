# Guía de Instalación, Configuración y Operación Multi-Servicio (`HTTP` + `SSH` + `SMTP`)

Este manual detalla cómo instalar y configurar **MLBan** en un servidor Linux para proteger simultáneamente **servidores web (Nginx, Apache, Caddy)**, **OpenSSH** y **servidores de correo (Postfix + Dovecot)** integrados con `fail2ban`.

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
VER="0.1.0"

tar -xzf "mlban-${VER}-linux-${ARCH}.tar.gz"
cd "mlban-${VER}-linux-${ARCH}"

# Instala /opt/mlban/bin/{mlban,mlband} + symlinks en /usr/local/bin + /etc/mlban/mlban.toml
# Añade --with-fail2ban --with-systemd para instalar también jails y servicio systemd
sudo ./install.sh --with-fail2ban --with-systemd
```

### Opción B: Compilar el Tarball Standalone Localmente (Reproducible con Docker)
Si prefieres compilar tu propio binario sin instalar Julia en el servidor:

```bash
# Genera ./dist/mlban-0.1.0-linux-<arch>.tar.gz y SHA256SUMS (portables)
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

---

## 4. Configurar los Jails Dedicados en `fail2ban`

Copia el hook parametrizado por servicio y la definición de los 3 jails (`mlban-http`, `mlban-ssh`, `mlban-smtp`):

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

Recarga `fail2ban` y verifica los 3 jails:
```bash
sudo fail2ban-client reload
sudo fail2ban-client status mlban-http
sudo fail2ban-client status mlban-ssh
sudo fail2ban-client status mlban-smtp
```

> [!TIP]
> **¿Prefieres bloquear todos los puertos cuando una IP ataca cualquier servicio?**
> Basta con apuntar `jail_name = "mlban"` en los tres bloques `[services.*.actuator]` y definir un único jail `[mlban]` con `action = %(banaction_allports)s` en `mlban.local`.

---

## 5. Configuración Multi-Servicio (`/etc/mlban/mlban.toml`)

El archivo `mlban.toml` utiliza herencia limpia en dos niveles: `[defaults.*]` define valores compartidos y cada `[services.<http|ssh|smtp>]` habilita/deshabilita el servicio (`enabled = true/false`) y ajusta sus ventanas o umbrales:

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
```

> Si tu servidor no ofrece correo SMTP, simplemente pon `enabled = false` en `[services.smtp]`.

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

Ejecuta los **308 tests**, el benchmark de latencia y el escenario E2E completo con **Nginx + logs OpenSSH + logs Postfix/Dovecot + 3 jails reales en `fail2ban` + CLI 100% Julia** sin afectar la máquina anfitriona:

```bash
docker compose -f docker-compose.test.yml run --rm --build mlban-test
```
