# LogSentinel

SIEM ligero para el curso de Seguridad Informática. Recolecta, normaliza y correlaciona eventos de
SSH (`auth.log`), logins de una aplicación web y Nginx (`access.log`), y muestra las alertas en un
dashboard. **Detecta, no bloquea.**

## Arquitectura

```
 agentes (SSH / Nginx)  ──X-API-Key──┐
 simulador              ──X-API-Key──┤
                                     ▼
 navegador ──HTTPS 8443──► nginx (TLS) ──HTTPS 8444──► FastAPI ──► PostgreSQL
            (dashboard React)       proxy inverso      motor de reglas
```

- **API (FastAPI):** recibe eventos, los normaliza, aplica reglas y expone las alertas.
- **Motor de reglas:** ventanas deslizantes por tiempo del evento, sin dejar al sistema ciego ante ataques repetidos (cada petición maliciosa genera su alerta y las reglas de umbral vuelven a alertar cada N eventos nuevos),
  etiquetas MITRE ATT&CK y una regla de correlación entre fuentes.
- **Dashboard (React + TypeScript):** alertas con filtros, gráficas (por regla, por tiempo y eventos por fuente), aviso flotante para alertas críticas nuevas y actualización cada 5 s.
- **Proxy (nginx):** termina TLS 1.2/1.3 y agrega cabeceras de seguridad. La API no está expuesta
  directamente; solo el proxy puede alcanzarla.
- **Base de datos:** PostgreSQL 16.

## Reglas de detección (9)

| Regla | Qué detecta |
|---|---|
| `brute_force` | 5 intentos fallidos desde una IP en 120 s (T1110) |
| `password_spraying` | 4 usuarios distintos con login fallido desde una IP en 600 s (T1110.003) |
| `compromised_login` | Login exitoso tras 5 fallos desde la misma IP en 600 s (T1078) |
| `scan_404` | 10 errores 404 en 60 s (T1595.003) |
| `sensitive_paths` | 3 rutas sensibles distintas en 300 s, como `/.env` o `/admin` (T1595) |
| `sqli`, `xss`, `path_traversal` | Patrones de ataque en URLs (se decodifican 2 pasadas) |
| `coordinated_attack` | Misma IP con alertas en 2 o más fuentes en 30 min (crítica) |

## Inicio rápido

Requisitos: Docker (o Podman con compose), Node.js 20+, OpenSSL.

```bash
# 1. Variables de entorno
cp .env.example .env            # edita los valores; JWT_SECRET: openssl rand -hex 32

# 2. Certificado TLS autofirmado para localhost
mkdir -p proxy/certs && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout proxy/certs/localhost.key -out proxy/certs/localhost.crt -days 365 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
chmod 600 proxy/certs/localhost.key

# 3. Compilar el dashboard (el proxy sirve frontend/dist)
cd frontend && npm ci && npm run build && cd ..

# 4. Levantar todo
docker compose up --build -d
sleep 10 && curl --cacert proxy/certs/localhost.crt https://localhost:8444/health
```

Debe responder `{"status":"ok"}`.

## Crear usuario y fuentes

```bash
# Usuario del dashboard (pide contraseña de mínimo 12 caracteres)
docker compose exec api python -m app.create_user analista

# Fuente (agente) y su API key. La clave se muestra UNA vez; en la BD solo se guarda su hash.
docker compose exec api python -m app.create_source ssh-agent ssh      # tipos: ssh | web | nginx
```

Abre <https://localhost:8443> e inicia sesión. El navegador avisará del certificado autofirmado;
acéptalo también en <https://localhost:8444/docs> (la API y el dashboard son orígenes distintos).

## Demostración con el simulador

Genera 8 escenarios de ataque contra la API y comprueba que se dispare la alerta esperada:

```bash
source agents/.env.https && source agents/.env.sim && python3 simulator/simulate.py
```

Los archivos `agents/.env.*` están fuera de git (contienen API keys). Crea los tuyos:

- `agents/.env.https`: `export API_URL='https://localhost:8444'` y
  `export SSL_CERT_FILE="$(git rev-parse --show-toplevel)/proxy/certs/localhost.crt"`
- `agents/.env.sim`: `export SIM_SSH_KEY=...`, `export SIM_WEB_KEY=...` y `export SIM_NGINX_KEY=...` (una API key por fuente; crea una de cada tipo `ssh`, `web` y `nginx` con `create_source`)

Los agentes `agents/ssh_agent.py` y `agents/nginx_agent.py` leen un log y envían sus eventos a la API.

## Despliegue en Railway

La instancia pública del proyecto corre en Railway:

- Dashboard: <https://dashboard-production-eb685147.up.railway.app>
- API y documentación: <https://logsentinel-production.up.railway.app/docs>

El proyecto tiene tres servicios. Railway termina el HTTPS con un certificado válido, así que el proxy de `proxy/` solo se usa en local.

| Servicio | Origen | Qué hace |
|---|---|---|
| `Postgres` | Plantilla de Railway | Base de datos (la API la alcanza por la red privada) |
| `api` | `backend/` (Dockerfile) | API FastAPI y motor de reglas |
| `dashboard` | `frontend/` (Dockerfile) | Compila React y lo sirve con nginx |

Variables de entorno de cada servicio:

```text
# servicio api
DATABASE_URL=${{Postgres.DATABASE_URL}}
JWT_SECRET=<openssl rand -hex 32>
PORT=8000
CORS_ORIGINS=https://<dominio-del-dashboard>

# servicio dashboard
VITE_API_URL=https://<dominio-de-la-api>   # se graba al compilar
API_URL=https://<dominio-de-la-api>        # lo usa nginx en el CSP
```

Usuario y fuentes: en el servicio `api`, pestaña Console:

```bash
python -m app.create_user <usuario>
python -m app.create_source <nombre> <ssh|web|nginx>
```

Enviar eventos a la instancia pública (los agentes corren en la máquina vigilada):

```bash
export API_URL=https://<dominio-de-la-api>
export API_KEY=<clave-de-la-fuente>
python3 agents/ssh_agent.py /var/log/auth.log --follow
```

No hace falta `SSL_CERT_FILE`: el certificado lo emite una autoridad pública.

Nota: Railway ejecuta contenedores, así que el servicio no tiene `sshd` ni logs del sistema; los eventos llegan de los agentes que corren en otras máquinas. Por eso, para generar ataques reales contra un `sshd` y un nginx de verdad, se complementó este despliegue con una VM en AWS (ver siguiente sección). La instancia de Railway usa el plan de prueba y se detiene si se agota el crédito.

## Ataques reales desde una VM en AWS (EC2)

Para comprobar la detección contra tráfico real (no simulado), se levantó una instancia EC2
(Ubuntu Server 24.04 LTS, AWS Academy Learner Lab, VPC por defecto, IP elástica fija) con
`sshd` y nginx reales. Los agentes corren ahí mismo como servicios de `systemd` (se reinician
solos si fallan) leyendo los logs reales con `--follow`, y envían los eventos a la misma API
pública de Railway:

```
VM EC2 (Ubuntu, IP elástica)
 /var/log/auth.log ──ssh_agent.py (systemd, --follow)───┐
 /var/log/nginx/access.log ──nginx_agent.py (systemd)───┤──X-API-Key──► API en Railway
                                                         ▼
                                              laptop del atacante (ataques reales)
```

Se creó un usuario de prueba (`victima`) con contraseña y `PasswordAuthentication yes`
únicamente para poder generar logins fallidos reales; la configuración por defecto de la
imagen solo permite llave SSH, que no deja registro de `Failed password`.

Las 9 reglas se dispararon con ataques reales lanzados desde fuera de la VM:

| Regla | Severidad | Técnica | Cómo se generó |
|---|---|---|---|
| `brute_force` | alta | T1110 | 5 logins fallidos seguidos contra el mismo usuario (`ssh ... -o NumberOfPasswordPrompts=5`) |
| `password_spraying` | alta | T1110.003 | 1 intento fallido contra 4 usuarios distintos en menos de 600 s |
| `compromised_login` | crítica | T1078 | 5 fallos y, antes de 600 s, un login con la contraseña correcta |
| `scan_404` | media | T1595.003 | 12 peticiones a rutas inexistentes (`curl` en bucle) en menos de 60 s |
| `sensitive_paths` | alta | T1595 | La misma ráfaga anterior incluye rutas típicas de administración (`/administrator`, `/phpmyadmin/`, `/wp-login.php`) |
| `sqli` | media | T1190 | Un `GET` con patrón de inyección SQL en la query string |
| `xss` | baja | T1190 | Un `GET` con un `<script>` en la query string |
| `path_traversal` | media | T1190 | Un `GET` con `../../../etc/passwd` en la query string |
| `coordinated_attack` | crítica | correlación | Se disparó sola: la misma IP generó alertas en 2 fuentes (ssh y nginx) en 30 min |

Un hallazgo real durante la prueba: `rsyslog` comprime líneas idénticas consecutivas en un
resumen `message repeated N times: [...]`, así que varios intentos fallidos seguidos con la
misma línea de log pueden perderse si no se desactiva (`$RepeatedMsgReduction off` en
`/etc/rsyslog.conf`). Es una diferencia real entre logs de laboratorio (limpios) y logs de
producción, y se corrigió antes de repetir las pruebas.

## API

| Método y ruta | Autenticación | Función |
|---|---|---|
| `GET /health` | Ninguna | Estado del servicio |
| `POST /events` | `X-API-Key` | Ingesta de un evento |
| `POST /auth/login` | Ninguna (con rate limiting) | Devuelve un JWT |
| `GET /alerts` | `Bearer` JWT | Lista alertas (filtros: `status`, `severity`, `rule`, `src_ip`, `limit`, `offset`) |
| `PATCH /alerts/{id}` | `Bearer` JWT | Cambia el estado de una alerta |
| `GET /stats` | `Bearer` JWT | Eventos recibidos agrupados por fuente (`ssh`, `web`, `nginx`) |

Documentación interactiva: <https://localhost:8444/docs> (con el servicio ejecutandose en local).

## Seguridad aplicada

- Contraseñas con Argon2; login de tiempo constante y sin enumeración de usuarios.
- JWT HS256 con algoritmos fijados, `exp` y `sub` obligatorios.
- API keys aleatorias (`secrets`), guardadas solo como hash SHA-256.
- Rate limiting en memoria: 5 fallos de login por usuario y 20 por IP en 15 min, y límites generales de API y de ingesta.
- Contenedor sin root (uid 10001), `cap_drop: ALL`, `no-new-privileges`, dependencias con versión fija.
- HTTPS (TLS 1.2/1.3), HSTS, CSP en el dashboard, `X-Content-Type-Options`, `X-Frame-Options`, CORP `same-origin`, `Cache-Control: no-store` en la API.
- CORS restringido a los orígenes del dashboard.

Evidencia en `docs/seguridad/`:

| Herramienta | Resultado |
|---|---|
| Bandit | 0 hallazgos |
| Trivy (dependencias Python) | 0 vulnerabilidades |
| Trivy (imagen) | Los HIGH restantes son paquetes de la base Debian sin parche disponible |
| OWASP ZAP (API) | 2 advertencias → 0; 120 pruebas superadas (`RESUMEN_ZAP.md`) |
| CodeQL | 2 alertas: 1 falso positivo (SHA-256 sobre API key aleatoria) y 1 de riesgo bajo (`print` de la clave al crearla) |

## Límites conocidos

- **Solo detecta:** no bloquea ni responde a los ataques.
- **Rate limiting en memoria:** se reinicia con la API y no se comparte entre varias instancias.
- **IP del cliente:** con Podman/NAT local, todos los clientes se ven como una IP interna `10.89.x.x`.
  El proxy y `--proxy-headers` están preparados para obtener la IP real, y ya se comprobó con
  tráfico externo real en Railway y en la VM de AWS (sección anterior).
- **Usuario de prueba con contraseña (`victima`) en la VM de AWS:** solo existe para poder
  generar logins fallidos reales en la demo; en un despliegue real, SSH debería aceptar
  únicamente autenticación por llave.
- **Certificado autofirmado:** solo para pruebas locales; en producción usar una CA y subir el `max-age` de HSTS.
- **ZAP sin autenticación:** los endpoints protegidos respondieron 401, así que su lógica interna no fue ejercitada.
- **Puerto 5433 de la base de datos** publicado solo en `127.0.0.1` para usar un cliente como DBeaver.

## Estructura

```
backend/    API FastAPI, motor de reglas, rate limiting, Dockerfile
frontend/   Dashboard React + TypeScript (Vite)
agents/     Agentes que leen auth.log y access.log y los envían a la API
simulator/  8 escenarios de ataque con verificación automática
proxy/      Configuración de nginx (certificados y logs fuera de git)
docs/       Evidencia de seguridad (Bandit, Trivy, ZAP, CodeQL)
```