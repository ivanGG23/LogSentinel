"""Funciones compartidas por los agentes de LogSentinel."""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request


def send(event, api_url, api_key):
    if not api_url.startswith(("http://", "https://")):
        raise ValueError("API_URL debe empezar con http:// o https://")
    data = json.dumps(event).encode()
    req = urllib.request.Request(
        f"{api_url}/events", data=data, method="POST",
        headers={"Content-Type": "application/json", "X-API-Key": api_key})
    for intento in range(3):
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310 - esquema validado arriba
                return resp.status
        except urllib.error.HTTPError as e:
            if e.code not in (429, 502, 503, 504) or intento == 2:
                return e.code
        except (urllib.error.URLError, TimeoutError, OSError):
            if intento == 2:
                return None
        time.sleep(2 * (intento + 1))  # espera 2 s y luego 4 s antes de reintentar
    return None


def _open(path):
    return open(path, encoding="utf-8", errors="replace")


def follow_file(path, from_start=False):
    """Como `tail -F`: sigue el archivo y lo reabre si logrotate lo rota o lo trunca."""
    f = _open(path)
    if not from_start:
        f.seek(0, os.SEEK_END)
    inode = os.fstat(f.fileno()).st_ino
    try:
        while True:
            line = f.readline()
            if line:
                yield line
                continue
            time.sleep(1)
            try:
                st = os.stat(path)
            except FileNotFoundError:
                continue  # la rotación aún no recrea el archivo
            if st.st_ino != inode or st.st_size < f.tell():
                yield from f  # lo que quedó sin leer en el archivo viejo
                f.close()
                f = _open(path)  # archivo nuevo: se lee desde el inicio
                inode = os.fstat(f.fileno()).st_ino
    finally:
        f.close()


def read_lines(path, follow=False, from_start=False):
    """Genera las líneas del log: una sola pasada, o en vivo (con --follow)."""
    if follow:
        yield from follow_file(path, from_start)
    else:
        with _open(path) as f:
            yield from f


def run(parse_line, description, key_env="API_KEY"):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("logfile", help="ruta del archivo de log")
    parser.add_argument("--follow", action="store_true",
                        help="seguir leyendo; solo envía las líneas que lleguen después")
    parser.add_argument("--from-start", action="store_true",
                        help="con --follow, procesar también lo que ya existe")
    args = parser.parse_args()

    api_url = os.environ.get("API_URL", "http://localhost:8000")
    api_key = os.environ.get(key_env)
    if not api_key:
        sys.exit(f"Falta la variable de entorno {key_env}")

    sent = failed = ignored = 0
    try:
        for line in read_lines(args.logfile, args.follow, args.from_start):
            event = parse_line(line)
            if event is None:
                ignored += 1
                continue
            status = send(event, api_url, api_key)
            if status == 201:
                sent += 1
            else:
                failed += 1
                print(f"Error {status} con la línea: {line.strip()[:80]}", flush=True)
    except KeyboardInterrupt:
        print("\nAgente detenido.")
    print(f"Enviados: {sent} | Con error: {failed} | Ignorados: {ignored}")
