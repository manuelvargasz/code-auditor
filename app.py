#!/usr/bin/env python3
"""
app.py - Interfaz web local de Code Auditor.

Uso:   python app.py            (abre http://127.0.0.1:8000 en el navegador)
       python app.py --port 9000 --no-browser

Solo usa la librería estándar. El servidor escucha únicamente en 127.0.0.1,
por lo que el código subido nunca sale de tu computadora.
"""
import argparse
import base64
import io
import json
import tempfile
import webbrowser
import zipfile
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath

from code_auditor import audit, html_report, IGNORED_DIRS

WEB_DIR = Path(__file__).parent / "web"
MAX_BODY = 40 * 1024 * 1024        # 40 MB por petición
MAX_FILES = 2000


def safe_rel(path: str):
    """Normaliza una ruta subida y evita escapes tipo ../../ o rutas absolutas."""
    parts = [p for p in PurePosixPath(path.replace("\\", "/")).parts
             if p not in ("", "/", "..", ".") and ":" not in p]
    if not parts or any(p in IGNORED_DIRS for p in parts[:-1]):
        return None
    return Path(*parts) if parts[-1].endswith(".py") else None


def build_project(payload: dict, dest: Path) -> int:
    """Escribe los archivos recibidos (sueltos o dentro de .zip) en 'dest'."""
    n = 0
    for f in payload.get("files", []):
        rel = safe_rel(str(f.get("path", "")))
        if rel and n < MAX_FILES:
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(str(f.get("content", "")), encoding="utf-8")
            n += 1
    for z in payload.get("zips", []):
        try:
            with zipfile.ZipFile(io.BytesIO(base64.b64decode(z.get("b64", "")))) as zf:
                for info in zf.infolist():
                    rel = safe_rel(info.filename)
                    if rel and not info.is_dir() and info.file_size < 5_000_000 and n < MAX_FILES:
                        target = dest / rel
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(zf.read(info))
                        n += 1
        except (zipfile.BadZipFile, ValueError):
            raise ValueError(f"'{z.get('name', 'archivo')}' no es un .zip válido.")
    return n


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body: bytes, ctype="application/json; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, (WEB_DIR / "index.html").read_bytes(), "text/html; charset=utf-8")
        else:
            self._json(404, {"error": "No encontrado"})

    def do_POST(self):
        if self.path != "/api/analyze":
            return self._json(404, {"error": "No encontrado"})
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0 or length > MAX_BODY:
            return self._json(413, {"error": "El envío está vacío o supera los 40 MB."})
        try:
            payload = json.loads(self.rfile.read(length))
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                if build_project(payload, root) == 0:
                    return self._json(400, {"error": "No se encontró ningún archivo .py para analizar."})
                result = audit(root)
            result["root"] = "Proyecto subido"
            page = html_report(result)
            result["findings"] = [asdict(f) for f in result["findings"]]
            result["html"] = page
            self._json(200, result)
        except ValueError as e:
            self._json(400, {"error": str(e)})
        except Exception as e:  # no tumbar el servidor por un archivo raro
            self._json(500, {"error": f"Error interno al analizar: {e}"})

    def log_message(self, fmt, *args):
        pass


def main():
    ap = argparse.ArgumentParser(description="Interfaz web local de Code Auditor")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--no-browser", action="store_true")
    a = ap.parse_args()
    server = None
    for port in range(a.port, a.port + 10):
        try:
            server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
            break
        except OSError:
            continue
    if server is None:
        raise SystemExit("No hay puertos libres; prueba con --port 9000.")
    url = f"http://127.0.0.1:{server.server_address[1]}"
    print(f"Code Auditor listo en {url}   (Ctrl+C para detener)")
    if not a.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor detenido.")


if __name__ == "__main__":
    main()
