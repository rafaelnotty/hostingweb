import os
import json
import shutil
import zipfile
import re
import time
import hmac
import hashlib
import secrets
import base64
from datetime import datetime
from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Header, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
import random

app = FastAPI()

# --- CONFIGURACIÓN DE DIRECTORIOS Y LÍMITES ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
HOSTED_SITES_DIR = os.path.join(BASE_DIR, "hosted_sites")
SECRET_FILE = os.path.join(BASE_DIR, ".secret")
DB_SITES = "sites.json"
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB limit
SESSION_MAX_AGE = 12 * 3600
DEFAULT_SITE_PASSWORD = "pass1234"  # clave inicial al activar el candado; se cambia desde /admin

ADMIN_PASSWORD = os.environ.get("HOSTING_ADMIN_PASSWORD", "")
if not ADMIN_PASSWORD:
    print("AVISO: HOSTING_ADMIN_PASSWORD no está definida; las operaciones de admin quedan bloqueadas.")


def _load_secret_key() -> bytes:
    env = os.environ.get("HOSTING_SECRET_KEY")
    if env:
        return env.encode()
    if os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, "rb") as f:
            return f.read().strip()
    key = base64.urlsafe_b64encode(secrets.token_bytes(32))
    with open(SECRET_FILE, "wb") as f:
        f.write(key)
    os.chmod(SECRET_FILE, 0o600)
    return key


SECRET_KEY = _load_secret_key()

os.makedirs(STATIC_DIR, exist_ok=True)
os.makedirs(HOSTED_SITES_DIR, exist_ok=True)

# Montaje de archivos estáticos del portal y de los sitios web alojados
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
# El parámetro html=True permite que al acceder a /sites/mi_id/ cargue index.html automáticamente
app.mount("/sites", StaticFiles(directory=HOSTED_SITES_DIR, html=True), name="sites")

# --- FUNCIONES AUXILIARES DE BASE DE DATOS ---

def load_sites_meta():
    if os.path.exists(DB_SITES):
        try:
            with open(DB_SITES, "r", encoding="utf-8") as f:
                data = json.load(f)
                # Ordenar por fecha, los más recientes primero
                return sorted(data, key=lambda x: x.get("date", ""), reverse=True)
        except json.JSONDecodeError:
            return []
    return []

def save_sites_meta(data):
    with open(DB_SITES, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4, ensure_ascii=False)

def is_safe_id(site_id: str) -> bool:
    """Valida que el ID solo contenga letras, números, guiones y guiones bajos."""
    return bool(re.match(r"^[a-zA-Z0-9_-]+$", site_id))

# --- CONTRASEÑAS Y SESIONES DE SITIO ---

def hash_password(pwd: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pwd.encode(), salt, 120_000)
    return f"{salt.hex()}${dk.hex()}"

def verify_password(pwd: str, stored: str) -> bool:
    try:
        salt_hex, dk_hex = stored.split("$", 1)
        dk = hashlib.pbkdf2_hmac("sha256", pwd.encode(), bytes.fromhex(salt_hex), 120_000)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk.hex(), dk_hex)

def is_admin_password(pwd: str) -> bool:
    return bool(ADMIN_PASSWORD and pwd and hmac.compare_digest(pwd, ADMIN_PASSWORD))

def check_admin(pwd: str) -> None:
    if not is_admin_password(pwd):
        raise HTTPException(401, "Contraseña de administrador incorrecta")

def get_site(site_id: str):
    return next((s for s in load_sites_meta() if s["id"] == site_id), None)

# --- SESIÓN DE ADMINISTRADOR ---
# La clave admin es la llave maestra: abre el panel /admin y cualquier sitio protegido.

ADMIN_COOKIE = "admin_session"

def _admin_fingerprint() -> str:
    """Huella de la clave admin: si cambia, las sesiones y llaves maestras caducan."""
    return hashlib.sha256(ADMIN_PASSWORD.encode()).hexdigest()

def make_admin_token() -> str:
    exp = int(time.time()) + SESSION_MAX_AGE
    sig = hmac.new(SECRET_KEY, f"admin:{exp}:{_admin_fingerprint()}".encode(), hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"

def valid_admin_token(token: str) -> bool:
    if not token or not ADMIN_PASSWORD:
        return False
    try:
        exp_str, sig = token.split(".", 1)
        exp = int(exp_str)
    except ValueError:
        return False
    if exp < time.time():
        return False
    expected = hmac.new(SECRET_KEY, f"admin:{exp}:{_admin_fingerprint()}".encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)

def require_admin(request: Request, x_admin_password: str = None) -> None:
    """Acepta la cookie de sesión del panel o la cabecera X-Admin-Password."""
    if valid_admin_token(request.cookies.get(ADMIN_COOKIE, "")):
        return
    check_admin(x_admin_password)

def _sign(site_id: str, exp: int, pwd_hash: str) -> str:
    msg = f"{site_id}:{exp}:{pwd_hash}".encode()
    return hmac.new(SECRET_KEY, msg, hashlib.sha256).hexdigest()

def make_token(site_id: str, pwd_hash: str) -> str:
    exp = int(time.time()) + SESSION_MAX_AGE
    return f"{exp}.{_sign(site_id, exp, pwd_hash)}"

def valid_token(token: str, site_id: str, pwd_hash: str) -> bool:
    """El pwd_hash va dentro de la firma: cambiar la clave invalida las cookies emitidas."""
    if not token:
        return False
    try:
        exp_str, sig = token.split(".", 1)
        exp = int(exp_str)
    except ValueError:
        return False
    if exp < time.time():
        return False
    return hmac.compare_digest(sig, _sign(site_id, exp, pwd_hash))

def cookie_name(site_id: str) -> str:
    return f"sp_{site_id}"

@app.middleware("http")
async def site_password_gate(request: Request, call_next):
    path = request.url.path
    if path.startswith("/sites/"):
        site_id = path[len("/sites/"):].split("/", 1)[0]
        if is_safe_id(site_id):
            site = get_site(site_id)
            pwd_hash = site.get("pwd_hash") if site else None
            if pwd_hash:
                unlocked = valid_token(request.cookies.get(cookie_name(site_id), ""), site_id, pwd_hash)
                # La sesión de admin es llave maestra: abre cualquier sitio sin su clave
                if not unlocked and not valid_admin_token(request.cookies.get(ADMIN_COOKIE, "")):
                    return RedirectResponse(f"/unlock/{site_id}?next={path}", status_code=302)
    return await call_next(request)

# --- RUTAS DE INTERFAZ (FRONTEND) ---

html_landing = """
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Plataforma de Despliegue Web</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css" rel="stylesheet">
    <style>
        body { background-color: #f8fafc; }
        .hero-pattern { background-image: radial-gradient(#6366f1 0.5px, transparent 0.5px); background-size: 20px 20px; }
        .modal { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.5); align-items: center; justify-content: center; z-index: 50; }
        .modal.active { display: flex; }
    </style>
</head>
<body class="hero-pattern min-h-screen text-gray-800">

    <nav class="bg-white shadow-sm p-4 sticky top-0 z-40">
        <div class="max-w-6xl mx-auto flex justify-between items-center">
            <h1 class="text-2xl font-bold text-indigo-700"><i class="fas fa-server"></i> WebHost Local</h1>
            <div class="space-x-4">
                <a href="/admin" class="text-sm font-semibold text-gray-600 hover:text-indigo-600">
                    <i class="fas fa-user-shield"></i> Administración
                </a>
            </div>
        </div>
    </nav>

    <div class="max-w-6xl mx-auto p-6 grid grid-cols-1 lg:grid-cols-2 gap-10 mt-6">
        <div class="space-y-6">
            <div class="bg-white p-2 rounded-xl shadow-lg flex justify-center items-center bg-gray-50 h-64">
                <img id="random-img-1" src="" class="rounded-lg w-full h-full object-cover hidden" alt="Foto STEM 1">
                <i id="loader-img-1" class="fas fa-spinner fa-spin text-indigo-300 text-3xl"></i>
            </div>
            <div class="text-center p-4">
                <h2 class="text-3xl font-extrabold text-gray-800">Tus Sitios Web</h2>
                <p class="text-gray-600 mt-2">Gestiona y visualiza tus proyectos en un solo lugar.</p>
            </div>
        </div>

        <div class="bg-white rounded-2xl shadow-xl flex flex-col h-[600px] overflow-hidden border border-gray-100">
            <div class="bg-indigo-600 p-6 text-white">
                <h2 class="text-2xl font-bold">🌐 Webs Desplegadas</h2>
                <p class="text-indigo-200 text-sm">Organizadas por fecha de publicación</p>
            </div>
            <div id="sites-list" class="flex-1 overflow-y-auto p-4 space-y-3">
                </div>
        </div>
    </div>

    <script>
        async function loadSites() {
            const res = await fetch('/api/sites');
            const list = await res.json();
            const container = document.getElementById('sites-list');
            container.innerHTML = "";
            
            if (list.length === 0) {
                container.innerHTML = "<p class='text-gray-400 text-center p-4 mt-10'>No hay sitios web desplegados aún.</p>";
                return;
            }
            
            list.forEach(site => {
                const lock = site.protected ? '<i class="fas fa-lock text-xs text-amber-500 ml-1" title="Protegido con contraseña"></i>' : '';
                container.innerHTML += `
                    <div class="relative group">
                        <a href="/sites/${site.id}/" target="_blank" class="block bg-gray-50 hover:bg-indigo-50 border-l-4 border-indigo-400 p-4 rounded-r shadow-sm transition transform hover:translate-x-1">
                            <div class="flex justify-between items-center">
                                <h3 class="font-bold text-gray-800 text-lg">${site.title} ${lock} <i class="fas fa-external-link-alt text-xs text-indigo-400 ml-1"></i></h3>
                                <span class="text-xs font-mono bg-gray-200 text-gray-600 px-2 py-1 rounded">${site.date}</span>
                            </div>
                            <p class="text-sm text-gray-600 mt-1">${site.desc}</p>
                        </a>
                    </div>
                `;
            });
        }
        loadSites();

        async function loadRandomImages() {
            try {
                const res = await fetch('/api/random_images');
                const data = await res.json();
                
                if (data.images && data.images.length > 0) {
                    const img1 = document.getElementById('random-img-1');
                    img1.src = '/static/' + data.images[0];
                    img1.onload = () => { 
                        img1.classList.remove('hidden'); 
                        document.getElementById('loader-img-1').classList.add('hidden'); 
                    };
                } else {
                    document.getElementById('loader-img-1').classList.add('hidden');
                }
            } catch (e) {
                console.error("Error cargando imágenes:", e);
            }
        }

        loadRandomImages();
    </script>
</body>
</html>
"""

# --- ENDPOINTS (API) ---

@app.get("/", response_class=HTMLResponse)
async def home():
    return html_landing

@app.get("/api/sites")
async def get_sites():
    return [
        {
            "id": s["id"],
            "title": s.get("title", ""),
            "desc": s.get("desc", ""),
            "date": s.get("date", ""),
            "protected": bool(s.get("pwd_hash")),
        }
        for s in load_sites_meta()
    ]

# --- DESBLOQUEO DE SITIOS PROTEGIDOS ---

def render_unlock(site, next_path: str, error: str = "") -> str:
    err_html = f'<p class="text-red-600 text-sm mb-3">{error}</p>' if error else ""
    return f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sitio protegido</title>
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-50 min-h-screen flex items-center justify-center p-6">
    <div class="bg-white rounded-2xl shadow-xl w-full max-w-sm p-8 border border-gray-100">
        <div class="text-4xl text-center mb-3">&#128274;</div>
        <h1 class="text-xl font-bold text-center text-gray-800">{site.get('title', site['id'])}</h1>
        <p class="text-sm text-gray-500 text-center mb-6">Este sitio está protegido con contraseña.</p>
        {err_html}
        <form method="post" action="/unlock/{site['id']}" class="space-y-4">
            <input type="hidden" name="next" value="{next_path}">
            <input type="password" name="password" placeholder="Contraseña" autofocus required
                   class="w-full p-3 border rounded-lg">
            <button type="submit" class="w-full bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-3 rounded-lg transition">
                ENTRAR
            </button>
        </form>
        <a href="/" class="block text-center text-xs text-gray-400 hover:text-indigo-600 mt-6">Volver al portal</a>
    </div>
</body>
</html>"""

def safe_next(next_path: str, site_id: str) -> str:
    prefix = f"/sites/{site_id}"
    if next_path.startswith(prefix + "/") or next_path == prefix:
        return next_path
    return prefix + "/"

@app.get("/unlock/{site_id}", response_class=HTMLResponse)
async def unlock_form(site_id: str, next: str = ""):
    site = get_site(site_id) if is_safe_id(site_id) else None
    if not site or not site.get("pwd_hash"):
        return RedirectResponse(f"/sites/{site_id}/", status_code=302)
    return render_unlock(site, safe_next(next, site_id))

@app.post("/unlock/{site_id}")
async def unlock_submit(site_id: str, password: str = Form(...), next: str = Form("")):
    site = get_site(site_id) if is_safe_id(site_id) else None
    if not site or not site.get("pwd_hash"):
        return RedirectResponse(f"/sites/{site_id}/", status_code=302)

    target = safe_next(next, site_id)

    # La clave admin abre cualquier sitio; además deja sesión de admin (llave maestra)
    if is_admin_password(password):
        resp = RedirectResponse(target, status_code=302)
        resp.set_cookie(ADMIN_COOKIE, make_admin_token(), max_age=SESSION_MAX_AGE,
                        httponly=True, samesite="lax", path="/")
        return resp

    if not verify_password(password, site["pwd_hash"]):
        time.sleep(0.5)
        return HTMLResponse(render_unlock(site, target, "Contraseña incorrecta."), status_code=401)

    resp = RedirectResponse(target, status_code=302)
    resp.set_cookie(
        cookie_name(site_id),
        make_token(site_id, site["pwd_hash"]),
        max_age=SESSION_MAX_AGE,
        httponly=True,
        samesite="lax",
        path=f"/sites/{site_id}",
    )
    return resp

@app.get("/lock/{site_id}")
async def lock_site(site_id: str):
    resp = RedirectResponse("/", status_code=302)
    if is_safe_id(site_id):
        resp.delete_cookie(cookie_name(site_id), path=f"/sites/{site_id}")
    return resp

@app.post("/api/site_password/{site_id}")
async def set_site_password(
    request: Request,
    site_id: str,
    password: str = Form(""),
    x_admin_password: str = Header(None),
):
    require_admin(request, x_admin_password)
    if not is_safe_id(site_id):
        raise HTTPException(400, "ID inválido.")

    meta = load_sites_meta()
    site = next((s for s in meta if s["id"] == site_id), None)
    if not site:
        raise HTTPException(404, "Sitio no encontrado")

    if password:
        site["pwd_hash"] = hash_password(password)
    else:
        site.pop("pwd_hash", None)

    save_sites_meta(meta)
    return {"status": "ok", "id": site_id, "protected": bool(password)}

# --- PANEL DE ADMINISTRACIÓN ---

ADMIN_LOGIN_HTML = """<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Administración</title>
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-50 min-h-screen flex items-center justify-center p-6">
    <div class="bg-white rounded-2xl shadow-xl w-full max-w-sm p-8 border border-gray-100">
        <h1 class="text-xl font-bold text-center text-gray-800 mb-1">Panel de administración</h1>
        <p class="text-sm text-gray-500 text-center mb-6">Gestión de sitios y contraseñas</p>
        __ERROR__
        <form method="post" action="/admin" class="space-y-4">
            <input type="password" name="password" placeholder="Clave de administrador" autofocus required
                   class="w-full p-3 border rounded-lg">
            <button type="submit" class="w-full bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-3 rounded-lg transition">
                ENTRAR
            </button>
        </form>
        <a href="/" class="block text-center text-xs text-gray-400 hover:text-indigo-600 mt-6">Volver al portal</a>
    </div>
</body>
</html>"""

ADMIN_PANEL_HTML = """<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Administración</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css" rel="stylesheet">
</head>
<body class="bg-slate-50 min-h-screen text-gray-800">
    <nav class="bg-white shadow-sm p-4 sticky top-0 z-40">
        <div class="max-w-5xl mx-auto flex justify-between items-center">
            <h1 class="text-xl font-bold text-indigo-700"><i class="fas fa-user-shield"></i> Administración</h1>
            <div class="space-x-4 text-sm">
                <button onclick="document.getElementById('uploadModal').classList.add('active')" class="font-semibold text-gray-600 hover:text-green-600">
                    <i class="fas fa-cloud-upload-alt"></i> Cargar Web
                </button>
                <a href="/" class="text-gray-500 hover:text-indigo-600">Portal</a>
                <a href="/admin/logout" class="text-gray-500 hover:text-red-600">Salir</a>
            </div>
        </div>
    </nav>

    <div class="max-w-5xl mx-auto p-6">
        <div class="bg-indigo-50 border border-indigo-100 rounded-lg p-4 text-sm text-indigo-900 mb-6">
            Cada sitio tiene su <strong>propia contraseña</strong>: quien recibe la de un sitio no accede a los demás.
            Al activar el candado se aplica la clave por defecto <code class="bg-white px-1 rounded font-mono">__DEFAULT_PWD__</code>,
            que puedes cambiar por una distinta para cada persona o grupo con quien compartas.
            Tu clave de administrador abre cualquier sitio sin necesidad de la clave individual.
        </div>

        <div id="sites-list" class="space-y-3"></div>
    </div>

    <div id="uploadModal" class="modal fixed inset-0 bg-black/50 items-center justify-center z-50" style="display:none">
        <div class="bg-white rounded-xl shadow-2xl w-full max-w-xl p-6 relative">
            <button onclick="document.getElementById('uploadModal').classList.remove('active')" class="absolute top-4 right-4 text-gray-400 hover:text-red-500 text-2xl">&times;</button>
            <h2 class="text-2xl font-bold text-green-700 mb-4">Desplegar nuevo sitio</h2>
            <form onsubmit="submitNewSite(event)" class="space-y-4">
                <div class="grid grid-cols-2 gap-4">
                    <input type="text" id="newId" placeholder="ID único (ej: portafolio_2026)" class="p-2 border rounded w-full font-mono text-sm" required pattern="[a-zA-Z0-9_-]+">
                    <input type="text" id="newTitle" placeholder="Título visible" class="p-2 border rounded w-full" required>
                </div>
                <input type="text" id="newDesc" placeholder="Breve descripción" class="p-2 border rounded w-full" required>
                <input type="text" id="newPwd" placeholder="Contraseña del sitio (opcional, vacío = público)" class="p-2 border rounded w-full">
                <div>
                    <label class="block text-sm font-bold text-gray-600 mb-1">Archivo ZIP del sitio web (Max 10MB):</label>
                    <p class="text-xs text-gray-500 mb-2">El <strong>index.html</strong> debe estar en la raíz del .zip</p>
                    <input type="file" id="newZip" accept=".zip" class="w-full p-2 border rounded text-sm bg-gray-50" required>
                </div>
                <button type="submit" id="submitBtn" class="w-full bg-green-600 hover:bg-green-700 text-white font-bold py-3 rounded transition">SUBIR Y DESPLEGAR</button>
            </form>
        </div>
    </div>

    <style>.modal.active { display: flex !important; }</style>

    <script>
        const DEFAULT_PWD = "__DEFAULT_PWD__";

        async function loadSites() {
            const res = await fetch('/api/sites');
            const list = await res.json();
            const c = document.getElementById('sites-list');
            c.innerHTML = list.length ? "" : "<p class='text-gray-400 text-center p-8'>No hay sitios desplegados.</p>";

            list.forEach(s => {
                const badge = s.protected
                    ? '<span class="text-xs bg-amber-100 text-amber-800 px-2 py-1 rounded font-semibold"><i class="fas fa-lock"></i> Protegido</span>'
                    : '<span class="text-xs bg-gray-100 text-gray-600 px-2 py-1 rounded font-semibold"><i class="fas fa-globe"></i> Público</span>';
                const actions = s.protected
                    ? `<button onclick="changePwd('${s.id}')" class="text-xs bg-indigo-600 hover:bg-indigo-700 text-white px-3 py-1.5 rounded font-semibold"><i class="fas fa-key"></i> Cambiar clave</button>
                       <button onclick="setPwd('${s.id}', '', 'Sitio ahora público.')" class="text-xs bg-gray-200 hover:bg-gray-300 px-3 py-1.5 rounded font-semibold"><i class="fas fa-lock-open"></i> Quitar</button>`
                    : `<button onclick="setPwd('${s.id}', DEFAULT_PWD, 'Sitio protegido con la clave por defecto: ' + DEFAULT_PWD)" class="text-xs bg-amber-500 hover:bg-amber-600 text-white px-3 py-1.5 rounded font-semibold"><i class="fas fa-lock"></i> Activar candado</button>`;

                c.innerHTML += `
                    <div class="bg-white border border-gray-100 rounded-lg shadow-sm p-4 flex flex-col sm:flex-row sm:items-center gap-3">
                        <div class="flex-1 min-w-0">
                            <div class="flex items-center gap-2 flex-wrap">
                                <a href="/sites/${s.id}/" target="_blank" class="font-bold text-gray-800 hover:text-indigo-600 truncate">${s.title}</a>
                                ${badge}
                            </div>
                            <p class="text-xs text-gray-500 font-mono mt-1 truncate">/sites/${s.id}/ &middot; ${s.date}</p>
                        </div>
                        <div class="flex gap-2 flex-wrap">
                            ${actions}
                            <button onclick="deleteSite('${s.id}')" class="text-xs bg-red-50 hover:bg-red-100 text-red-600 px-3 py-1.5 rounded font-semibold"><i class="fas fa-trash-alt"></i></button>
                        </div>
                    </div>`;
            });
        }
        loadSites();

        async function post(url, body) {
            const res = await fetch(url, { method: 'POST', body });
            if (res.status === 401) { location.href = '/admin'; return null; }
            return res;
        }

        async function setPwd(id, pwd, okMsg) {
            const body = new FormData();
            body.append("password", pwd);
            const res = await post(`/api/site_password/${id}`, body);
            if (!res) return;
            if (res.ok) { alert(okMsg); loadSites(); }
            else { alert((await res.json()).detail || "Error"); }
        }

        function changePwd(id) {
            const pwd = prompt(`Nueva contraseña para "${id}":`);
            if (pwd === null) return;
            if (!pwd) { alert("La contraseña no puede estar vacía. Usa 'Quitar' para hacerlo público."); return; }
            setPwd(id, pwd, "Contraseña actualizada. Las sesiones abiertas con la clave anterior quedan cerradas.");
        }

        async function deleteSite(id) {
            if (!confirm(`¿Eliminar el sitio "${id}" permanentemente?`)) return;
            const res = await fetch(`/api/delete_site/${id}`, { method: 'DELETE' });
            if (res.status === 401) { location.href = '/admin'; return; }
            if (res.ok) loadSites();
            else alert((await res.json()).detail || "Error al eliminar.");
        }

        async function submitNewSite(e) {
            e.preventDefault();
            const btn = document.getElementById('submitBtn');
            const file = document.getElementById('newZip').files[0];
            if (!file) return;
            if (file.size > 10 * 1024 * 1024) { alert("El archivo excede el límite de 10MB."); return; }

            btn.disabled = true;
            btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Desplegando...';

            const fd = new FormData();
            fd.append("id", document.getElementById('newId').value);
            fd.append("title", document.getElementById('newTitle').value);
            fd.append("desc", document.getElementById('newDesc').value);
            fd.append("password", document.getElementById('newPwd').value);
            fd.append("file", file);

            try {
                const res = await post('/api/upload_site', fd);
                if (!res) return;
                if (res.ok) {
                    alert("Sitio desplegado.");
                    document.getElementById('uploadModal').classList.remove('active');
                    e.target.reset();
                    loadSites();
                } else {
                    alert("Error: " + ((await res.json()).detail || "Fallo al subir"));
                }
            } catch (err) {
                alert("Error de red al subir el archivo.");
            } finally {
                btn.disabled = false;
                btn.innerHTML = 'SUBIR Y DESPLEGAR';
            }
        }
    </script>
</body>
</html>"""

@app.get("/admin", response_class=HTMLResponse)
async def admin_panel(request: Request):
    if not valid_admin_token(request.cookies.get(ADMIN_COOKIE, "")):
        return HTMLResponse(ADMIN_LOGIN_HTML.replace("__ERROR__", ""))
    return HTMLResponse(ADMIN_PANEL_HTML.replace("__DEFAULT_PWD__", DEFAULT_SITE_PASSWORD))

@app.post("/admin")
async def admin_login(password: str = Form(...)):
    if not is_admin_password(password):
        time.sleep(0.5)
        err = '<p class="text-red-600 text-sm mb-3">Clave incorrecta.</p>'
        return HTMLResponse(ADMIN_LOGIN_HTML.replace("__ERROR__", err), status_code=401)

    resp = RedirectResponse("/admin", status_code=302)
    resp.set_cookie(ADMIN_COOKIE, make_admin_token(), max_age=SESSION_MAX_AGE,
                    httponly=True, samesite="lax", path="/")
    return resp

@app.get("/admin/logout")
async def admin_logout():
    resp = RedirectResponse("/", status_code=302)
    resp.delete_cookie(ADMIN_COOKIE, path="/")
    return resp

@app.post("/api/upload_site")
async def upload_site(
    request: Request,
    id: str = Form(...),
    title: str = Form(...),
    desc: str = Form(...),
    password: str = Form(""),
    file: UploadFile = File(...),
    x_admin_password: str = Header(None),
):
    require_admin(request, x_admin_password)

    if not is_safe_id(id):
        raise HTTPException(400, "El ID del sitio contiene caracteres inválidos. Usa solo letras, números y guiones.")
    
    if not file.filename.endswith('.zip'):
        raise HTTPException(400, "El archivo debe ser un .zip")

    # Leer archivo en memoria para validar peso
    contents = await file.read()
    if len(contents) > MAX_FILE_SIZE:
        raise HTTPException(413, "El archivo excede el límite de 10MB.")

    site_dir = os.path.join(HOSTED_SITES_DIR, id)
    temp_zip_path = os.path.join(HOSTED_SITES_DIR, f"temp_{id}.zip")

    # Guardar zip temporalmente
    with open(temp_zip_path, "wb") as f:
        f.write(contents)

    try:
        # Verificar y extraer
        with zipfile.ZipFile(temp_zip_path, 'r') as zip_ref:
            file_list = zip_ref.namelist()
            
            # Validar que exista un index.html en la raíz
            if "index.html" not in file_list:
                raise HTTPException(400, "El archivo ZIP no contiene un 'index.html' en la raíz. Comprime el contenido, no la carpeta padre.")
            
            # Si se acepta sobreescritura, borramos la versión anterior
            if os.path.exists(site_dir):
                shutil.rmtree(site_dir)
                
            os.makedirs(site_dir, exist_ok=True)
            zip_ref.extractall(site_dir)
            
    except zipfile.BadZipFile:
        os.remove(temp_zip_path)
        raise HTTPException(400, "El archivo ZIP está corrupto.")
    except Exception as e:
        os.remove(temp_zip_path)
        if os.path.exists(site_dir): shutil.rmtree(site_dir)
        raise HTTPException(500, f"Error al extraer el archivo: {str(e)}")

    # Limpiar ZIP temporal
    if os.path.exists(temp_zip_path):
        os.remove(temp_zip_path)

    # Actualizar metadatos
    meta = load_sites_meta()
    existing = next((item for item in meta if item["id"] == id), None)
    
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    
    if existing:
        existing.update({
            "title": title,
            "desc": desc,
            "date": now_str
        })
        # Re-subida sin clave: conservar la protección previa (para quitarla, /api/site_password)
        if password:
            existing["pwd_hash"] = hash_password(password)
    else:
        entry = {
            "id": id,
            "title": title,
            "desc": desc,
            "date": now_str
        }
        if password:
            entry["pwd_hash"] = hash_password(password)
        meta.append(entry)

    save_sites_meta(meta)
    return {"status": "ok", "id": id}

@app.delete("/api/delete_site/{site_id}")
async def delete_site(request: Request, site_id: str, x_admin_password: str = Header(None)):
    require_admin(request, x_admin_password)

    if not is_safe_id(site_id):
        raise HTTPException(400, "ID inválido.")

    meta = load_sites_meta()
    new_meta = [s for s in meta if s["id"] != site_id]
    
    if len(new_meta) == len(meta):
        raise HTTPException(status_code=404, detail="Sitio no encontrado en la base de datos")
    
    # Guardar nueva metadata
    save_sites_meta(new_meta)
    
    # Borrar archivos físicos
    site_dir = os.path.join(HOSTED_SITES_DIR, site_id)
    if os.path.exists(site_dir):
        try:
            shutil.rmtree(site_dir)
        except Exception as e:
            print(f"Error borrando carpeta {site_dir}: {e}")
            raise HTTPException(500, "Metadatos borrados, pero hubo un error al borrar los archivos físicos.")
            
    return {"status": "deleted", "id": site_id}

@app.get("/api/random_images")
async def get_random_images():
    valid_extensions = (".jpg", ".jpeg", ".png", ".webp", ".gif")
    try:
        files = [f for f in os.listdir(STATIC_DIR) 
                 if f.lower().endswith(valid_extensions) and f.startswith("img")]
        
        if len(files) >= 1:
            selected = random.sample(files, min(len(files), 2))
            return {"images": selected}
        return {"images": []}
    except Exception:
        return {"images": []}