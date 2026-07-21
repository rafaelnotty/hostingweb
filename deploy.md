# Despliegue a producción (Orange Pi 4 Pro)

Servidor: `orangepi@192.168.1.2` (llave SSH ya instalada).
Servicio gestionado por **systemd**.

Todo el frontend (HTML, CSS y SVG del logo) vive dentro de `main.py`, así que
**actualizar el portal es copiar `main.py` y reiniciar el servicio**. No hay
assets sueltos que versionar.

> Los comandos van uno por línea. Copia y pega línea a línea.

---

## 0. Localizar la instalación (solo la primera vez)

Conéctate:

```
ssh orangepi@192.168.1.2
```

Busca la unidad de systemd del portal:

```
systemctl list-units --type=service --all | grep -iE "host|web|gunicorn|uvicorn"
```

Si no aparece con ese filtro, lista las unidades propias (no del sistema):

```
systemctl list-unit-files --type=service --state=enabled
```

Con el nombre de la unidad ya identificado, mira su definición completa:

```
systemctl cat NOMBRE.service
```

De ahí salen los tres datos que necesitas: `WorkingDirectory` (la ruta del
proyecto), `ExecStart` (cómo arranca y en qué puerto) y `User`.

En una sola línea, sin abrir el archivo:

```
systemctl show -p WorkingDirectory -p ExecStart -p User NOMBRE.service
```

**Vía alternativa** si no reconoces ninguna unidad: mira quién está escuchando
en el puerto HTTP y remonta hasta su directorio de trabajo.

```
sudo ss -tlnp
```

```
sudo ls -l /proc/PID_DEL_PROCESO/cwd
```

**Última opción**, buscar el archivo por disco:

```
sudo find / -name main.py -path "*hosting*" 2>/dev/null
```

Anota la ruta y el nombre del servicio; el resto del documento los llama
`RUTA_REMOTA` y `SERVICIO`.

---

## 1. Comprobar en local antes de subir

Desde `/home/rafael/hosting_web`:

```
python3 -c "import ast; ast.parse(open('main.py').read()); print('sintaxis OK')"
```

```
HOSTING_ADMIN_PASSWORD=admin ./venv/bin/uvicorn main:app --host 0.0.0.0 --port 8199
```

Abre `http://localhost:8199/`, revisa la landing y para con `Ctrl+C`.

---

## 2. Copiar el código

**Qué se sube:** `main.py` y, si cambió, `requirements.txt`.

**Qué NUNCA se sube:** `sites.json`, `hosted_sites/`, `.secret` y `venv/`. Son
el estado de producción — los sitios publicados, sus contraseñas y la clave de
firma de sesiones. Sobrescribirlos con los locales borra los sitios reales e
invalida todas las cookies emitidas.

Copia de seguridad del archivo vivo, con fecha:

```
ssh orangepi@192.168.1.2 'cp RUTA_REMOTA/main.py RUTA_REMOTA/main.py.bak-$(date +%Y%m%d-%H%M)'
```

Sube el código:

```
scp main.py orangepi@192.168.1.2:RUTA_REMOTA/main.py
```

```
scp requirements.txt orangepi@192.168.1.2:RUTA_REMOTA/requirements.txt
```

Alternativa con `rsync`, útil cuando haya más archivos de código, con las
exclusiones ya puestas:

```
rsync -av --exclude venv --exclude hosted_sites --exclude sites.json --exclude .secret --exclude __pycache__ --exclude "*.zip" ./ orangepi@192.168.1.2:RUTA_REMOTA/
```

---

## 3. Dependencias (solo si cambió `requirements.txt`)

```
ssh orangepi@192.168.1.2 'RUTA_REMOTA/venv/bin/pip install -r RUTA_REMOTA/requirements.txt'
```

---

## 4. Reiniciar y verificar

```
ssh orangepi@192.168.1.2 'sudo systemctl restart SERVICIO'
```

```
ssh orangepi@192.168.1.2 'systemctl status SERVICIO --no-pager -l'
```

Si arrancó mal, el error está en el log (últimas 50 líneas):

```
ssh orangepi@192.168.1.2 'journalctl -u SERVICIO -n 50 --no-pager'
```

Comprueba que responde desde el propio servidor:

```
ssh orangepi@192.168.1.2 'curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:PUERTO/'
```

Y que el cambio llegó de verdad (debe imprimir el título nuevo):

```
ssh orangepi@192.168.1.2 'curl -s http://127.0.0.1:PUERTO/ | grep -o "<title>.*</title>"'
```

Desde tu equipo, si tienes ruta a esa red:

```
curl -s -o /dev/null -w "%{http_code}\n" http://192.168.1.2:PUERTO/
```

---

## 5. Si el portal se publica por Cloudflare Tunnel

El HTML se genera dinámicamente y FastAPI no manda `Cache-Control`, así que el
navegador puede aplicar caché heurística y seguir mostrando la versión anterior.

- En tu navegador: **Ctrl+Shift+R**.
- Si el dominio sigue sirviendo lo viejo a otros: *Caching → Purge Everything*
  en el panel de Cloudflare.
- Comprobar qué está cacheando el borde:

```
curl -sD- -o /dev/null https://TU_DOMINIO/ | grep -i "cache-control\|cf-cache-status"
```

---

## 6. Rollback

```
ssh orangepi@192.168.1.2 'ls -la RUTA_REMOTA/main.py.bak-*'
```

```
ssh orangepi@192.168.1.2 'cp RUTA_REMOTA/main.py.bak-FECHA RUTA_REMOTA/main.py'
```

```
ssh orangepi@192.168.1.2 'sudo systemctl restart SERVICIO'
```

---

## Notas

- **La clave de admin va en la unidad de systemd**, no en el código
  (`Environment=HOSTING_ADMIN_PASSWORD=...` o un `EnvironmentFile`). El reinicio
  la conserva. Para verificar que existe sin volcar su valor en pantalla:

```
ssh orangepi@192.168.1.2 'systemctl cat SERVICIO | grep -c HOSTING_ADMIN_PASSWORD'
```

- **Si tras una actualización del sistema el servicio falla con
  `ModuleNotFoundError: No module named uvicorn`**, es el venv apuntando a una
  versión de Python que ya no existe (pasó en la máquina de desarrollo al saltar
  de 3.13 a 3.14). Se arregla recreándolo:

```
ssh orangepi@192.168.1.2 'rm -rf RUTA_REMOTA/venv'
```

```
ssh orangepi@192.168.1.2 'python3 -m venv RUTA_REMOTA/venv'
```

```
ssh orangepi@192.168.1.2 'RUTA_REMOTA/venv/bin/pip install -r RUTA_REMOTA/requirements.txt gunicorn'
```

```
ssh orangepi@192.168.1.2 'sudo systemctl restart SERVICIO'
```
