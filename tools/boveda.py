#!/usr/bin/env python3
"""Cifra / descifra los accesos protegidos de la consola.

Los enlaces protegidos nunca se guardan en claro en el repositorio: solo el
bloque cifrado que va dentro de index.html entre /*BOVEDA*/ y /*FIN*/.

  QRA_PASS='...' python3 tools/boveda.py cifrar secretos.json index.html
  QRA_PASS='...' python3 tools/boveda.py descifrar index.html
"""
import base64, json, os, re, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ITER = 310_000
PAT = re.compile(r"/\*BOVEDA\*/.*?/\*FIN\*/", re.S)
b64 = lambda b: base64.b64encode(b).decode()

def clave(pw, salt, it):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=it).derive(pw.encode())

def cifrar(secretos_path, html_path, pw):
    datos = json.load(open(secretos_path, encoding="utf-8"))
    salt, iv = os.urandom(16), os.urandom(12)
    ct = AESGCM(clave(pw, salt, ITER)).encrypt(iv, json.dumps(datos, ensure_ascii=False).encode(), None)
    bloque = json.dumps({"v": 1, "iter": ITER, "salt": b64(salt), "iv": b64(iv), "ct": b64(ct)})
    html = open(html_path, encoding="utf-8").read()
    if not PAT.search(html):
        sys.exit("No encuentro el marcador /*BOVEDA*/.../*FIN*/ en " + html_path)
    html = PAT.sub(lambda m: "/*BOVEDA*/" + bloque + "/*FIN*/", html, count=1)
    open(html_path, "w", encoding="utf-8").write(html)
    print(f"Cifrados {len(datos)} accesos en {html_path}")

def descifrar(html_path, pw):
    m = PAT.search(open(html_path, encoding="utf-8").read())
    v = json.loads(m.group(0)[len("/*BOVEDA*/"):-len("/*FIN*/")])
    d = base64.b64decode
    pt = AESGCM(clave(pw, d(v["salt"]), v["iter"])).decrypt(d(v["iv"]), d(v["ct"]), None)
    print(json.dumps(json.loads(pt), ensure_ascii=False, indent=2))

if __name__ == "__main__":
    pw = os.environ.get("QRA_PASS") or sys.exit("Falta QRA_PASS")
    if sys.argv[1] == "cifrar":
        cifrar(sys.argv[2], sys.argv[3], pw)
    else:
        descifrar(sys.argv[2], pw)
