#!/usr/bin/env python3
"""Envía una URL a los sandbox de urlscan.io y VirusTotal y guarda el veredicto en el portal."""
import json, os, re, sys, time, urllib.error, urllib.parse, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from actualizar import AHORA, guardar, leer, pedir


def normaliza(u):
    u = u.strip().replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    u = re.sub(r"^hxxp", "http", u, flags=re.I)
    if not re.match(r"[a-z][a-z0-9+.-]*://", u, re.I):
        u = "http://" + u
    p = urllib.parse.urlsplit(u)
    if p.scheme.lower() not in ("http", "https") or not p.hostname or re.search(r"\s", u) or len(u) > 2000:
        raise ValueError("Escribe una URL http o https válida")
    return u


def urlscan(url, clave, visibilidad):
    cab = {"API-Key": clave}
    uuid = json.loads(pedir("https://urlscan.io/api/v1/scan", {"url": url, "visibility": visibilidad}, cab))["uuid"]
    time.sleep(30)
    for _ in range(18):
        try:
            r = json.loads(pedir(f"https://urlscan.io/api/v1/result/{uuid}/", cabeceras=cab))
            break
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
            time.sleep(10)
    else:
        raise TimeoutError("urlscan tardó demasiado")
    v, p = r.get("verdicts", {}).get("overall", {}), r.get("page", {})
    return {"malicioso": bool(v.get("malicious")), "puntaje": v.get("score", 0), "titulo": (p.get("title") or "")[:200],
            "ip": p.get("ip", ""), "pais": p.get("country", ""), "final": p.get("url", ""),
            "informe": f"https://urlscan.io/result/{uuid}/"}


def virustotal(url, clave):
    cab = {"x-apikey": clave}
    req = urllib.request.Request("https://www.virustotal.com/api/v3/urls",
                                 urllib.parse.urlencode({"url": url}).encode(), cab)
    with urllib.request.urlopen(req, timeout=60) as r:
        ident = json.load(r)["data"]["id"]
    for _ in range(12):
        time.sleep(20)               # plan gratuito: 4 consultas por minuto
        a = json.loads(pedir("https://www.virustotal.com/api/v3/analyses/" + ident, cabeceras=cab))["data"]["attributes"]
        if a["status"] == "completed":
            s = a["stats"]
            return {"malicioso": s.get("malicious", 0), "sospechoso": s.get("suspicious", 0), "motores": sum(s.values()),
                    "informe": "https://www.virustotal.com/gui/url/" + ident.split("-")[1]}
    raise TimeoutError("VirusTotal tardó demasiado")


def veredicto(us, vt):
    if (us and us["malicioso"]) or (vt and vt["malicioso"] >= 3):
        return "maliciosa"
    if vt and (vt["malicioso"] or vt["sospechoso"]):
        return "sospechosa"
    return "sin_deteccion"


def main():
    try:
        url = normaliza(os.environ["URL_A_ANALIZAR"])
    except ValueError as e:
        sys.exit(f"::error::{e}")
    k1, k2 = os.environ.get("URLSCAN_API_KEY"), os.environ.get("VT_API_KEY")
    if not (k1 or k2):
        sys.exit("::error::Falta el secreto URLSCAN_API_KEY o VT_API_KEY. Mira el paso 4 del README.")
    us = vt = None
    for nombre, clave in (("urlscan", k1), ("virustotal", k2)):
        if not clave:
            continue
        try:
            if nombre == "urlscan":
                us = urlscan(url, clave, os.environ.get("VISIBILIDAD") or "unlisted")
            else:
                vt = virustotal(url, clave)
        except Exception as e:
            print(f"::warning::{nombre} falló: {type(e).__name__} {getattr(e, 'code', '')}", file=sys.stderr)
    if not (us or vt):
        sys.exit("::error::Ningún sandbox pudo analizar la URL")
    fila = {"url": url, "fecha": AHORA.strftime("%Y-%m-%dT%H:%M:%SZ"), "veredicto": veredicto(us, vt),
            "urlscan": us, "virustotal": vt}
    guardar("analisis.json", [fila] + [f for f in leer("analisis.json", []) if f["url"] != url][:199])
    portal = leer("portal.json", {})
    if portal and not portal.get("sandbox"):
        guardar("portal.json", {**portal, "sandbox": True})
    print("Veredicto:", fila["veredicto"])


if __name__ == "__main__":
    main()
