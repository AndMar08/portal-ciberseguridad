#!/usr/bin/env python3
"""Descarga las fuentes públicas y genera los datos del portal. Solo usa la biblioteca estándar."""
import csv, datetime as dt, io, json, os, re, sys, time, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fabricantes

DATOS = Path(os.environ.get("DATOS", Path(__file__).resolve().parent.parent / "portal" / "data"))
UTC = dt.timezone.utc
AHORA = dt.datetime.now(UTC)
HOY = AHORA.date()
DIAS_URL, MAX_URL = 30, 15000        # retención y tope de la lista negra
DIAS_CERO = 1                        # ataque confirmado a más tardar un día después de publicarse: posible día cero


def pedir(url, cuerpo=None, cabeceras=None, espera=60):
    datos = json.dumps(cuerpo).encode() if cuerpo is not None else None
    cab = {"User-Agent": "portal-ciberseguridad/1.0", **(cabeceras or {})}
    if datos:
        cab["Content-Type"] = "application/json"
    with urllib.request.urlopen(urllib.request.Request(url, datos, cab), timeout=espera) as r:
        return r.read().decode("utf-8", "replace")


def leer(nombre, defecto):
    try:
        return json.loads((DATOS / nombre).read_text("utf-8"))
    except FileNotFoundError:
        return defecto


def guardar(nombre, dato):
    DATOS.mkdir(parents=True, exist_ok=True)
    tmp = DATOS / (nombre + ".tmp")
    tmp.write_text(json.dumps(dato, ensure_ascii=False, indent=0) + "\n", "utf-8")
    tmp.replace(DATOS / nombre)


# ---------- Vulnerabilidades explotadas (CISA KEV) ----------
def kev():
    urls = ["https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"]
    fallo = None
    for u in urls:
        try:
            crudo = json.loads(pedir(u))["vulnerabilities"]
            break
        except Exception as e:
            fallo = e
    else:
        raise fallo
    filas = [{"id": v["cveID"], "marca": v["vendorProject"], "producto": v["product"],
              "nombre": v["vulnerabilityName"], "alta": v["dateAdded"], "limite": v.get("dueDate", ""),
              "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
              "resumen": v["shortDescription"]} for v in crudo]
    filas.sort(key=lambda f: (f["alta"], f["id"]), reverse=True)
    if len(filas) < 1000:
        raise ValueError(f"catálogo KEV incompleto: {len(filas)} entradas")
    return filas


# ---------- CVE (NVD) ----------
def nvd_url(**p):
    return "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode(p)


def nvd_pedir(**p):
    clave = os.environ.get("NVD_API_KEY")
    r = json.loads(pedir(nvd_url(**p), cabeceras={"apiKey": clave} if clave else None))
    time.sleep(1 if clave else 6.5)   # límite de NVD: 5 consultas cada 30 s sin clave
    return r


def rangos_de(c):
    """Rangos de versión afectados (de las configurations/CPE de NVD), para confirmar o descartar por versión."""
    out = []
    for cfg in c.get("configurations", []):
        for nodo in cfg.get("nodes", []):
            for m in nodo.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                partes = (m.get("criteria", "") or "").split(":")
                prod = partes[4] if len(partes) > 4 else ""
                ver = partes[5] if len(partes) > 5 else "*"
                r = {"p": prod}
                if ver not in ("*", "-", ""):
                    r["v"] = ver  # versión exacta afectada
                for a, b in (("versionStartIncluding", "vsi"), ("versionStartExcluding", "vse"),
                             ("versionEndIncluding", "vei"), ("versionEndExcluding", "vee")):
                    if m.get(a):
                        r[b] = m[a]
                if prod and (len(r) > 1):
                    out.append(r)
                if len(out) >= 12:
                    return out
    return out


def cve_fila(c):
    texto = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
    nota = None
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        if c.get("metrics", {}).get(k):
            nota = max(m["cvssData"]["baseScore"] for m in c["metrics"][k])
            break
    fila = {"id": c["id"], "publicada": c["published"][:10], "cvss": nota, "resumen": texto[:400]}
    rg = rangos_de(c)
    if rg:
        fila["rangos"] = rg
    return fila


def criticas():
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    filas, inicio = [], 0
    while True:
        r = nvd_pedir(pubStartDate=(AHORA - dt.timedelta(days=7)).strftime(fmt), pubEndDate=AHORA.strftime(fmt),
                      cvssV3Severity="CRITICAL", resultsPerPage=500, startIndex=inicio)
        filas += [cve_fila(v["cve"]) for v in r["vulnerabilities"] if v["cve"].get("vulnStatus") != "Rejected"]
        inicio += 500
        if inicio >= r["totalResults"]:
            break
    return sorted(filas, key=lambda f: (f["publicada"], f["cvss"] or 0), reverse=True)


def publicadas(filas_kev, cache):
    """Fecha de publicación de las KEV del último mes, para señalar posibles días cero."""
    for f in filas_kev:
        if f["alta"] < str(HOY - dt.timedelta(days=30)):
            break
        if f["id"] not in cache:
            v = nvd_pedir(cveId=f["id"])["vulnerabilities"]
            if v:
                c = cve_fila(v[0]["cve"])
                cache[f["id"]] = {"publicada": c["publicada"], "cvss": c["cvss"]}
    return cache


def epss(ids):
    notas = {}
    for i in range(0, len(ids), 80):
        r = json.loads(pedir("https://api.first.org/data/v1/epss?cve=" + ",".join(ids[i:i + 80])))
        notas.update({d["cve"]: round(float(d["epss"]), 4) for d in r["data"]})
    return notas


# ---------- URL maliciosas ----------
def limpia(u):
    u = u.strip()
    return u if re.match(r"https?://[^\s/]+", u, re.I) and len(u) <= 2000 else None


def openphish():
    crudo = pedir("https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt")
    filas = [{"url": u, "tipo": "Phishing", "fuente": "OpenPhish"} for u in map(limpia, crudo.splitlines()) if u]
    if not filas:
        raise ValueError("lista vacía")
    return filas


def urlhaus(clave):
    crudo = pedir(f"https://urlhaus-api.abuse.ch/v2/files/exports/{clave}/recent.csv")
    # columnas: id, dateadded, url, url_status, last_online, threat, tags, ...
    filas = []
    for f in csv.reader(l for l in io.StringIO(crudo) if not l.startswith("#")):
        if len(f) > 5 and limpia(f[2]):
            filas.append({"url": limpia(f[2]), "tipo": "Malware", "fuente": "URLhaus"})
    if not filas:
        raise ValueError("lista vacía o formato distinto al esperado")
    return filas


def threatfox(clave):
    r = json.loads(pedir("https://threatfox-api.abuse.ch/api/v1/", {"query": "get_iocs", "days": 1}, {"Auth-Key": clave}))
    if r.get("query_status") != "ok":
        raise ValueError(r.get("query_status"))
    return [{"url": limpia(d["ioc"]), "tipo": d.get("malware_printable") or "Malware", "fuente": "ThreatFox"}
            for d in r["data"] if d.get("ioc_type") == "url" and limpia(d["ioc"])]


def mezclar(viejas, nuevas):
    por_url = {f["url"]: dict(f) for f in viejas}
    for f in nuevas:
        por_url[f["url"]] = {**f, "desde": por_url.get(f["url"], {}).get("desde", str(HOY)), "vista": str(HOY)}
    corte = str(HOY - dt.timedelta(days=DIAS_URL))
    vivas = [f for f in por_url.values() if f["vista"] >= corte]
    return sorted(vivas, key=lambda f: (f["vista"], f["desde"], f["url"]), reverse=True)[:MAX_URL]


# ---------- Aviso ----------
def texto_plano(s):
    return re.sub(r"[`<>\[\]|*_#\\]", " ", s).replace("@", "(a)").replace("\n", " ")


def aviso(nuevas):
    lineas = ["CISA confirmó que estas fallas **se están explotando**. Revisa si usas alguno de estos productos.", ""]
    for f in nuevas:
        extra = " **Usada en ransomware.**" if f["ransomware"] else ""
        lineas += [f"### {f['id']}: {texto_plano(f['marca'])} {texto_plano(f['producto'])}",
                   f"{texto_plano(f['resumen'])}{extra}", "",
                   f"[Ver ficha en NVD](https://nvd.nist.gov/vuln/detail/{f['id']})", ""]
    return "\n".join(lineas)


def con_datos(filas):
    if not filas:
        raise ValueError('sin avisos')
    return filas


def main():
    antes = leer("portal.json", {})
    lista = leer("lista_negra.json", [])
    fuentes = antes.get("fuentes", {})
    sello = AHORA.strftime("%Y-%m-%dT%H:%M:%SZ")

    def intenta(nombre, f, *a):
        try:
            r = f(*a)
            fuentes[nombre] = {"estado": "ok", "ultima": sello}
            return r
        except Exception as e:
            # Nunca imprimir la URL: la de URLhaus lleva la clave dentro.
            print(f"::warning::{nombre} no respondió ({type(e).__name__})", file=sys.stderr)
            fuentes[nombre] = {"estado": "error", "ultima": fuentes.get(nombre, {}).get("ultima")}
            return None

    k = intenta("CISA KEV", kev)
    vulns = k or antes.get("explotadas", [])
    nuevas = []
    if k and antes.get("explotadas"):
        conocidas = {f["id"] for f in antes["explotadas"]}
        nuevas = [f for f in k if f["id"] not in conocidas]
    fechas = dict(antes.get("fechas", {}))
    crit = intenta("NVD", criticas)
    if crit is not None:
        intenta("NVD", publicadas, vulns, fechas)
    crit = crit if crit is not None else antes.get("criticas", [])
    notas = {**antes.get("epss", {})}
    mes = [f["id"] for f in vulns if f["alta"] >= str(HOY - dt.timedelta(days=90))]
    ids = list(dict.fromkeys(mes + [f["id"] for f in crit]))
    if ids:
        notas.update(intenta("EPSS", epss, ids) or {})
    notas = {i: notas[i] for i in ids if i in notas}

    urls = intenta("OpenPhish", openphish) or []
    clave = os.environ.get("ABUSECH_AUTH_KEY")
    for nombre, f in (("URLhaus", urlhaus), ("ThreatFox", threatfox)):
        if clave:
            urls += intenta(nombre, f, clave) or []
        else:
            fuentes[nombre] = {"estado": "sin_clave", "ultima": None}
    lista = mezclar(lista, urls)

    avisos = []
    with ThreadPoolExecutor(8) as hilos:          # sitios distintos: se leen a la vez
        tareas = [hilos.submit(intenta, n, lambda f=f: con_datos(list(f(pedir)))) for n, f in fabricantes.LECTORES.items()]
        for t in tareas:
            avisos += t.result() or []
    avisos = fabricantes.mezclar(leer("fabricantes.json", []), avisos, HOY)

    guardar("fabricantes.json", avisos)
    guardar("lista_negra.json", lista)
    guardar("portal.json", {
        "actualizado": sello, "repo": os.environ.get("GITHUB_REPOSITORY", antes.get("repo", "")),
        "sandbox": os.environ.get("HAY_SANDBOX") == "true", "dias_cero": DIAS_CERO, "fuentes": fuentes, "explotadas": vulns, "criticas": crit,
        "fechas": fechas, "epss": notas})
    if not (DATOS / "analisis.json").exists():
        guardar("analisis.json", [])
    (DATOS / "lista_negra.txt").write_text("".join(f["url"] + "\n" for f in lista), "utf-8")
    if nuevas and os.environ.get("AVISO"):
        Path(os.environ["AVISO"]).write_text(aviso(nuevas[:30]), "utf-8")
    print(f"{len(vulns)} explotadas ({len(nuevas)} nuevas), {len(crit)} críticas, {len(lista)} URL en lista negra, {len(avisos)} avisos de fabricantes")
    if all(v["estado"] != "ok" for v in fuentes.values()):
        sys.exit("Ninguna fuente respondió")


if __name__ == "__main__":
    main()
