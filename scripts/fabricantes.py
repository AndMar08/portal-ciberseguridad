"""Avisos oficiales de fabricantes. Cada lector devuelve filas con el mismo formato."""
import datetime as dt, email.utils, html, json, re
import xml.etree.ElementTree as ET

DIAS = 30


def _fecha(s):
    s = (s or "").strip()
    if re.match(r"\d{4}-\d\d-\d\d", s):
        return s[:10]
    return email.utils.parsedate_to_datetime(s).astimezone(dt.timezone.utc).date().isoformat()


def _texto(s):
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", s or "")).split())


def _fila(marca, titulo, enlace, fecha, resumen="", nivel="", cves=()):
    cves = sorted(set(cves) | set(re.findall(r"CVE-\d{4}-\d{4,}", titulo + " " + resumen)))
    return {"marca": marca, "titulo": _texto(titulo)[:200], "enlace": enlace, "fecha": fecha,
            "resumen": _texto(resumen)[:220], "nivel": nivel, "cves": cves[:12]}


def _items(crudo):
    for e in ET.fromstring(crudo.strip().encode()).iter():
        if e.tag.split("}")[-1] == "item":
            yield {c.tag.split("}")[-1]: c.text or "" for c in e}


def _de_cvss(n):
    n = float(n)
    return "Crítica" if n >= 9 else "Alta" if n >= 7 else "Media" if n >= 4 else "Baja"


NIVEL = {"critical": "Crítica", "important": "Alta", "high": "Alta", "moderate": "Media", "medium": "Media", "low": "Baja"}


def microsoft(pedir):
    for i in _items(pedir("https://api.msrc.microsoft.com/update-guide/rss")):
        if "informational change only" in i.get("description", ""):
            continue                # retoques de texto, no fallas nuevas
        chrome = i["title"].startswith("Chromium")
        yield _fila("Google Chrome" if chrome else "Microsoft", re.sub(r"^Chromium ", "", i["title"]), i["link"],
                    _fecha(i["pubDate"]), "" if chrome else i.get("description", ""))


def cisco(pedir):
    for i in _items(pedir("https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml")):
        yield _fila("Cisco", i["title"], i["guid"] or i["link"], _fecha(i["pubDate"]), i.get("description", ""))


def fortinet(pedir):
    for i in _items(pedir("https://filestore.fortinet.com/fortiguard/rss/ir.xml")):
        d = _texto(i.get("description", ""))
        n = re.match(r"CVSSv\d Score:\s*([\d.]+)\s*", d)
        yield _fila("Fortinet", i["title"], i["guid"], _fecha(i["pubDate"]), d[n.end():] if n else d, _de_cvss(n[1]) if n else "")


def paloalto(pedir):
    for i in _items(pedir("https://security.paloaltonetworks.com/rss.xml")):
        n = re.search(r"\s*\(Severity: (\w+)\)", i["title"])
        yield _fila("Palo Alto", i["title"].replace(n[0], "") if n else i["title"], i["link"], _fecha(i["pubDate"]),
                    nivel=NIVEL.get(n[1].lower(), "") if n else "")


def ubuntu(pedir):
    for i in _items(pedir("https://ubuntu.com/security/notices/rss.xml")):
        yield _fila("Ubuntu", i["title"], i["link"], _fecha(i["pubDate"]), i.get("description", ""))


def debian(pedir):
    for i in _items(pedir("https://www.debian.org/security/dsa")):
        yield _fila("Debian", i["title"].replace(" - security update", ""), i["link"], _fecha(i["date"]))


def redhat(pedir):
    desde = (dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=7)).isoformat()
    for a in json.loads(pedir(f"https://access.redhat.com/hydra/rest/securitydata/csaf.json?after={desde}&per_page=500")):
        paq = sorted({re.split(r"-\d+:", p)[0] for p in a.get("released_packages", [])}, key=len)
        yield _fila("Red Hat", f"{a['RHSA']}: {paq[0] if paq else 'varios paquetes'}", f"https://access.redhat.com/errata/{a['RHSA']}",
                    _fecha(a["released_on"]), nivel=NIVEL.get(a.get("severity"), ""), cves=a.get("CVEs", []))


def cisa(pedir):
    for i in _items(pedir("https://www.cisa.gov/cybersecurity-advisories/all.xml")):
        yield _fila("CISA (varios)", i["title"], i["link"], _fecha(i["pubDate"]), i.get("description", ""))


LECTORES = {"Microsoft y Chrome": microsoft, "Cisco": cisco, "Fortinet": fortinet, "Palo Alto": paloalto,
            "Red Hat": redhat, "Ubuntu": ubuntu, "Debian": debian, "CISA avisos": cisa}


def mezclar(viejos, nuevos, hoy):
    corte = str(hoy - dt.timedelta(days=DIAS))
    por = {(f["marca"], f["enlace"]): f for f in viejos + nuevos}
    return sorted((f for f in por.values() if f["fecha"] >= corte and f["enlace"].startswith("https://")),
                  key=lambda f: (f["fecha"], f["marca"], f["titulo"]), reverse=True)
