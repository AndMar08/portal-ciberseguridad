import datetime as dt, json, os, sys, tempfile, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import actualizar as a, analizar_url as z, fabricantes as fab


def kev(n):
    return json.dumps({"vulnerabilities": [{"cveID": f"CVE-2026-{i:05}", "vendorProject": "V", "product": "P",
        "vulnerabilityName": "N", "dateAdded": str(a.HOY), "dueDate": "", "shortDescription": "x @user `y`"} for i in range(n)]})


NVD = json.dumps({"totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2026-99999", "published": "2026-12-28T10:00:00",
    "descriptions": [{"lang": "en", "value": "d"}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}}}]})


class T(unittest.TestCase):
    def corre(self, d, n, caidas=(), **env):
        def falso(url, cuerpo=None, cabeceras=None, espera=60):
            if any(c in url for c in caidas): raise OSError("caída")
            if any(x in url for x in ("msrc", "cloudapps", "fortinet", "paloalto", "redhat", "ubuntu", "debian", "advisories")): raise OSError("sin red")
            if "known_exploited" in url: return kev(n)
            if "nvd" in url: return NVD
            if "first.org" in url: return json.dumps({"data": [{"cve": "CVE-2026-99999", "epss": "0.5"}]})
            if "openphish" in url: return "https://mala.example/a\nbasura\n"
            if "urlhaus" in url: return '# c\n"1","2026-12-29","http://1.2.3.4/x.exe","online","","malware_download","elf"\n'
            return json.dumps({"query_status": "ok", "data": [{"ioc_type": "url", "ioc": "http://c2.example/", "malware_printable": "Lumma"}]})
        with mock.patch.object(a, "pedir", falso), mock.patch.object(a, "DATOS", Path(d)), \
             mock.patch.object(a.time, "sleep"), mock.patch.dict(os.environ, env):
            a.main()
        return json.loads((Path(d) / "portal.json").read_text()), json.loads((Path(d) / "lista_negra.json").read_text())

    def test_flujo(self):
        with tempfile.TemporaryDirectory() as d:
            av = str(Path(d) / "aviso.md")
            self.corre(d, 1000, AVISO=av)
            self.assertFalse(Path(av).exists(), "la primera carga no avisa")
            p, l = self.corre(d, 1002, AVISO=av, ABUSECH_AUTH_KEY="k")
            t = Path(av).read_text()
            self.assertEqual(t.count("### CVE"), 2); self.assertNotIn("@", t)
            self.assertEqual({f["fuente"] for f in l}, {"OpenPhish", "URLhaus", "ThreatFox"})
            self.assertEqual(p["criticas"][0]["cvss"], 9.8)
            p, l = self.corre(d, 1002, caidas=("known", "nvd", "openphish"))
            self.assertEqual(len(p["explotadas"]), 1002); self.assertEqual(len(l), 3)
            self.assertEqual(p["criticas"][0]["id"], "CVE-2026-99999")
            self.assertEqual(p["fuentes"]["NVD"]["estado"], "error")

    def test_fabricantes(self):
        item = lambda t, d, extra="": f"<rss><channel><item><title>{t}</title><link>https://x/1</link><guid>https://x/1</guid><pubDate>{d}</pubDate><description>{extra}</description></item></channel></rss>"
        f = list(fab.fortinet(lambda u: item("Falla", "Wed, 09 Dec 2026 00:00:00 -0700", "&lt;p&gt;CVSSv3 Score: 9.8&lt;/p&gt; Detalle CVE-2026-12345")))[0]
        self.assertEqual((f["nivel"], f["resumen"], f["cves"], f["fecha"]), ("Crítica", "Detalle CVE-2026-12345", ["CVE-2026-12345"], "2026-12-09"))
        p = list(fab.paloalto(lambda u: item("CVE-2026-0328 PAN-OS (Severity: LOW)", "2026-11-11T17:00:00.000Z")))[0]
        self.assertEqual((p["titulo"], p["nivel"]), ("CVE-2026-0328 PAN-OS", "Baja"))
        self.assertEqual(list(fab.microsoft(lambda u: item("CVE-1", "x", "This is an informational change only."))), [])
        malo = {"marca": "x", "enlace": "javascript:1", "fecha": str(a.HOY), "titulo": ""}
        self.assertEqual(fab.mezclar([malo], [], a.HOY), [])

    def test_caduca(self):
        vieja = {"url": "http://v/", "vista": str(a.HOY - dt.timedelta(days=31)), "desde": "2026-01-01"}
        self.assertEqual(a.mezclar([vieja], []), [])

    def test_normaliza(self):
        self.assertEqual(z.normaliza("hxxps://mala[.]com/a"), "https://mala.com/a")
        self.assertEqual(z.normaliza("mala.com"), "http://mala.com")
        for m in ("file:///etc/passwd", "http://a b", "javascript://x"):
            with self.assertRaises(ValueError): z.normaliza(m)

    def test_solo_virustotal(self):
        class R:
            def __enter__(s): return s
            def __exit__(s, *a): pass
            def read(s, *a): return b'{"data": {"id": "u-abc-1"}}'
        hecho = json.dumps({"data": {"attributes": {"status": "completed", "stats": {"malicious": 4, "suspicious": 0, "harmless": 60}}}})
        with tempfile.TemporaryDirectory() as d, mock.patch.object(a, "DATOS", Path(d)), mock.patch.object(z, "pedir", lambda *x, **k: hecho), \
             mock.patch.object(z.time, "sleep"), mock.patch.object(z.urllib.request, "urlopen", lambda *x, **k: R()), \
             mock.patch.dict(os.environ, {"URL_A_ANALIZAR": "https://mala.example/", "VT_API_KEY": "k", "URLSCAN_API_KEY": ""}):
            (Path(d) / "portal.json").write_text("{\"repo\": \"x\"}")
            z.main()
            f = json.loads((Path(d) / "analisis.json").read_text())[0]
            self.assertTrue(json.loads((Path(d) / "portal.json").read_text())["sandbox"])
        self.assertEqual((f["veredicto"], f["urlscan"], f["virustotal"]["motores"]), ("maliciosa", None, 64))
        self.assertEqual(f["virustotal"]["informe"], "https://www.virustotal.com/gui/url/abc")

    def test_veredicto(self):
        self.assertEqual(z.veredicto(None, {"malicioso": 5, "sospechoso": 0}), "maliciosa")
        self.assertEqual(z.veredicto(None, {"malicioso": 1, "sospechoso": 0}), "sospechosa")
        self.assertEqual(z.veredicto({"malicioso": False}, None), "sin_deteccion")


unittest.main()
