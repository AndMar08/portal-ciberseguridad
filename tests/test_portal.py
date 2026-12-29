import datetime as dt, json, os, sys, tempfile, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import actualizar as a, analizar_url as z


def kev(n):
    return json.dumps({"vulnerabilities": [{"cveID": f"CVE-2026-{i:05}", "vendorProject": "V", "product": "P",
        "vulnerabilityName": "N", "dateAdded": str(a.HOY), "dueDate": "", "shortDescription": "x @user `y`"} for i in range(n)]})


NVD = json.dumps({"totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2026-99999", "published": "2026-12-28T10:00:00",
    "descriptions": [{"lang": "en", "value": "d"}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}}}]})


class T(unittest.TestCase):
    def corre(self, d, n, caidas=(), **env):
        def falso(url, cuerpo=None, cabeceras=None, espera=60):
            if any(c in url for c in caidas): raise OSError("caída")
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

    def test_caduca(self):
        vieja = {"url": "http://v/", "vista": str(a.HOY - dt.timedelta(days=31)), "desde": "2026-01-01"}
        self.assertEqual(a.mezclar([vieja], []), [])

    def test_normaliza(self):
        self.assertEqual(z.normaliza("hxxps://mala[.]com/a"), "https://mala.com/a")
        self.assertEqual(z.normaliza("mala.com"), "http://mala.com")
        for m in ("file:///etc/passwd", "http://a b", "javascript://x"):
            with self.assertRaises(ValueError): z.normaliza(m)

    def test_veredicto(self):
        self.assertEqual(z.veredicto(None, {"malicioso": 5, "sospechoso": 0}), "maliciosa")
        self.assertEqual(z.veredicto(None, {"malicioso": 1, "sospechoso": 0}), "sospechosa")
        self.assertEqual(z.veredicto({"malicioso": False}, None), "sin_deteccion")


unittest.main()
