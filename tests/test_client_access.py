import json
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

import jwt
import requests
from cryptography.hazmat.primitives.asymmetric import rsa
from http.server import ThreadingHTTPServer

import sys
sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))

import client_access as C
import dashboard as D


class TestClientIdentity(unittest.TestCase):
    def test_allowlist_is_project_scoped(self):
        with TemporaryDirectory() as temp, mock.patch.object(C.G, "WORK", Path(temp)):
            work = Path(temp)
            (work / "one").mkdir()
            (work / "one" / "geo.json").write_text("{}")
            (work / "client_access.json").write_text(json.dumps({
                "clients": {"Client@example.com": ["one", "missing", "../secret"]}
            }))
            self.assertEqual(C.client_projects("client@EXAMPLE.com"), frozenset({"one"}))
            self.assertEqual(C.client_projects("other@example.com"), frozenset())

    def test_jwt_signature_issuer_audience_and_email_are_required(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        class SigningKey:
            key = private_key.public_key()
        class KeyClient:
            def get_signing_key_from_jwt(self, value):
                return SigningKey()
        base = {"iss": "https://team.cloudflareaccess.com", "aud": ["app-aud"],
                "email": "client@example.com", "iat": 1760000000, "exp": 4102444800}
        with mock.patch.dict(C.os.environ, {"GEOLOOK_CF_ACCESS_TEAM": base["iss"],
                                             "GEOLOOK_CF_ACCESS_AUD": "app-aud"}), \
             mock.patch.object(C, "_key_client", return_value=KeyClient()), \
             mock.patch.object(C, "client_projects", return_value=frozenset({"one"})):
            signed = jwt.encode(base, private_key, algorithm="RS256")
            self.assertEqual(C.verified_client_projects(signed), frozenset({"one"}))
            self.assertEqual(C.verified_client_projects(signed + "x"), frozenset())
            self.assertEqual(C.verified_client_projects(jwt.encode({**base, "aud": ["wrong"]},
                                                        private_key, algorithm="RS256")), frozenset())
            self.assertEqual(C.verified_client_projects(jwt.encode({**base, "iss": "https://other.cloudflareaccess.com"},
                                                        private_key, algorithm="RS256")), frozenset())


class TestClientRoutes(unittest.TestCase):
    def test_customer_summary_excludes_internal_fields(self):
        with TemporaryDirectory() as temp, mock.patch.object(D.G, "WORK", Path(temp)):
            project_dir = Path(temp) / "one"
            project_dir.mkdir()
            (project_dir / "geo.json").write_text(json.dumps({"brand": {"name": "One"},
                                                                  "api_key": "private"}))
            (project_dir / "audit.json").write_text(json.dumps({"avg_score": 72, "page_count": 4}))
            (project_dir / "tasks.json").write_text(json.dumps({"tasks": [{
                "id": "t1", "title": "Task", "priority": "P1", "status": "todo",
                "evidence": "private note", "owner": "private person"}]}))
            result = D.client_project("one")
            self.assertEqual(result["tasks"], [{"id": "t1", "title": "Task", "priority": "P1", "status": "todo"}])
            self.assertNotIn("api_key", json.dumps(result))
            self.assertNotIn("private", json.dumps(result))

    def test_customer_can_only_read_assigned_summary(self):
        D.Handler.TOKEN = "owner-secret"
        server = ThreadingHTTPServer(("127.0.0.1", 0), D.Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{server.server_port}"
        headers = {"Cf-Access-Jwt-Assertion": "signed-customer-jwt"}
        rows = [{"slug": "one", "name": "One"}, {"slug": "two", "name": "Two"}]
        try:
            with mock.patch.object(D.C, "verified_client_projects", return_value=frozenset({"one"})), \
                 mock.patch.object(D, "list_projects", return_value=rows), \
                 mock.patch.object(D, "client_project", return_value={"slug": "one", "tasks": []}):
                page = requests.get(url + "/", headers=headers, timeout=3)
                self.assertEqual(page.status_code, 200)
                self.assertIn("只读看板", page.text)
                self.assertEqual(requests.get(url + "/api/client/projects", headers=headers, timeout=3).json(), [rows[0]])
                self.assertEqual(requests.get(url + "/api/client/p/one", headers=headers, timeout=3).status_code, 200)
                self.assertEqual(requests.get(url + "/api/client/p/two", headers=headers, timeout=3).status_code, 403)
                self.assertEqual(requests.get(url + "/api/projects", headers=headers, timeout=3).status_code, 403)
                self.assertEqual(requests.get(url + "/api/keys", headers=headers, timeout=3).status_code, 403)
                self.assertEqual(requests.post(url + "/api/task", headers=headers, json={}, timeout=3).status_code, 403)
        finally:
            server.shutdown()
            server.server_close()
