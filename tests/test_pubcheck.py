import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import helpers as H  # noqa: E402
from pubcheck.cli import main  # noqa: E402
from pubcheck.detectors import TextScanner  # noqa: E402
from pubcheck.models import redact  # noqa: E402
from pubcheck.scanner import Scanner  # noqa: E402


def rules_in_text(text, **kw):
    return {r.id for _, r, _ in TextScanner(**kw).scan_text(text)}


def rules_in_bytes(name, data):
    return {f.rule_id for f in Scanner().scan_bytes(name, data)}


class TextDetection(unittest.TestCase):
    def test_secrets(self):
        self.assertIn("aws-access-key-id", rules_in_text("key=" + H.AWS_KEY))
        self.assertIn("github-token", rules_in_text(H.GH_TOKEN))
        self.assertIn("password-assignment", rules_in_text(H.PASSWORD_LINE))

    def test_japanese_pii(self):
        found = rules_in_text(f"連絡先 {H.EMAIL} 電話 {H.PHONE}\n住所 {H.ADDRESS}")
        self.assertTrue({"email-address", "jp-phone", "jp-address"} <= found, found)

    def test_fullwidth_is_normalized(self):
        full = "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in H.PHONE)
        self.assertIn("jp-phone", rules_in_text("電話 " + full))

    def test_placeholders_are_ignored(self):
        self.assertNotIn("password-assignment", rules_in_text('password = "<your-password>"'))
        self.assertNotIn("email-address", rules_in_text("user@example.com"))

    def test_azure_storage_key(self):
        key = ("Qw3rT9zXc8Vb7Nm6" * 6)[:86] + "=="
        conn = "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=" + key + ";EndpointSuffix=core.windows.net"
        self.assertIn("azure-storage-key", rules_in_text(conn))
        sb = "Endpoint=sb://ns.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=" + key[:43] + "="
        self.assertIn("azure-storage-key", rules_in_text(sb))
        for dummy in ("AccountKey=<your-account-key>", "AccountKey=" + "x" * 86 + "==", "AccountKey=${AZURE_KEY}"):
            self.assertNotIn("azure-storage-key", rules_in_text(dummy), dummy)

    def test_http_auth_header(self):
        def basic(text):
            return "Authorization: Basic " + base64.b64encode(text.encode()).decode()

        fake = "Zk3vQ9mT7xLp" + "2Rw8Ns5bYc4d"
        for line in ("Authorization: Bearer " + fake,
                     "curl -H 'authorization: token " + fake + "' https://api.example.com",
                     '{"Authorization": "Bearer ' + fake + '"}',
                     '{"name": "Authorization", "value": "Bearer ' + fake + '"}',  # HAR export
                     basic("svc:" + "Hq7vPz2m"), basic(fake + ":")):
            self.assertIn("http-auth-header", rules_in_text(line), line)
        for dummy in ("Authorization: Bearer YOUR_ACCESS_TOKEN", "Authorization: Bearer <token>",
                      "Authorization: Bearer $TOKEN", 'f"Authorization: Bearer {token}"',
                      "Authorization: Bearer " + "x" * 24, basic("user:password"),
                      "Authorization: Basic authentication is required"):
            self.assertNotIn("http-auth-header", rules_in_text(dummy), dummy)
        # a token that has its own rule is reported once, under that rule
        self.assertEqual({"github-token"}, rules_in_text("Authorization: Bearer " + H.GH_TOKEN))

    def test_user_home_path(self):
        sep = "\\"
        win = "C:" + sep + "Users" + sep + "zorblax" + sep + "Documents" + sep + "a.txt"
        self.assertIn("user-home-path", rules_in_text("log: " + win))
        self.assertIn("user-home-path", rules_in_text('"path": "' + win.replace(sep, sep * 2) + '"'))
        self.assertIn("user-home-path", rules_in_text("open /home/" + "zorblax/.bashrc"))
        self.assertIn("user-home-path", rules_in_text("/Users/" + "zorblax/Desktop"))
        for generic in ("C:" + sep + "Users" + sep + "Public", "/home/runner/work", "/Users/<name>/x",
                        "C:" + sep + "Users" + sep + "%USERNAME%", "/home/$USER/bin",
                        "https://example.org/users/zorblax", "GET /api/Users/42"):
            self.assertNotIn("user-home-path", rules_in_text(generic), generic)

    def test_inline_ignore(self):
        self.assertEqual(set(), rules_in_text(H.AWS_KEY + "  # pubcheck:ignore"))

    def test_disable_allow_deny(self):
        self.assertNotIn("aws-access-key-id", rules_in_text(H.AWS_KEY, disabled={"aws-access-key-id"}))
        self.assertNotIn("email-address", rules_in_text(H.EMAIL, allow_patterns=[r"example-corp\.jp$"]))
        self.assertIn("custom-deny", rules_in_text("written by Zorblax", deny_terms=["zorblax"]))

    def test_redact(self):
        self.assertNotIn(H.AWS_KEY, redact(H.AWS_KEY))
        self.assertEqual(redact("abc"), "***")


class FileFormats(unittest.TestCase):
    def test_docx_metadata_and_body(self):
        found = rules_in_bytes("report.docx", H.make_docx(body="mail " + H.EMAIL))
        self.assertIn("meta-author", found)
        self.assertIn("email-address", found)

    def test_jpeg_gps(self):
        self.assertIn("meta-gps", rules_in_bytes("photo.jpg", H.make_jpeg_with_gps()))

    def test_pdf_author(self):
        self.assertIn("meta-author", rules_in_bytes("doc.pdf", H.make_pdf()))

    def test_nested_zip(self):
        inner = H.make_zip({"conf/.env": "AWS_KEY=" + H.AWS_KEY})
        outer = H.make_zip({"inner.zip": inner, "slides.docx": H.make_docx()})
        findings = Scanner().scan_bytes("release.zip", outer)
        paths = {(f.rule_id, f.path) for f in findings}
        self.assertIn(("aws-access-key-id", "release.zip!/inner.zip!/conf/.env"), paths)
        self.assertIn(("meta-author", "release.zip!/slides.docx"), paths)

    def test_cp932_text(self):
        self.assertIn("jp-address", rules_in_bytes("memo.txt", ("住所 " + H.ADDRESS).encode("cp932")))

    def test_garbage_does_not_crash(self):
        for name in ("x.zip", "x.pdf", "x.jpg", "x.docx", "x.png"):
            Scanner().scan_bytes(name, os.urandom(4096))


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.cwd = os.getcwd()
        os.chdir(self.dir)  # keep any .pubcheck.json in the repo from leaking in

    def tearDown(self):
        os.chdir(self.cwd)
        self.tmp.cleanup()

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def test_exit_codes(self):
        self.write("clean.txt", "nothing here\n")
        self.assertEqual(run_cli(self.dir)[0], 0)
        self.write("bad.txt", "k=" + H.AWS_KEY + "\n")
        code, out, _ = run_cli(self.dir, "--lang", "en")
        self.assertEqual(code, 1)
        self.assertNotIn(H.AWS_KEY, out)  # redacted by default
        self.assertIn(H.AWS_KEY, run_cli(self.dir, "--show-values")[1])
        self.assertEqual(run_cli(os.path.join(self.dir, "missing"))[0], 2)
        self.assertEqual(run_cli(self.dir, "--disable", "no-such-rule")[0], 2)

    def test_fail_on(self):
        self.write("a.txt", H.EMAIL + "\n")  # medium
        self.assertEqual(run_cli(self.dir, "--fail-on", "high")[0], 0)
        self.assertEqual(run_cli(self.dir, "--fail-on", "medium")[0], 1)
        self.assertEqual(run_cli(self.dir, "--fail-on", "never")[0], 0)

    def test_json_and_sarif(self):
        self.write("a.txt", "k=" + H.AWS_KEY + "\n")
        data = json.loads(run_cli(self.dir, "--format", "json")[1])
        self.assertEqual(data["findings"][0]["rule_id"], "aws-access-key-id")
        sarif = json.loads(run_cli(self.dir, "--format", "sarif")[1])
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "error")

    def test_baseline(self):
        self.write("a.txt", "k=" + H.AWS_KEY + "\n")
        base = os.path.join(self.dir, "..", os.path.basename(self.dir) + "-baseline.json")
        try:
            self.assertEqual(run_cli(self.dir, "--write-baseline", base)[0], 0)
            self.assertEqual(run_cli(self.dir, "--baseline", base)[0], 0)
            self.write("b.txt", H.GH_TOKEN + "\n")
            self.assertEqual(run_cli(self.dir, "--baseline", base)[0], 1)
        finally:
            os.remove(base)

    def test_config_file(self):
        self.write("a.txt", H.EMAIL + "\n")
        self.write(".pubcheck.json", json.dumps({"disable": ["email-address"]}))
        self.assertEqual(run_cli(".")[0], 0)

    def test_output_file_and_japanese(self):
        self.write("a.txt", "住所 " + H.ADDRESS + "\n")
        report = os.path.join(self.dir, "report.txt")
        self.assertEqual(run_cli(".", "--lang", "ja", "-o", report)[0], 1)
        with open(report, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("住所", text)
        self.assertNotIn("\033[", text)


if __name__ == "__main__":
    unittest.main()
