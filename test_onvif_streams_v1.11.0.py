#!/usr/bin/env python3
"""Tests unitaires de l'architecture modulaire onvif_streams 1.11.0."""
import os
import tempfile
import unittest
import contextlib
import io
import sys
from unittest import mock

from onvif_streams import __version__
from onvif_streams.common import Client, OnvifHttpNotFoundError, port_number
from onvif_streams.reports import render_html_report, write_html_report
from onvif_streams import cli
from onvif_streams import common


class VersionAndValidationTests(unittest.TestCase):
    def test_progress_is_timestamped_on_stderr_and_can_be_disabled(self):
        stream = io.StringIO()
        old = common.PROGRESS_ENABLED
        try:
            common.PROGRESS_ENABLED = True
            with contextlib.redirect_stderr(stream):
                common.progress("Test de progression")
            self.assertIn("[EN COURS] Test de progression", stream.getvalue())
            stream = io.StringIO()
            common.PROGRESS_ENABLED = False
            with contextlib.redirect_stderr(stream):
                common.progress("Ne doit pas apparaître")
            self.assertEqual(stream.getvalue(), "")
        finally:
            common.PROGRESS_ENABLED = old

    def test_version(self):
        self.assertEqual(__version__, "1.11.0")

    def test_port_validation(self):
        self.assertEqual(port_number("8899"), 8899)
        with self.assertRaises(Exception):
            port_number("70000")

    def test_soap_client_raises_dedicated_http_404(self):
        client = Client(None, None)
        client._post = lambda *args, **kwargs: (404, b"not found")
        with self.assertRaises(OnvifHttpNotFoundError):
            client.call("http://camera:8899/onvif/device_service", "tds", "GetServices")

    def test_http_404_exception_keeps_endpoint(self):
        exc = OnvifHttpNotFoundError("http://camera:8899/onvif/device_service", "GetServices")
        self.assertIn("404", str(exc))
        self.assertEqual(exc.url, "http://camera:8899/onvif/device_service")


class HtmlReportTests(unittest.TestCase):
    def setUp(self):
        self.device = {
            "target": "192.0.2.10",
            "device": {"Manufacturer": "TestCam", "Model": "Model <A>", "FirmwareVersion": "1.2"},
            "streams": [{"name": "mainStream", "api": "media1", "video": {"codec": "H264", "width": 1920, "height": 1080},
                         "rtsp_uri": "rtsp://192.0.2.10:554/user=admin_password=topsecret_channel=0&stream=0"}],
        }
        self.report = {
            "version": "1.11.0", "generated_at": "2026-12-10T12:00:00Z",
            "summary": {"PASS": 1, "PARTIAL": 1},
            "evidence_levels": {"ACCESSIBLE": 1, "INCONCLUSIVE": 1},
            "tests": [{"family": "video", "name": "DESCRIBE <script>", "status": "PASS", "status_label": "VALIDÉ",
                       "level": "ACCESSIBLE", "level_label": "ACCESSIBLE", "detail": "SDP reçu",
                       "evidence": [{"uri": "rtsp://cam/user=admin_password=secret"}]}],
            "limitations": ["Décodage RTP prolongé non effectué."],
        }

    def test_html_is_standalone_and_escaped(self):
        html = render_html_report(self.device, self.report)
        self.assertIn("<!doctype html>", html.lower())
        self.assertIn("Model &lt;A&gt;", html)
        self.assertNotIn("<script>", html)
        self.assertNotIn("topsecret", html)
        self.assertNotIn("password=secret", html)
        self.assertIn("Niveaux de preuve", html)

    def test_html_ends_with_capability_summary_and_actionable_advice(self):
        report = dict(self.report)
        report["tests"] = [
            {"family": "video", "name": "Flux RTSP principal", "status": "PASS", "status_label": "Réussi",
             "level": "ACCESSIBLE", "detail": "DESCRIBE accepté"},
            {"family": "network", "name": "Adresses IPv4 dupliquées", "status": "PARTIAL", "status_label": "Partiel",
             "level": "INCONCLUSIVE", "detail": "Plusieurs interfaces ONVIF déclarent la même adresse IPv4."},
        ]
        html = render_html_report(self.device, report)
        self.assertIn("Synthèse des capacités", html)
        self.assertIn("Vidéo / flux RTSP", html)
        self.assertIn("Réseau", html)
        self.assertIn("Conseils d'utilisation et pistes de correction", html)
        self.assertIn("DHCP", html)
        self.assertIn("Aucune modification n'est appliquée automatiquement", html)
        self.assertLess(html.index("Synthèse des capacités"), html.index("Conseils d'utilisation et pistes de correction"))

    def test_announced_capability_is_not_presented_as_validated(self):
        report = {"tests": [{"family": "audio", "name": "Audio déclaré", "status": "ANNOUNCED",
                             "status_label": "Annoncé", "level": "DECLARED", "detail": "Source audio annoncée"}]}
        html = render_html_report({}, report)
        self.assertIn("Déclaré", html)
        self.assertIn("capacité déclarée", html)
        self.assertNotIn("Audio : Validé", html)

    def test_html_file_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.html")
            size = write_html_report(path, self.device, self.report)
            self.assertGreater(size, 100)
            self.assertTrue(os.path.isfile(path))
            with open(path, encoding="utf-8") as f:
                self.assertIn("Rapport de tests ONVIF", f.read())

    def test_cli_writes_html_report(self):
        fake_device = {"target": "192.0.2.20", "device": {"Model": "Demo"}, "streams": [], "errors": []}
        fake_report = {"version": "1.11.0", "target": "192.0.2.20", "generated_at": "2026-12-10T12:00:00Z",
                       "summary": {"PASS": 1}, "tests": [{"family": "video", "name": "probe", "status": "PASS",
                       "status_label": "VALIDÉ", "level": "ACCESSIBLE", "level_label": "ACCESSIBLE", "detail": "OK"}],
                       "limitations": []}
        with tempfile.TemporaryDirectory() as tmp:
            html_path = os.path.join(tmp, "report.html")
            json_path = os.path.join(tmp, "report.json")
            argv = ["onvif_streams", "192.0.2.20", "--test-all", "--html-report", html_path,
                    "--format", "json", "-o", json_path]
            with mock.patch.object(sys, "argv", argv), \
                 mock.patch.object(cli, "collect", return_value=fake_device), \
                 mock.patch.object(cli, "run_capability_tests", return_value=fake_report), \
                 contextlib.redirect_stderr(io.StringIO()):
                result = cli.main()
            self.assertEqual(result, 0)
            self.assertTrue(os.path.isfile(html_path))
            self.assertTrue(os.path.isfile(json_path))

    def test_cli_stops_on_http_404(self):
        with tempfile.TemporaryDirectory() as tmp:
            html_path = os.path.join(tmp, "should-not-exist.html")
            argv = ["onvif_streams", "192.0.2.20", "--test-all", "--html-report", html_path]
            stderr = io.StringIO()
            with mock.patch.object(sys, "argv", argv), \
                 mock.patch.object(cli, "collect", side_effect=OnvifHttpNotFoundError("http://camera:80/onvif/device_service")), \
                 contextlib.redirect_stderr(stderr):
                result = cli.main()
            self.assertEqual(result, 2)
            self.assertFalse(os.path.exists(html_path))
            self.assertIn("HTTP 404", stderr.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
