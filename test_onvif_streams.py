#!/usr/bin/env python3
"""Tests unitaires de l'architecture modulaire onvif_streams 1.12.0."""
import argparse
import contextlib
import hashlib
import io
import os
import re
import socket
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from unittest import mock

from onvif_streams import __version__
from onvif_streams.common import Client, OnvifHttpNotFoundError, port_number
from onvif_streams.reports import render_html_report, write_html_report
from onvif_streams import capabilities, cli, common, discovery, events, management, rendering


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
        self.assertEqual(__version__, "1.12.0")

    def test_port_validation(self):
        self.assertEqual(port_number("8899"), 8899)
        with self.assertRaises(argparse.ArgumentTypeError):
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
            "version": "1.12.0", "generated_at": "2026-12-10T12:00:00Z",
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
        fake_report = {"version": "1.12.0", "target": "192.0.2.20", "generated_at": "2026-12-10T12:00:00Z",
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


class RegressionTests(unittest.TestCase):
    """Défauts corrigés en 1.11.1 : ces tests échouent (sauf un) avec la 1.11.0."""

    def test_modules_have_no_wildcard_import(self):
        pkg = os.path.join(os.path.dirname(os.path.abspath(__file__)), "onvif_streams")
        for name in os.listdir(pkg):
            if name.endswith(".py"):
                with open(os.path.join(pkg, name), encoding="utf-8") as handle:
                    self.assertNotIn("import *", handle.read(), name)

    def test_digest_rtsp_uses_absolute_request_uri(self):
        """RFC 2617 §3.2.2 : « uri » du Digest est le Request-URI, soit l'URL RTSP absolue."""
        seen = {}
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def serve():
            for _ in range(2):
                conn, _ = srv.accept()
                with conn:
                    req = conn.recv(4096).decode("latin-1")
                    method, uri = req.split("\r\n")[0].split()[:2]
                    match = re.search(r'Authorization: Digest (.*)', req)
                    if not match:
                        conn.sendall(b'RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n'
                                     b'WWW-Authenticate: Digest realm="r", nonce="n1", qop="auth"\r\n\r\n')
                        continue
                    p = dict(re.findall(r'(\w+)="?([^",]+)"?', match.group(1)))
                    seen["uri"] = p["uri"]
                    ha1 = hashlib.md5(b"admin:r:pw").hexdigest()
                    ha2 = hashlib.md5(f"{method}:{uri}".encode()).hexdigest()
                    exp = hashlib.md5(f"{ha1}:n1:{p['nc']}:{p['cnonce']}:auth:{ha2}".encode()).hexdigest()
                    ok = p["response"] == exp
                    conn.sendall(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n" if ok else
                                 b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n\r\n")

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            result = capabilities._rtsp_request(f"rtsp://127.0.0.1:{port}/live/s1?x=1", "OPTIONS",
                                                timeout=3, credentials=("admin", "pw"))
        finally:
            thread.join(3)
            srv.close()
        self.assertEqual(result.get("status"), 200)
        self.assertEqual(seen["uri"], f"rtsp://127.0.0.1:{port}/live/s1?x=1")

    def test_audio_probe_uses_unmasked_uri_once_per_distinct_uri(self):
        raw = "rtsp://192.0.2.10:554/user=admin_password=pw_channel=0"
        rep = {"target": "192.0.2.10", "services": {}, "streams": [
            {"api": "media1", "name": "a", "token": "1", "rtsp_uri": raw.replace("=pw", "=***"), "rtsp_uri_raw": raw},
            {"api": "media2", "name": "a", "token": "1", "rtsp_uri": raw.replace("=pw", "=***"), "rtsp_uri_raw": raw},
        ]}
        calls = []

        def fake_request(uri, method, headers=None, timeout=4.0, credentials=None):
            calls.append(uri)
            return {"status": 404}

        with mock.patch.object(capabilities, "_rtsp_request", side_effect=fake_request), \
             contextlib.redirect_stderr(io.StringIO()):
            capabilities.test_audio(Client(None, None), rep)
        self.assertEqual(set(calls), {raw})
        self.assertEqual(len(calls), 2)  # DESCRIBE + DESCRIBE backchannel, une seule fois pour les deux profils

    def test_scan_json_never_contains_raw_rtsp_uri(self):
        res = {"scan": {}, "devices": [{"ip": "192.0.2.5", "details": {"raw": {"x": 1}, "streams": [
            {"rtsp_uri": "rtsp://h/user=a_password=***", "rtsp_uri_raw": "rtsp://h/user=a_password=SECRET"}]}}]}
        out = rendering.scan_json(res)
        self.assertNotIn("SECRET", out)
        self.assertNotIn("rtsp_uri_raw", out)

    def test_scan_survives_http_404_during_collection(self):
        dev = {"ip": "192.0.2.5", "onvif": {"url": "http://192.0.2.5/onvif/device_service", "kind": "confirmed",
                                              "port": 80, "scheme": "http"}}
        args = argparse.Namespace(timeout=1.0, debug=False, force_host=False, options=False)
        with mock.patch.object(discovery, "check_access", return_value=("ok", "")), \
             mock.patch.object(discovery, "collect", side_effect=OnvifHttpNotFoundError("http://x", "GetProfiles")):
            discovery.device_details(dev, args, "admin", "pw")
        self.assertEqual(dev["detail_status"], "collect_error")
        self.assertIn("404", dev["detail_message"])

    def test_scan_strips_raw_uri_after_collection(self):
        dev = {"ip": "192.0.2.5", "onvif": {"url": "http://192.0.2.5/onvif/device_service", "kind": "confirmed",
                                              "port": 80, "scheme": "http"}}
        args = argparse.Namespace(timeout=1.0, debug=False, force_host=False, options=False)
        rep = {"errors": [], "notes": [], "streams": [{"rtsp_uri_raw": "rtsp://h/p=SECRET"}]}
        with mock.patch.object(discovery, "check_access", return_value=("ok", "")), \
             mock.patch.object(discovery, "collect", return_value=rep):
            discovery.device_details(dev, args, "admin", "pw")
        self.assertNotIn("rtsp_uri_raw", dev["details"]["streams"][0])

    def test_auth_refusals_are_capped_then_client_stops(self):
        client = Client("admin", "bad")
        client.max_auth_failures = 3
        client._post = mock.Mock(return_value=(401, b""))
        with self.assertRaises(common.OnvifError):
            client.call("http://c/onvif/device_service", "tds", "GetServices")
        self.assertEqual(client._post.call_count, 3)
        with self.assertRaises(common.OnvifError) as ctx:
            client.call("http://c/onvif/device_service", "tds", "GetServices")
        self.assertIn("abandon", str(ctx.exception))
        self.assertEqual(client._post.call_count, 3)  # plus aucune requête envoyée

    def test_rights_refusal_after_login_is_not_counted_as_failed_login(self):
        client = Client("op", "pw")
        client.max_auth_failures = 3
        client.mode = "wsse"
        client._post = mock.Mock(return_value=(401, b""))
        for _ in range(5):
            with self.assertRaises(common.OnvifError):
                client.call("http://c/onvif/device_service", "tds", "GetUsers")
        self.assertEqual(client.auth_failures, 0)
        self.assertEqual(client._post.call_count, 5)

    def test_sync_time_rejects_incomplete_camera_date(self):
        client = Client(None, None)
        xml = (b'<?xml version="1.0"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
               b'xmlns:tds="http://www.onvif.org/ver10/device/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema">'
               b'<s:Body><tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime><tt:UTCDateTime><tt:Date>'
               b'<tt:Year>2026</tt:Year></tt:Date></tt:UTCDateTime></tds:SystemDateAndTime>'
               b'</tds:GetSystemDateAndTimeResponse></s:Body></s:Envelope>')
        client._post = mock.Mock(return_value=(200, xml))
        with self.assertRaises(common.OnvifError):
            client.sync_time("http://c/onvif/device_service")

    def test_set_ip_payload_follows_onvif_schema(self):
        sent = {}

        class FakeClient:
            def call(self, url, svc, op, inner=""):
                if op == "GetNetworkInterfaces":
                    return {"NetworkInterfaces": {"@token": "eth0", "Enabled": "true", "IPv4": {"Enabled": "true"}}}
                sent[op] = inner
                return {}

        management.configure_ipv4(FakeClient(), "http://c/onvif/device_service", "192.168.1.50/24", "192.168.1.1")
        inner = sent["SetNetworkInterfaces"]
        self.assertNotIn("<tt:Config>", inner)  # IPv4NetworkInterfaceSetConfiguration : Enabled, Manual*, DHCP
        self.assertLess(inner.index("<tt:Manual>"), inner.index("<tt:DHCP>false</tt:DHCP>"))
        self.assertIn("<tt:PrefixLength>24</tt:PrefixLength>", inner)
        ET.fromstring('<r xmlns:tds="a" xmlns:tt="b">' + inner + "</r>")  # XML bien formé
        self.assertIn("192.168.1.1", sent["SetNetworkDefaultGateway"])

    def _run_main(self, argv, **patches):
        stderr = io.StringIO()
        stack = contextlib.ExitStack()
        with stack:
            stack.enter_context(mock.patch.object(sys, "argv", ["onvif_streams"] + argv))
            for name, value in patches.items():
                stack.enter_context(mock.patch.object(cli, name, **value))
            stack.enter_context(contextlib.redirect_stderr(stderr))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            code = cli.main()
        return code, stderr.getvalue()

    def test_https_defaults_to_port_443(self):
        captured = {}

        def fake_collect(args, cl, host, device_url):
            captured["url"] = device_url
            return {"target": host, "streams": [], "errors": [], "notes": [], "device": {}, "services": {},
                    "auth_mode": None}

        self._run_main(["192.0.2.9", "--https", "--no-progress"], collect={"side_effect": fake_collect})
        self.assertEqual(captured["url"], "https://192.0.2.9:443/onvif/device_service")

    def test_http_404_in_normal_mode_is_a_message_not_a_traceback(self):
        code, err = self._run_main(["192.0.2.9", "--no-progress"],
                                   collect={"side_effect": OnvifHttpNotFoundError("http://c/x", "GetProfiles")})
        self.assertEqual(code, 2)
        self.assertIn("HTTP 404", err)
        self.assertNotIn("Traceback", err)

    def test_wrong_password_stops_before_collection(self):
        code, err = self._run_main(["192.0.2.9", "-u", "admin", "-P", "bad", "--no-progress"],
                                   check_access={"return_value": ("auth", "GetServices : authentification refusée")},
                                   collect={"side_effect": AssertionError("collect ne doit pas être appelé")})
        self.assertEqual(code, 2)
        self.assertIn("verrouiller", err)

    def test_factory_reset_without_tty_is_cancelled(self):
        # input() est une fonction native : on la remplace via builtins.
        stderr = io.StringIO()
        argv = ["onvif_streams", "192.0.2.9", "-u", "admin", "-P", "pw", "--factory-reset", "soft", "--no-progress"]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch("builtins.input", side_effect=EOFError), \
             mock.patch.object(cli, "check_access", return_value=("ok", "")), \
             mock.patch.object(cli, "factory_reset", side_effect=AssertionError("reset interdit")), \
             contextlib.redirect_stderr(stderr):
            self.assertEqual(cli.main(), 2)

    def test_scan_and_tests_are_incompatible(self):
        with mock.patch.object(sys, "argv", ["onvif_streams", "--scan", "--test-all"]), \
             contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            cli.main()


class EventSubscriptionTests(unittest.TestCase):
    """Abonnement aux événements de mouvement (PullPoint et push) ajouté en 1.12.0."""

    NOTE = {"Topic": {"@Dialect": "x", "#text": "tns1:RuleEngine/CellMotionDetector/Motion"},
            "Message": {"Message": {"@UtcTime": "2027-01-01T10:00:00Z", "@PropertyOperation": "Changed",
                                    "Source": {"SimpleItem": [{"@Name": "VideoSource", "@Value": "V0"},
                                                              {"@Name": "Rule", "@Value": "R"}]},
                                    "Data": {"SimpleItem": {"@Name": "IsMotion", "@Value": "true"}}}}}

    def test_parse_notification_and_motion_state(self):
        parsed = events.parse_notification(self.NOTE)
        self.assertEqual(parsed["topic"], "tns1:RuleEngine/CellMotionDetector/Motion")
        self.assertEqual(parsed["operation"], "Changed")
        self.assertEqual(parsed["source"], {"VideoSource": "V0", "Rule": "R"})
        self.assertIs(events.motion_state(parsed), True)
        idle = events.parse_notification({"Message": {"Message": {"Data": {"SimpleItem": {
            "@Name": "IsMotion", "@Value": "false"}}}}})
        self.assertIs(events.motion_state(idle), False)
        self.assertIsNone(events.motion_state({"data": {"IsTamper": "true"}}))

    def test_topics_are_found_even_when_leaves_only_have_attributes(self):
        """Sur une vraie caméra, le TopicSet ne contient que des éléments à attributs : 0 topic trouvé en 1.11.1."""
        topicset = {"TopicSet": {"RuleEngine": {
            "CellMotionDetector": {"Motion": {"@topic": "true", "MessageDescription": {
                "@IsProperty": "true", "Source": {"SimpleItemDescription": {"@Name": "VideoSource", "@Type": "t"}},
                "Data": {"SimpleItemDescription": {"@Name": "IsMotion", "@Type": "xs:boolean"}}}}},
            "TamperDetector": {"Tamper": {"@topic": "true", "MessageDescription": {"@IsProperty": "true"}}}}}}
        cl = mock.Mock()
        cl.call.return_value = topicset
        found, error = capabilities._collect_event_topics(cl, "http://c/onvif/event_service")
        self.assertIsNone(error)
        self.assertEqual(found, ["RuleEngine/CellMotionDetector/Motion", "RuleEngine/TamperDetector/Tamper"])
        self.assertEqual(events.motion_topics(found), ["RuleEngine/CellMotionDetector/Motion"])

    def test_clean_topics_drops_field_descriptions(self):
        paths = ["A/Motion", "A/Motion/MessageDescription/Source/SimpleItemDescription", ""]
        self.assertEqual(events.clean_topics(paths), ["A/Motion"])

    def test_pullpoint_filter_uses_namespaced_topic_expression(self):
        calls = []

        class Cam:
            timeout = 5

            def call(self, url, svc, op, inner=""):
                calls.append((svc, op, inner))
                if op == "CreatePullPointSubscription":
                    return {"SubscriptionReference": {"Address": "http://c/onvif/pp/1"}}
                if op == "PullMessages":
                    return {"NotificationMessage": self_note}
                return {}

        self_note = self.NOTE
        info = events.pullpoint_session(Cam(), "http://c/onvif/event_service",
                                        ["RuleEngine/CellMotionDetector/Motion"], 2)
        create = [c for c in calls if c[1] == "CreatePullPointSubscription"][0][2]
        self.assertIn("tns1:RuleEngine/CellMotionDetector/Motion", create)
        self.assertIn(events.TOPIC_DIALECT, create)
        ET.fromstring('<r xmlns:tev="a" xmlns:wsnt="b">' + create + "</r>")
        self.assertEqual([c[:2] for c in calls if c[0] == "wsnt"], [("wsnt", "Renew"), ("wsnt", "Unsubscribe")])
        self.assertTrue(info["motion_seen"])
        self.assertEqual(info["unsubscribe"], "ok")

    def test_pullpoint_retries_without_filter_when_camera_refuses_it(self):
        creations = []

        class Cam:
            timeout = 5

            def call(self, url, svc, op, inner=""):
                if op == "CreatePullPointSubscription":
                    creations.append(inner)
                    if "TopicExpression" in inner:
                        raise common.OnvifError("InvalidFilter")
                    return {"SubscriptionReference": {"Address": "http://c/pp"}}
                return {}

        info = events.pullpoint_session(Cam(), "http://c/ev", ["X/Motion"], 1)
        self.assertEqual(len(creations), 2)
        self.assertFalse(info["filtered"])
        self.assertIn("InvalidFilter", info["filter_fallback"])

    def test_pullpoint_always_unsubscribes_even_when_pull_fails(self):
        seen = []

        class Cam:
            timeout = 5

            def call(self, url, svc, op, inner=""):
                seen.append(op)
                if op == "CreatePullPointSubscription":
                    return {"SubscriptionReference": {"Address": "http://c/pp"}}
                if op == "PullMessages":
                    raise common.OnvifError("boom")
                return {}

        info = events.pullpoint_session(Cam(), "http://c/ev", [], 1)
        self.assertIn("Unsubscribe", seen)
        self.assertTrue(any("PullMessages" in e for e in info["errors"]))

    def test_official_soap_actions_for_subscription_manager(self):
        self.assertTrue(common.ACTIONS[("wsnt", "Unsubscribe")].endswith("SubscriptionManager/UnsubscribeRequest"))
        self.assertTrue(common.ACTIONS[("wsnt", "Renew")].endswith("SubscriptionManager/RenewRequest"))
        client = Client(None, None)
        client._post = mock.Mock(return_value=(200, b""))
        client._exchange("http://c/x", "wsnt", "Unsubscribe", "", "none")
        self.assertEqual(client._post.call_args[0][1], common.ACTIONS[("wsnt", "Unsubscribe")])

    def test_push_receiver_accepts_only_the_camera(self):
        import http.client
        body = (b'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>'
                b'<wsnt:Notify xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2" xmlns:tt="t"><wsnt:NotificationMessage>'
                b'<wsnt:Topic>tns1:M</wsnt:Topic><wsnt:Message><tt:Message PropertyOperation="Changed"><tt:Data>'
                b'<tt:SimpleItem Name="IsMotion" Value="true"/></tt:Data></tt:Message></wsnt:Message>'
                b'</wsnt:NotificationMessage></wsnt:Notify></s:Body></s:Envelope>')
        receiver = events.PushReceiver("127.0.0.1", 0, "127.0.0.1")
        receiver.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", receiver.port, timeout=3)
            conn.request("POST", "/onvif-events", body=body)
            self.assertEqual(conn.getresponse().status, 200)
            conn.request("POST", "/onvif-events", body=b"<pas du xml")
            self.assertEqual(conn.getresponse().status, 400)
            receiver.camera_ip = "127.0.0.9"  # désormais, ce client n'est plus « la caméra »
            conn = http.client.HTTPConnection("127.0.0.1", receiver.port, timeout=3)
            conn.request("POST", "/onvif-events", body=body)
            self.assertEqual(conn.getresponse().status, 403)
        finally:
            receiver.stop()
        self.assertEqual(len(receiver.messages), 1)
        self.assertIs(events.motion_state(receiver.messages[0]), True)
        self.assertEqual(receiver.rejected, 1)

    def test_push_without_callback_gives_actionable_failure(self):
        info = {"mode": "push", "created": True, "messages": [], "message_count": 0, "motion_seen": False,
                "states_seen": False, "errors": [], "unsubscribe": "ok", "filtered": True, "rejected": 0,
                "callback_url": "http://192.0.2.1:5000/onvif-events", "subscription_url": "http://c/sub"}
        results = capabilities._motion_results(info, ["A/Motion"], 20, "Push")
        failed = [r for r in results if r["status"] == "FAIL"]
        self.assertEqual(len(failed), 1)
        self.assertIn("pare-feu", failed[0]["detail"])
        self.assertIn("--callback-host", failed[0]["detail"])

    def test_guide_names_the_urls(self):
        pull = {"event_url": "http://c:8899/onvif/event_service", "subscription_url": "http://c:8899/onvif/pp/1"}
        push = {"event_url": pull["event_url"], "callback_url": "http://192.168.0.10:5000/onvif-events"}
        text = "\n".join(events.build_guide(pull, push, ["RuleEngine/CellMotionDetector/Motion"]))
        for expected in (pull["event_url"], pull["subscription_url"], push["callback_url"],
                         "tns1:RuleEngine/CellMotionDetector/Motion", "CreatePullPointSubscription", "Renew"):
            self.assertIn(expected, text)

    def test_cli_rejects_subscription_tests_with_scan(self):
        with mock.patch.object(sys, "argv", ["onvif_streams", "--scan", "--test-push"]), \
             contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            cli.main()


if __name__ == "__main__":
    unittest.main(verbosity=2)
