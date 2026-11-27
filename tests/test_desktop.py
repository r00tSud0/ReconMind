"""Desktop launcher tests: which window opens, and the first page. No real windows."""
import unittest
from unittest import mock

from reconmind import desktop

URL = "http://127.0.0.1:8000/#/new"


class WindowTests(unittest.TestCase):
    """ReconMind is a desktop application: a native window or a clear error, never a browser."""

    def test_native_window_when_available(self):
        webview = mock.Mock()
        wait = desktop.open_window(URL, webview_module=webview, native=True)
        self.assertEqual(webview.create_window.call_args[0][:2], ("ReconMind", URL))
        wait()
        webview.start.assert_called_once()

    def test_no_native_window_raises_instead_of_a_browser(self):
        with self.assertRaises(desktop.WindowUnavailable) as caught:
            desktop.open_window(URL, webview_module=mock.Mock(), native=False)
        self.assertIn("./install.sh", str(caught.exception))

    def test_failure_at_start_raises_instead_of_a_browser(self):
        webview = mock.Mock()
        webview.start.side_effect = RuntimeError("no GTK")
        wait = desktop.open_window(URL, webview_module=webview, native=True)
        with self.assertRaises(desktop.WindowUnavailable):
            wait()

    def test_failure_at_create_raises(self):
        webview = mock.Mock()
        webview.create_window.side_effect = RuntimeError("no backend")
        with self.assertRaises(desktop.WindowUnavailable):
            desktop.open_window(URL, webview_module=webview, native=True)

    def test_no_browser_code_at_all(self):
        with open(desktop.__file__, encoding="utf-8") as f:
            source = f.read()
        for word in ("webbrowser", "--app=", "chromium", "google-chrome"):
            self.assertNotIn(word, source)

    def test_no_display_means_no_native_window(self):
        self.assertFalse(desktop.native_window_available(env={}))

    def test_main_exits_with_a_clear_message_when_no_window(self):
        shown = []
        with mock.patch.object(desktop, "native_window_available", return_value=False), \
                mock.patch.object(desktop, "show_error", side_effect=shown.append), \
                mock.patch.object(desktop.os, "chdir"):
            self.assertEqual(desktop.main([]), 1)
        self.assertEqual(shown, [desktop.NO_WINDOW])

    def test_error_also_goes_to_a_desktop_notification(self):
        calls = []
        desktop.show_error("msg", which=lambda name: "/usr/bin/notify-send",
                           popen=lambda argv, **kw: calls.append(argv))
        self.assertEqual(calls[0][0], "notify-send")
        self.assertIn("msg", calls[0])

    def test_web_entry_opens_the_desktop_app(self):
        from reconmind.web import __main__ as web_main
        with mock.patch.object(desktop, "main", return_value=0) as m:
            self.assertEqual(web_main.main(["x"]), 0)
        m.assert_called_once()


class PageTests(unittest.TestCase):
    def test_setup_first_when_something_is_missing(self):
        missing = {"tools": [{"status": "ready"}, {"status": "missing"}],
                   "mapper": {"files_present": True}}
        ready = {"tools": [{"status": "ready"}], "mapper": {"files_present": True}}
        no_model = {"tools": [{"status": "ready"}], "mapper": {"files_present": False}}
        for data, page in ((missing, "#/setup"), (ready, "#/new"), (no_model, "#/setup")):
            with mock.patch.object(desktop, "_get", return_value=data):
                self.assertEqual(desktop.first_page(8000), page)
        with mock.patch.object(desktop, "_get", side_effect=OSError):
            self.assertEqual(desktop.first_page(8000), "#/new")

    def test_reuses_a_running_reconmind_only(self):
        answers = {8000: {"something": "else"}, 8001: {"presets": [], "allowlist": []}}

        def fake(port, path, timeout=1.5):
            if port not in answers:
                raise OSError("closed")
            return answers[port]
        with mock.patch.object(desktop, "_get", side_effect=fake):
            self.assertEqual(desktop.running_reconmind(range(8000, 8003)), 8001)
            self.assertIsNone(desktop.running_reconmind(range(8000, 8001)))


if __name__ == "__main__":
    unittest.main()
