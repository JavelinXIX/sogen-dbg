import os
import time
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication
from sogen_dbg.ui import MainWindow, STYLE
from test_rsp import FakeRsp


class UiTests(unittest.TestCase):
    def test_cpu_workspace(self):
        app = QApplication.instance() or QApplication([])
        app.setStyle("Fusion")
        app.setStyleSheet(STYLE)
        server = FakeRsp()
        window = MainWindow()
        window.show()

        def wait():
            deadline = time.monotonic() + 5
            while window.busy and time.monotonic() < deadline:
                app.processEvents()
                time.sleep(0.01)
            self.assertFalse(window.busy)

        try:
            self.assertFalse(window.actions["step"].isEnabled())
            window.connect_port(server.port)
            wait()
            self.assertTrue(window.connected)
            self.assertTrue(window.actions["step"].isEnabled())
            self.assertEqual(window.disasm.item(0, 0).text(), "0000000000001000")
            self.assertGreater(window.regs.rowCount(), 16)
            window.actions["over"].trigger()
            wait()
            self.assertEqual(window.snapshot["registers"]["rip"], 0x1005)
            # Optional visual artifact for local review only.
            if screenshot := os.getenv("SOGEN_DBG_SCREENSHOT"):
                window.grab().save(screenshot)
            window.disconnect()
            wait()
            self.assertFalse(window.connected)
            self.assertEqual(window.disasm.rowCount(), 0)
        finally:
            if window.session.client:
                window.session.disconnect()
            window.connected = False
            window.close()
            app.processEvents()
            server.close()
