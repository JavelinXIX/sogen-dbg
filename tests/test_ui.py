import os
import time
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication
from sogen_dbg.ui import ADDRESS_COLUMN, BP_COLUMN, MainWindow, STYLE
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
            self.assertEqual(window.disasm.item(0, ADDRESS_COLUMN).text(), "0000000000001000")
            self.assertGreater(window.regs.rowCount(), 16)
            # Click a non-RIP row in the marker gutter, then toggle it off.
            marker = window.disasm.item(1, BP_COLUMN)
            address = window.disasm.item(1, ADDRESS_COLUMN).data(Qt.ItemDataRole.UserRole)
            self.assertFalse(marker.data(Qt.ItemDataRole.UserRole))

            def click(item):
                QTest.mouseClick(window.disasm.viewport(), Qt.MouseButton.LeftButton,
                                 pos=window.disasm.visualItemRect(item).center())
                wait()

            click(marker)
            self.assertTrue(marker.data(Qt.ItemDataRole.UserRole))
            self.assertEqual(server.breakpoints, {address})
            self.assertEqual(window.bps.rowCount(), 1)
            self.assertEqual(window.disasm.currentRow(), 1)
            click(marker)
            self.assertFalse(marker.data(Qt.ItemDataRole.UserRole))
            self.assertEqual(server.breakpoints, set())
            self.assertEqual(window.bps.rowCount(), 0)
            # Clicking the address rather than the marker must not set a breakpoint.
            click(window.disasm.item(1, ADDRESS_COLUMN))
            self.assertEqual(server.breakpoints, set())
            # Existing F2 action still resolves the correct address.
            window.actions["bp"].trigger()
            wait()
            self.assertEqual(server.breakpoints, {address})
            self.assertTrue(marker.data(Qt.ItemDataRole.UserRole))
            window.actions["bp"].trigger()
            wait()
            self.assertEqual(server.breakpoints, set())
            window.actions["over"].trigger()
            wait()
            self.assertEqual(window.snapshot["registers"]["rip"], 0x1005)
            # Optional visual artifact for local review only.
            if screenshot := os.getenv("SOGEN_DBG_SCREENSHOT"):
                click(window.disasm.item(1, BP_COLUMN))
                self.assertTrue(window.grab().save(screenshot))
                click(window.disasm.item(1, BP_COLUMN))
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
