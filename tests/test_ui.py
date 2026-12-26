import os
import time
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication
from sogen_dbg.ui import ADDRESS_COLUMN, BP_COLUMN, MainWindow, STYLE
from test_rsp import FakeRsp
from test_modules import FakeModulesRsp, DLL_BASE


class UiTests(unittest.TestCase):
    def test_toolbar_and_view_navigation(self):
        app = QApplication.instance() or QApplication([])
        app.setStyle("Fusion")
        app.setStyleSheet(STYLE)
        window = MainWindow()
        window.show()
        try:
            self.assertEqual(
                [a.text().replace("&", "") for a in window.menuBar().actions()],
                ["File", "View", "Debug", "Options", "Help"],
            )
            self.assertEqual(window.toolbar.toolButtonStyle(),
                             Qt.ToolButtonStyle.ToolButtonIconOnly)
            expected = ["launch", "attach", "disconnect", "run", "pause",
                        "step", "over", "bp", "ip", "goto", "dump"]
            self.assertEqual([a for a in window.toolbar.actions() if not a.isSeparator()],
                             [window.actions[key] for key in expected])
            for key in expected:
                action = window.actions[key]
                self.assertFalse(action.icon().isNull(), key)
                self.assertIn(action.shortcut().toString(), action.toolTip())
            self.assertEqual([window.tabs.tabText(i) for i in range(window.tabs.count())],
                             ["CPU", "Log", "Breakpoints", "Modules"])
            self.assertTrue(all(not window.tabs.tabIcon(i).isNull()
                                for i in range(window.tabs.count())))
            window.view_actions[2].trigger()
            self.assertEqual(window.tabs.currentIndex(), 2)
            window.tabs.setCurrentIndex(1)
            self.assertTrue(window.view_actions[1].isChecked())
            self.assertFalse(window.view_actions[2].isChecked())
            window.toolbar_labels.trigger()
            self.assertEqual(window.toolbar.toolButtonStyle(),
                             Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
            window.toolbar_labels.trigger()
            self.assertEqual(window.toolbar.toolButtonStyle(),
                             Qt.ToolButtonStyle.ToolButtonIconOnly)
        finally:
            window.close()
            app.processEvents()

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
            # The new toolbar button must invoke the existing step-over action.
            QTest.mouseClick(window.toolbar.widgetForAction(window.actions["over"]),
                             Qt.MouseButton.LeftButton)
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

    def test_module_api_workspace(self):
        app = QApplication.instance() or QApplication([])
        app.setStyle("Fusion")
        app.setStyleSheet(STYLE)
        server = FakeModulesRsp()
        window = MainWindow()
        window.show()

        def wait():
            deadline = time.monotonic() + 10
            while window.busy and time.monotonic() < deadline:
                app.processEvents()
                time.sleep(0.01)
            self.assertFalse(window.busy)

        def select_module(row):
            item = window.module_table.item(row, 0)
            QTest.mouseClick(window.module_table.viewport(), Qt.MouseButton.LeftButton,
                             pos=window.module_table.visualItemRect(item).center())
            wait()

        try:
            window.connect_port(server.port)
            wait()
            window.view_actions[window.modules_tab_index].trigger()
            app.processEvents()
            self.assertEqual(window.module_table.rowCount(), 3)
            select_module(0)
            self.assertEqual(window.api_tabs.currentIndex(), 1)
            self.assertEqual(window.imports_table.rowCount(), 2)
            self.assertEqual(window.imports_table.item(0, 1).text(), "ExampleApi")
            select_module(1)
            self.assertEqual(window.api_tabs.currentIndex(), 0)
            self.assertEqual(window.exports_table.rowCount(), 5)
            window.api_filter.setText("ExampleApi")
            self.assertEqual(window.exports_table.rowCount(), 1)
            window.api_filter.clear()
            if screenshot := os.getenv("SOGEN_DBG_MODULE_SCREENSHOT"):
                self.assertTrue(window.grab().save(screenshot))
            window.api_filter.setText("ExampleApi")
            item = window.exports_table.item(0, 0)
            # A real double-click is the navigation action.
            pos = window.exports_table.visualItemRect(item).center()
            QTest.mouseClick(window.exports_table.viewport(), Qt.MouseButton.LeftButton, pos=pos)
            QTest.mouseDClick(window.exports_table.viewport(), Qt.MouseButton.LeftButton, pos=pos)
            wait()
            self.assertEqual(window.tabs.currentIndex(), 0)
            self.assertEqual(window.code_address, DLL_BASE + 0x2000)
            window.disconnect()
            wait()
            self.assertEqual(window.module_table.rowCount(), 0)
            self.assertEqual(window.exports_table.rowCount(), 0)
        finally:
            if window.session.client:
                window.session.disconnect()
            window.connected = False
            window.close()
            app.processEvents()
            server.close()
