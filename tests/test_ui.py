import os
import time
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import Qt
from PySide6.QtGui import QContextMenuEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QMenu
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
                        "step", "over", "out", "bp", "ip", "goto", "dump"]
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
            self.assertTrue(window.actions["out"].isEnabled())
            self.assertEqual(window.actions["out"].shortcut().toString(), "Ctrl+F9")
            server.hold_continue = True
            window.actions["run"].trigger()
            self.assertTrue(window.actions["pause"].isEnabled())
            # Click Pause immediately: the target may not have resumed yet.
            window.actions["pause"].trigger()
            wait()
            self.assertEqual(window.state_label.text(), "Paused")
            self.assertFalse(window.actions["pause"].isEnabled())
            self.assertTrue(window.actions["out"].isEnabled())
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

    def test_x86_cpu_workspace(self):
        from test_x86 import FakeX86
        app = QApplication.instance() or QApplication([])
        server = FakeX86()
        window = MainWindow()
        window.show()
        try:
            window.connect_port(server.port)
            deadline = time.monotonic() + 5
            while window.busy and time.monotonic() < deadline:
                app.processEvents()
                time.sleep(0.01)
            self.assertFalse(window.busy)
            self.assertTrue(window.connected)
            self.assertEqual(window.disasm.item(0, ADDRESS_COLUMN).text(), "00001000")
            names = {window.regs.item(row, 0).text() for row in range(window.regs.rowCount())}
            self.assertIn("EIP", names)
            self.assertNotIn("RIP", names)
            self.assertEqual(window.stack.item(0, 0).text(), "00002000")
            self.assertEqual(window.stack.item(1, 0).text(), "00002004")
            self.assertEqual(window.stack.item(0, 1).text(), "00000000")
        finally:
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

        def api_menu(widget, row, column=0):
            item = widget.item(row, column)
            pos = widget.visualItemRect(item).center()
            # Send the actual Qt viewport context-menu event from a right-click.
            event = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, pos,
                                      widget.viewport().mapToGlobal(pos))
            QApplication.sendEvent(widget.viewport(), event)
            app.processEvents()
            menu = app.activePopupWidget()
            self.assertIsInstance(menu, QMenu)
            self.assertEqual(widget.currentRow(), row)
            return menu

        def choose(menu, label):
            action = next(a for a in menu.actions() if a.text() == label)
            self.assertTrue(action.isEnabled())
            QTest.mouseClick(menu, Qt.MouseButton.LeftButton,
                             pos=menu.actionGeometry(action).center())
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
            # Set an execution BP on the resolved import, not its IAT address.
            target = DLL_BASE + 0x2000
            choose(api_menu(window.imports_table, 0, 1), "Set breakpoint")
            self.assertEqual(server.breakpoints, {target})
            self.assertEqual(window.bps.item(0, 0).text(), f"{target:016X}")
            self.assertFalse(window.imports_table.item(0, 1).icon().isNull())
            select_module(1)
            self.assertEqual(window.api_tabs.currentIndex(), 0)
            self.assertEqual(window.exports_table.rowCount(), 5)
            alias = next(i for i in range(window.exports_table.rowCount())
                         if window.exports_table.item(i, 0).text() == "AliasApi")
            self.assertFalse(window.exports_table.item(alias, 0).icon().isNull())
            # Two exports of one address share the same BP.
            forwarded = next(i for i in range(window.exports_table.rowCount())
                             if window.exports_table.item(i, 0).text() == "ForwardedApi")
            menu = api_menu(window.exports_table, forwarded)
            self.assertFalse(menu.actions()[0].isEnabled())
            menu.close()
            app.processEvents()
            window.api_filter.setText("ExampleApi")
            self.assertEqual(window.exports_table.rowCount(), 1)
            choose(api_menu(window.exports_table, 0, 2), "Remove breakpoint")
            self.assertEqual(server.breakpoints, set())
            self.assertEqual(window.bps.rowCount(), 0)
            self.assertTrue(window.exports_table.item(0, 0).icon().isNull())
            window.api_filter.clear()
            if screenshot := os.getenv("SOGEN_DBG_MODULE_SCREENSHOT"):
                self.assertTrue(window.grab().save(screenshot))
            # Set from the exports menu too, and retain the red marker on alias rows.
            row = next(i for i in range(window.exports_table.rowCount())
                       if window.exports_table.item(i, 0).text() == "ExampleApi")
            menu = api_menu(window.exports_table, row)
            if screenshot := os.getenv("SOGEN_DBG_API_MENU_SCREENSHOT"):
                self.assertTrue(menu.grab().save(screenshot))
            choose(menu, "Set breakpoint")
            self.assertEqual(server.breakpoints, {target})
            self.assertFalse(window.exports_table.item(alias, 0).icon().isNull())
            window.api_filter.setText("ExampleApi")
            item = window.exports_table.item(0, 0)
            # A real double-click is the navigation action.
            pos = window.exports_table.visualItemRect(item).center()
            QTest.mouseClick(window.exports_table.viewport(), Qt.MouseButton.LeftButton, pos=pos)
            QTest.mouseDClick(window.exports_table.viewport(), Qt.MouseButton.LeftButton, pos=pos)
            wait()
            self.assertEqual(window.tabs.currentIndex(), 0)
            self.assertEqual(window.code_address, DLL_BASE + 0x2000)
            self.assertTrue(window.disasm.item(0, BP_COLUMN).data(Qt.ItemDataRole.UserRole))
            window.actions["bp"].trigger()
            wait()
            self.assertEqual(server.breakpoints, set())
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
