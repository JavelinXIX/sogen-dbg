"""Qt CPU workspace. All remote inspection and run operations use one worker."""
from __future__ import annotations

import argparse
from html import escape
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys

from PySide6.QtCore import QObject, QSize, Qt, Signal
from PySide6.QtGui import QAction, QActionGroup, QColor, QFont, QIcon, QKeySequence, QPainter, QPixmap
from PySide6.QtWidgets import (
    QApplication, QAbstractItemView, QDialog, QDialogButtonBox, QFileDialog,
    QFormLayout, QHeaderView, QInputDialog, QLabel, QLineEdit, QMainWindow,
    QMenu, QMessageBox, QPlainTextEdit, QPushButton, QSplitter, QTableWidget,
    QTableWidgetItem, QTabWidget, QToolBar, QVBoxLayout, QHBoxLayout, QWidget,
)
from . import __version__
from .icons import debugger_icon
from .rsp import RspError
from .session import DebugSession, address_value

STYLE = """
QWidget { background: #171c24; color: #d9e2ec; }
QMainWindow, QMenuBar, QToolBar { background: #202936; }
QMenuBar::item:selected, QMenu::item:selected { background: #365571; }
QToolBar { spacing: 2px; padding: 3px 5px; border-bottom: 1px solid #344253; }
QToolBar::separator { background: #415165; width: 1px; margin: 3px 4px; }
QToolButton { padding: 4px; border-radius: 3px; }
QToolButton:hover { background: #365571; }
QToolButton:disabled { color: #677482; }
QTableWidget, QPlainTextEdit { background: #131a23; border: 1px solid #344253; gridline-color: #222e3b; }
QTableWidget::item:selected { background: #395c80; color: white; }
QHeaderView::section { background: #253244; padding: 5px; border: 0; }
QTabBar::tab { padding: 5px 10px; background: #202936; color: #aab9c9; }
QTabBar::tab:selected { background: #2e4259; color: #e4efff; }
QLineEdit { background: #101721; border: 1px solid #40546a; padding: 5px; }
QPushButton { background: #2b4158; padding: 5px 12px; border: 1px solid #3c5774; }
QSplitter::handle { background: #303d4c; }
QStatusBar { background: #202936; }
"""


BP_COLUMN = 0
ADDRESS_COLUMN = 1


def breakpoint_icon(enabled: bool) -> QIcon:
    """Use an icon so selected rows do not lose the breakpoint color."""
    pixmap = QPixmap(16, 16)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#ff5968" if enabled else "#687789"))
    diameter = 11 if enabled else 5
    inset = (16 - diameter) // 2
    painter.drawEllipse(inset, inset, diameter, diameter)
    painter.end()
    icon = QIcon()
    for mode in (QIcon.Mode.Normal, QIcon.Mode.Selected, QIcon.Mode.Active):
        icon.addPixmap(pixmap, mode)
    return icon


class Events(QObject):
    result = Signal(object)
    error = Signal(str)
    console = Signal(str)


def table(headers):
    widget = QTableWidget(0, len(headers))
    widget.setHorizontalHeaderLabels(headers)
    widget.setFont(QFont("monospace", 10))
    widget.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    widget.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    widget.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    widget.verticalHeader().hide()
    widget.verticalHeader().setDefaultSectionSize(23)
    widget.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    widget.horizontalHeader().setStretchLastSection(True)
    widget.setShowGrid(False)
    return widget


def fill(widget, rows):
    widget.setRowCount(len(rows))
    for y, row in enumerate(rows):
        for x, value in enumerate(row):
            widget.setItem(y, x, QTableWidgetItem(str(value)))


def named(title, child):
    panel = QWidget()
    layout = QVBoxLayout(panel)
    layout.setContentsMargins(5, 3, 5, 5)
    layout.setSpacing(4)
    label = QLabel(title)
    label.setStyleSheet("font-weight: 600; color: #a5cbe9;")
    layout.addWidget(label)
    layout.addWidget(child, 1)
    return panel


class OpenDialog(QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Launch Sogen")
        self.resize(640, 200)
        form = QFormLayout(self)
        self.analyzer = QLineEdit("analyzer")
        self.root = QLineEdit()
        self.sample = QLineEdit()
        form.addRow("Analyzer", self.analyzer)
        for label, line, directory in (
            ("Disposable emulation root", self.root, True),
            ("EXE inside root/filesys/c", self.sample, False),
        ):
            row = QWidget()
            layout = QHBoxLayout(row)
            layout.setContentsMargins(0, 0, 0, 0)
            layout.addWidget(line)
            button = QPushButton("Browse…")

            def browse(_checked=False, field=line, is_dir=directory):
                path = (QFileDialog.getExistingDirectory(self, "Select emulation root")
                        if is_dir else QFileDialog.getOpenFileName(
                            self, "Select Windows executable", self.root.text(),
                            "Windows executables (*.exe);;All files (*)")[0])
                if path:
                    field.setText(path)

            button.clicked.connect(browse)
            layout.addWidget(button)
            form.addRow(label, row)
        warning = QLabel("Use a disposable, network-isolated analysis VM. "
                         "Sogen emulation is not a security boundary.")
        warning.setWordWrap(True)
        form.addRow(warning)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok |
                                   QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("sogen-dbg")
        self.resize(1280, 850)
        self.events = Events()
        self.events.result.connect(self.on_result)
        self.events.error.connect(self.on_error)
        self.events.console.connect(self.log)
        self.session = DebugSession(lambda data: self.events.console.emit(
            data.decode("utf-8", errors="replace")))
        self.pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sogen")
        self.busy = False
        self.running = False
        self.closing = False
        self.connected = False
        self.snapshot = None
        self.dump_address = None
        self.code_address = None

        self.disasm = table(["", "Address", "Bytes", "Instruction"])
        self.disasm.horizontalHeader().setSectionResizeMode(BP_COLUMN, QHeaderView.ResizeMode.Fixed)
        self.disasm.setColumnWidth(BP_COLUMN, 28)
        self.breakpoint_icons = {enabled: breakpoint_icon(enabled) for enabled in (False, True)}
        self.regs = table(["Register", "Value"])
        self.dump = table(["Address", "Hex", "ASCII"])
        self.stack = table(["Address", "Value"])
        self.bps = table(["Address", "Type"])
        self.logs = QPlainTextEdit()
        self.logs.setReadOnly(True)
        self.logs.setMaximumBlockCount(5000)
        self.logs.setFont(QFont("monospace", 10))

        top = QSplitter(Qt.Orientation.Horizontal)
        top.addWidget(named("Disassembly", self.disasm))
        top.addWidget(named("Registers", self.regs))
        top.setSizes([900, 330])
        bottom = QSplitter(Qt.Orientation.Horizontal)
        bottom.addWidget(named("Memory dump", self.dump))
        bottom.addWidget(named("Stack", self.stack))
        bottom.setSizes([850, 380])
        cpu = QSplitter(Qt.Orientation.Vertical)
        cpu.addWidget(top)
        cpu.addWidget(bottom)
        cpu.setSizes([500, 250])
        self.tabs = QTabWidget()
        self.tabs.setIconSize(QSize(16, 16))
        self.tabs.addTab(cpu, debugger_icon("cpu"), "CPU")
        self.tabs.addTab(self.logs, debugger_icon("log"), "Log")
        self.tabs.addTab(self.bps, debugger_icon("breakpoint"), "Breakpoints")
        self.module_revision = None
        self.module_data = []
        self.selected_module = None
        self.api_data = None
        self.module_table = table(["Module", "Image base", "Type"])
        self.module_table.setToolTip("Select a loaded image to inspect its APIs")
        self.module_status = QLabel("Connect to Sogen to list loaded modules.")
        self.module_status.setTextFormat(Qt.TextFormat.PlainText)
        self.module_status.setWordWrap(True)
        self.module_refresh = QPushButton("Refresh")
        self.module_refresh.setEnabled(False)
        self.module_refresh.clicked.connect(self.refresh_modules)
        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(5, 5, 5, 5)
        heading = QHBoxLayout()
        heading.addWidget(QLabel("Loaded images"), 1)
        heading.addWidget(self.module_refresh)
        left_layout.addLayout(heading)
        left_layout.addWidget(self.module_table, 1)
        left_layout.addWidget(self.module_status)

        self.exports_table = table(["API / symbol", "Ordinal", "Address", "Forwarded to"])
        self.imports_table = table(["DLL", "API / symbol", "IAT address", "IAT value"])
        self.api_tabs = QTabWidget()
        self.api_tabs.addTab(self.exports_table, "Exports")
        self.api_tabs.addTab(self.imports_table, "Imports")
        self.api_filter = QLineEdit()
        self.api_filter.setPlaceholderText("Filter APIs, DLLs or addresses…")
        self.api_filter.textChanged.connect(self.filter_apis)
        self.api_status = QLabel("Select a loaded image.")
        self.api_status.setTextFormat(Qt.TextFormat.PlainText)
        self.api_status.setWordWrap(True)
        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(5, 5, 5, 5)
        right_layout.addWidget(self.api_status)
        right_layout.addWidget(self.api_filter)
        right_layout.addWidget(self.api_tabs, 1)
        modules_page = QSplitter(Qt.Orientation.Horizontal)
        modules_page.addWidget(left)
        modules_page.addWidget(right)
        modules_page.setSizes([430, 850])
        self.modules_tab_index = self.tabs.addTab(
            modules_page, debugger_icon("modules"), "Modules"
        )
        self.module_table.cellClicked.connect(self.on_module_clicked)
        self.exports_table.cellDoubleClicked.connect(
            lambda row, _column: self.follow_api(self.exports_table, row))
        self.imports_table.cellDoubleClicked.connect(
            lambda row, _column: self.follow_api(self.imports_table, row))
        for api_table in (self.exports_table, self.imports_table):
            api_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            api_table.customContextMenuRequested.connect(
                lambda position, widget=api_table: self.api_context_menu(widget, position))

        central = QWidget()
        layout = QVBoxLayout(central)
        layout.setContentsMargins(5, 4, 5, 4)
        layout.addWidget(self.tabs, 1)
        cmd = QHBoxLayout()
        cmd.addWidget(QLabel("Command"))
        self.command = QLineEdit()
        self.command.setPlaceholderText("go 140001000 | dump 140003000 | bp 140001000 | step | over | out | run")
        self.command.returnPressed.connect(self.on_command)
        cmd.addWidget(self.command, 1)
        layout.addLayout(cmd)
        self.setCentralWidget(central)
        self.state_label = QLabel("Disconnected")
        self.statusBar().addPermanentWidget(self.state_label)
        self.statusBar().showMessage("Launch an EXE in an isolated Sogen root or connect to a local GDB stub.")

        self.actions = {}
        menu_file = self.menuBar().addMenu("&File")
        menu_view = self.menuBar().addMenu("&View")
        menu_debug = self.menuBar().addMenu("&Debug")
        menu_options = self.menuBar().addMenu("&Options")
        menu_help = self.menuBar().addMenu("&Help")
        self.toolbar = QToolBar("Debug", self)
        self.toolbar.setObjectName("debugToolbar")
        self.toolbar.setMovable(False)
        self.toolbar.setFloatable(False)
        self.toolbar.setIconSize(QSize(19, 19))
        self.toolbar.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonIconOnly)
        self.addToolBar(Qt.ToolBarArea.TopToolBarArea, self.toolbar)

        def action(key, label, slot, shortcut, menu, icon_name=None):
            a = QAction(label, self)
            if shortcut:
                a.setShortcut(QKeySequence(shortcut))
            tooltip = f"{label} ({a.shortcut().toString()})" if shortcut else label
            a.setToolTip(tooltip)
            a.setStatusTip(tooltip)
            a.triggered.connect(slot)
            if icon_name:
                a.setIcon(debugger_icon(icon_name))
            menu.addAction(a)
            self.actions[key] = a
            return a

        action("launch", "Open EXE…", self.open_exe, "Ctrl+O", menu_file, "open")
        action("attach", "Connect…", self.connect_dialog, "Ctrl+Shift+O", menu_file, "connect")
        action("disconnect", "Disconnect", self.disconnect, "Ctrl+F2", menu_file, "disconnect")

        # Menu entries and the tab bar navigate the same views.
        self.view_group = QActionGroup(self)
        self.view_group.setExclusive(True)
        self.view_actions = []
        for index in range(self.tabs.count()):
            a = QAction(self.tabs.tabIcon(index), self.tabs.tabText(index), self)
            a.setCheckable(True)
            a.setChecked(index == self.tabs.currentIndex())
            a.triggered.connect(lambda checked=False, i=index: self.tabs.setCurrentIndex(i))
            self.view_group.addAction(a)
            self.view_actions.append(a)
            menu_view.addAction(a)
        self.tabs.currentChanged.connect(lambda index: self.view_actions[index].setChecked(True))
        menu_view.addSeparator()
        action("goto", "Go to address…", self.goto_dialog, "Ctrl+G", menu_view, "goto")
        action("ip", "Follow IP", self.follow_rip, "Ctrl+Home", menu_view, "ip")
        action("dump", "Go to dump…", self.dump_dialog, "Ctrl+D", menu_view, "dump")

        action("run", "Run", lambda: self.execute("continue"), "F9", menu_debug, "run")
        action("pause", "Pause", self.pause, "F12", menu_debug, "pause")
        menu_debug.addSeparator()
        action("step", "Step into", lambda: self.execute("step"), "F7", menu_debug, "step")
        action("over", "Step over", lambda: self.execute("over"), "F8", menu_debug, "over")
        action("out", "Step out", lambda: self.execute("out"), "Ctrl+F9", menu_debug, "out")
        menu_debug.addSeparator()
        action("bp", "Toggle breakpoint", self.toggle_selected, "F2", menu_debug, "breakpoint")

        # Compact icon toolbar with groups; use the same QActions as the menus
        # so availability, shortcuts, and state cannot drift apart.
        for group in (
            ("launch", "attach", "disconnect"),
            ("run", "pause"),
            ("step", "over", "out"),
            ("bp",),
            ("ip", "goto", "dump"),
        ):
            if self.toolbar.actions():
                self.toolbar.addSeparator()
            for key in group:
                self.toolbar.addAction(self.actions[key])

        self.toolbar_labels = QAction("Show toolbar labels", self)
        self.toolbar_labels.setCheckable(True)
        self.toolbar_labels.toggled.connect(
            lambda shown: self.toolbar.setToolButtonStyle(
                Qt.ToolButtonStyle.ToolButtonTextBesideIcon if shown
                else Qt.ToolButtonStyle.ToolButtonIconOnly
            )
        )
        menu_options.addAction(self.toolbar_labels)
        about = QAction("About sogen-dbg", self)
        about.triggered.connect(lambda: QMessageBox.about(
            self, "About sogen-dbg",
            f"sogen-dbg {__version__}\nLinux debugger frontend for the Sogen GDB remote server."))
        menu_help.addAction(about)
        self.disasm.cellClicked.connect(self.on_disasm_click)
        self.disasm.doubleClicked.connect(
            lambda index: self.follow_selected_dump() if index.column() != BP_COLUMN else None
        )
        self.regs.doubleClicked.connect(lambda _: self.edit_register())
        self.dump.doubleClicked.connect(lambda _: self.edit_memory())
        self.bps.doubleClicked.connect(lambda _: self.remove_selected_bp())
        self.disasm.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.disasm.customContextMenuRequested.connect(self.disasm_menu)
        self.regs.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.regs.customContextMenuRequested.connect(self.register_menu)
        self.update_actions()

    def log(self, line: str):
        if not self.closing:
            self.logs.appendPlainText(line.rstrip())

    def update_actions(self):
        ready = self.connected and not self.busy and not self.session.exited
        for name in ("run", "step", "over", "out", "bp", "goto", "ip", "dump"):
            self.actions[name].setEnabled(ready)
        for name in ("launch", "attach"):
            self.actions[name].setEnabled(not self.connected and not self.busy)
        self.actions["disconnect"].setEnabled(self.connected and not self.busy)
        self.actions["pause"].setEnabled(self.running)
        self.command.setEnabled(ready)
        self.module_refresh.setEnabled(ready)
        self.module_table.setEnabled(ready)
        self.state_label.setText(
            "Running" if self.running else "Working…" if self.busy else
            "Exited" if self.connected and self.session.exited else
            "Paused" if self.connected else "Disconnected")

    def submit(self, operation, *, running=False):
        if self.busy or self.closing:
            return
        self.busy = True
        self.running = running
        self.update_actions()

        def work():
            try:
                result = operation()
                self.events.result.emit(result)
            except Exception as exc:
                self.events.error.emit(str(exc))

        self.pool.submit(work)

    def on_result(self, result):
        if self.closing:
            return
        self.busy = self.running = False
        self.connected = self.session.client is not None
        if result and "registers" in result:
            self.render(result)
            execution = self.session.last_execution
            if execution and execution["mode"] in ("over", "out") and not execution["completed"]:
                self.statusBar().showMessage("Stopped before step target (breakpoint, event or pause).")
        elif result and "module_state" in result:
            self.render_modules(result["module_state"])
        elif result and "module_apis" in result:
            if self.selected_module == result["module_apis"]["module"]:
                self.render_apis(result["module_apis"])
        elif result and "breakpoints" in result:
            # A breakpoint change only updates markers/list, preserving the CPU
            # selection and scroll position instead of jumping back to RIP.
            self.render_breakpoints(result["breakpoints"])
        elif not self.connected:
            self.snapshot = self.code_address = self.dump_address = None
            for widget in (self.disasm, self.regs, self.dump, self.stack, self.bps):
                widget.setRowCount(0)
            self.clear_modules("Connect to Sogen to list loaded modules.")
        elif self.session.exited:
            self.clear_modules("Target exited.")
            self.statusBar().showMessage(f"Target exited: {self.session.stop_reason}")
            self.log(f"Target exited: {self.session.stop_reason}")
        self.update_actions()

    def on_error(self, error):
        if self.closing:
            return
        self.busy = self.running = False
        self.connected = self.session.client is not None
        self.log("Error: " + error)
        self.statusBar().showMessage(error)
        self.update_actions()

    def refresh(self):
        if self.session.exited:
            return None
        return self.session.inspect(self.code_address, self.dump_address)

    def connect_port(self, port):
        def work():
            self.session.attach(port)
            return self.refresh()
        self.submit(work)

    def connect_dialog(self):
        port, ok = QInputDialog.getInt(self, "Connect to Sogen", "Local RSP port",
                                       28960, 1, 65535)
        if ok:
            self.connect_port(port)

    def open_exe(self):
        dialog = OpenDialog(self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        analyzer = dialog.analyzer.text().strip()
        root = Path(dialog.root.text().strip())
        sample = Path(dialog.sample.text().strip())
        if not (analyzer and dialog.root.text().strip() and dialog.sample.text().strip()):
            self.statusBar().showMessage("Select analyzer, emulation root and executable.")
            return

        def work():
            self.session.launch(analyzer, root, sample)
            return self.refresh()
        self.submit(work)

    def disconnect(self):
        self.submit(self.session.disconnect)

    def execute(self, mode):
        if not self.connected or self.busy or self.session.exited:
            return
        self.code_address = None
        try:
            self.session.begin_execution()
        except RspError as exc:
            self.statusBar().showMessage(str(exc))
            return

        def work():
            self.session.run(mode, prepared=True)
            return self.refresh()
        self.submit(work, running=True)

    def pause(self):
        try:
            if self.session.pause():
                self.statusBar().showMessage("Pause requested…")
        except OSError as exc:
            self.statusBar().showMessage(str(exc))

    def render(self, data):
        previous = self.snapshot["registers"] if self.snapshot else {}
        regs = data["registers"]
        self.snapshot = data
        arch = self.session.architecture
        ip = regs[arch.ip]
        fill(self.disasm, [
            ("", f"{i.address:0{self.session.architecture.hex_width}X}", i.raw.hex(" ").upper(), f"{i.mnemonic} {i.operands}".rstrip())
            for i in data["code"]
        ])
        for row, ins in enumerate(data["code"]):
            item = self.disasm.item(row, ADDRESS_COLUMN)
            item.setData(Qt.ItemDataRole.UserRole, ins.address)
            if ins.address == ip:
                for col in range(self.disasm.columnCount()):
                    self.disasm.item(row, col).setBackground(QColor("#315575"))
                self.disasm.selectRow(row)
        fill(self.regs, [(r.upper(), "—" if regs[r] is None else f"{regs[r]:0{self.session.architecture.hex_width}X}")
                         for r in arch.registers if r in regs])
        for row in range(self.regs.rowCount()):
            name = self.regs.item(row, 0).text().lower()
            if name in previous and previous[name] != regs[name]:
                self.regs.item(row, 1).setForeground(QColor("#ffcc77"))
        chunks = [data["dump"][i:i+16] for i in range(0, len(data["dump"]), 16)]
        fill(self.dump, [
            (f"{data['dump_address'] + i*16:0{self.session.architecture.hex_width}X}", raw.hex(" ").upper(),
             "".join(chr(x) if 32 <= x < 127 else "." for x in raw))
            for i, raw in enumerate(chunks)
        ])
        sp = regs.get(arch.sp) or 0
        width = arch.pointer_size
        stack = data["stack"]
        fill(self.stack, [(f"{sp+i:0{self.session.architecture.hex_width}X}", f"{int.from_bytes(stack[i:i+width], 'little'):0{self.session.architecture.hex_width}X}")
                          for i in range(0, len(stack)-width+1, width)])
        self.render_breakpoints(data["breakpoints"])
        self.render_modules(data["module_state"])
        self.statusBar().showMessage(f"Stopped {data['stop_reason']} · {arch.name} · {arch.ip.upper()} {ip:0{self.session.architecture.hex_width}X}")
        for error in data["errors"]:
            self.log(error)

    def clear_apis(self, message="Select a loaded image."):
        self.api_data = None
        self.api_status.setToolTip("")
        self.api_filter.clear()
        self.exports_table.setRowCount(0)
        self.imports_table.setRowCount(0)
        self.api_tabs.setTabText(0, "Exports")
        self.api_tabs.setTabText(1, "Imports")
        self.api_status.setText(message)

    def clear_modules(self, message):
        self.module_revision = None
        self.module_data = []
        self.selected_module = None
        self.module_table.setRowCount(0)
        self.module_status.setText(message)
        self.clear_apis()

    def render_modules(self, state):
        if self.module_revision == state["revision"]:
            return
        self.module_revision = state["revision"]
        self.module_data = state["items"]
        self.selected_module = None
        fill(self.module_table, [
            (m.name, f"{m.base:0{self.session.architecture.hex_width}X}", "EXE" if m.executable else
             "DLL" if m.name.lower().endswith(".dll") else "Image")
            for m in self.module_data
        ])
        for row, module in enumerate(self.module_data):
            self.module_table.item(row, 0).setToolTip(f"<qt>{escape(module.path)}</qt>")
        self.module_table.clearSelection()
        self.module_status.setText(state["message"])
        self.clear_apis()

    def refresh_modules(self):
        if self.connected and not self.busy and not self.session.exited:
            self.submit(lambda: {"module_state": self.session.modules(force=True)})

    def on_module_clicked(self, row, _column):
        if not self.connected or self.busy or self.session.exited:
            return
        if not 0 <= row < len(self.module_data):
            return
        module = self.module_data[row]
        self.selected_module = module
        self.clear_apis(f"Reading {module.name}…")
        # The report is generated from live guest memory, not the Linux host
        # filesystem or a static export database.
        def work():
            try:
                return {"module_apis": self.session.module_apis(module)}
            except Exception as exc:
                return {"module_apis": {"module": module, "exports": [], "imports": [],
                                        "errors": {"image": str(exc)}}}
        self.submit(work)

    def render_apis(self, data):
        self.api_data = data
        m = data["module"]
        errors = data["errors"]
        self.api_status.setText(
            f"{m.name}  ·  {m.base:0{self.session.architecture.hex_width}X}  ·  "
            f"{len(data['exports'])} exports  /  {len(data['imports'])} imports"
            + ("  |  " + "; ".join(f"{key}: {value}" for key, value in errors.items())
               if errors else "")
        )
        self.api_status.setToolTip(f"<qt>{escape(m.path)}</qt>")
        self.api_tabs.setTabText(0, f"Exports ({len(data['exports'])})")
        self.api_tabs.setTabText(1, f"Imports ({len(data['imports'])})")
        self.api_tabs.setCurrentIndex(1 if m.executable or
                                      (not data["exports"] and data["imports"]) else 0)
        self.filter_apis(self.api_filter.text())

    def filter_apis(self, text):
        if not self.api_data:
            return
        keyword = text.strip().casefold()
        exports = [
            ((e.name, e.ordinal, f"{e.address:0{self.session.architecture.hex_width}X}" if e.address is not None else "—",
              e.forwarder or ""), e.address)
            for e in self.api_data["exports"]
        ]
        imports = [
            ((i.dll, i.name, f"{i.iat_address:0{self.session.architecture.hex_width}X}", f"{i.iat_value:0{self.session.architecture.hex_width}X}"), i.target)
            for i in self.api_data["imports"]
        ]
        for widget, rows in ((self.exports_table, exports), (self.imports_table, imports)):
            visible = [(cells, target) for cells, target in rows
                       if not keyword or keyword in " ".join(map(str, cells)).casefold()]
            fill(widget, [cells for cells, _ in visible])
            for row, (_, target) in enumerate(visible):
                widget.item(row, 0).setData(Qt.ItemDataRole.UserRole, target)
        self.render_api_breakpoints(self.snapshot["breakpoints"] if self.snapshot else [])

    def api_context_menu(self, widget, position):
        if not self.connected or self.busy or self.session.exited:
            return
        clicked = widget.itemAt(position)
        if clicked is None:
            return
        row = clicked.row()
        widget.selectRow(row)
        target = widget.item(row, 0).data(Qt.ItemDataRole.UserRole)
        active = target is not None and self.snapshot is not None and target in self.snapshot["breakpoints"]
        menu = QMenu(widget)
        toggle = menu.addAction(self.breakpoint_icons[True],
                                "Remove breakpoint" if active else "Set breakpoint")
        follow = menu.addAction(debugger_icon("ip"), "Follow in disassembly")
        if target is None:
            toggle.setEnabled(False)
            follow.setEnabled(False)
            menu.addSeparator()
            reason = menu.addAction("Forwarded or unresolved API")
            reason.setEnabled(False)
        else:
            toggle.triggered.connect(lambda: self.toggle_bp(target))
            follow.triggered.connect(lambda: self.follow_api(widget, row))
        menu.aboutToHide.connect(menu.deleteLater)
        menu.popup(widget.viewport().mapToGlobal(position))

    def render_api_breakpoints(self, addresses):
        active = set(addresses)
        for widget, name_column in ((self.exports_table, 0), (self.imports_table, 1)):
            for row in range(widget.rowCount()):
                target = widget.item(row, 0).data(Qt.ItemDataRole.UserRole)
                name = widget.item(row, name_column)
                enabled = target is not None and target in active
                name.setIcon(self.breakpoint_icons[True] if enabled else QIcon())
                name.setForeground(QColor("#ff8a96" if enabled else "#d9e2ec"))
                if target is None:
                    name.setToolTip("Forwarded or unresolved API: no direct code address.")
                else:
                    verb = "remove" if enabled else "set"
                    name.setToolTip(f"Right-click to {verb} breakpoint; double-click to follow.")

    def follow_api(self, widget, row):
        if not self.connected or self.busy or self.session.exited:
            return
        item = widget.item(row, 0)
        target = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        if target is not None:
            self.goto(target)
        else:
            self.statusBar().showMessage("Forwarded or unresolved API: no direct code address.")

    def render_breakpoints(self, addresses):
        breakpoints = set(addresses)
        if self.snapshot is not None:
            self.snapshot["breakpoints"] = sorted(breakpoints)
        for row in range(self.disasm.rowCount()):
            marker = self.disasm.item(row, BP_COLUMN)
            address = self.disasm.item(row, ADDRESS_COLUMN)
            enabled = address.data(Qt.ItemDataRole.UserRole) in breakpoints
            marker.setIcon(self.breakpoint_icons[enabled])
            marker.setData(Qt.ItemDataRole.UserRole, enabled)
            marker.setToolTip("Click to remove breakpoint" if enabled else "Click to set breakpoint")
            marker.setData(Qt.ItemDataRole.AccessibleTextRole,
                           "Breakpoint enabled" if enabled else "Breakpoint not set")
            address.setForeground(QColor("#ff8a96" if enabled else "#d9e2ec"))
        fill(self.bps, [(f"{address:0{self.session.architecture.hex_width}X}", "Execution") for address in sorted(breakpoints)])
        self.render_api_breakpoints(breakpoints)

    def on_disasm_click(self, row, column):
        if column != BP_COLUMN or not self.actions["bp"].isEnabled():
            return
        item = self.disasm.item(row, ADDRESS_COLUMN)
        if item is not None:
            self.toggle_bp(item.data(Qt.ItemDataRole.UserRole))

    def selected_address(self, widget):
        row = widget.currentRow()
        if row < 0:
            return None
        if widget is self.disasm:
            return widget.item(row, ADDRESS_COLUMN).data(Qt.ItemDataRole.UserRole)
        return address_value(widget.item(row, 0).text())

    def toggle_selected(self):
        address = self.selected_address(self.disasm)
        if address is not None:
            self.toggle_bp(address)

    def toggle_bp(self, address):
        def work():
            self.session.toggle_breakpoint(address)
            return {"breakpoints": sorted(self.session.breakpoints)}
        if self.connected and not self.session.exited and address is not None:
            self.submit(work)

    def remove_selected_bp(self):
        address = self.selected_address(self.bps)
        if address is not None:
            self.toggle_bp(address)

    def prompt_address(self, title, on_value):
        if self.busy or not self.connected or self.session.exited:
            return
        text, ok = QInputDialog.getText(self, title, "Hexadecimal address")
        if ok:
            try:
                on_value(address_value(text))
            except ValueError as exc:
                self.statusBar().showMessage(str(exc))

    def goto(self, address):
        self.tabs.setCurrentIndex(0)
        self.code_address = address
        self.submit(self.refresh)

    def goto_dialog(self):
        self.prompt_address("Go to disassembly", self.goto)

    def follow_rip(self):
        self.tabs.setCurrentIndex(0)
        self.code_address = None
        self.submit(self.refresh)

    def goto_dump(self, address):
        self.tabs.setCurrentIndex(0)
        self.dump_address = address
        self.submit(self.refresh)

    def dump_dialog(self):
        self.prompt_address("Go to dump", self.goto_dump)

    def follow_selected_dump(self):
        if self.busy or not self.connected or self.session.exited:
            return
        address = self.selected_address(self.disasm)
        if address is not None:
            self.goto_dump(address)

    def disasm_menu(self, position):
        if not self.actions["bp"].isEnabled() or self.disasm.currentRow() < 0:
            return
        menu = QMenu(self)
        menu.addAction("Toggle breakpoint", self.toggle_selected)
        menu.addAction("Follow in dump", self.follow_selected_dump)
        menu.addAction("Follow IP", self.follow_rip)
        menu.exec(self.disasm.viewport().mapToGlobal(position))

    def register_menu(self, position):
        if self.busy or not self.connected or self.session.exited:
            return
        name = self.selected_register()
        if name is None:
            return
        value = self.snapshot["registers"].get(name)
        menu = QMenu(self)
        menu.addAction("Edit register", self.edit_register)
        if value is not None:
            menu.addAction("Follow in dump", lambda: self.goto_dump(value))
            menu.addAction("Follow in disassembly", lambda: self.goto(value))
        menu.exec(self.regs.viewport().mapToGlobal(position))

    def selected_register(self):
        row = self.regs.currentRow()
        return self.regs.item(row, 0).text().lower() if row >= 0 else None

    def edit_register(self):
        if self.busy or not self.connected or self.session.exited:
            return
        name = self.selected_register()
        if name is None:
            return
        value = self.snapshot["registers"].get(name)
        text, ok = QInputDialog.getText(self, f"Edit {name.upper()}", "Hexadecimal value",
                                        text=f"{value:x}" if value is not None else "")
        if ok:
            try:
                new_value = address_value(text)
            except ValueError as exc:
                self.statusBar().showMessage(str(exc))
                return

            def work():
                self.session._client().set_register(name, new_value)
                return self.refresh()
            self.submit(work)

    def edit_memory(self):
        if self.busy or not self.connected or self.session.exited:
            return
        address = self.selected_address(self.dump)
        if address is None:
            return
        row = self.dump.currentRow()
        text, ok = QInputDialog.getText(self, f"Write memory at {address:0{self.session.architecture.hex_width}X}",
                                        "Hex bytes", text=self.dump.item(row, 1).text())
        if ok:
            try:
                data = bytes.fromhex(text)
                if not data:
                    raise ValueError("Enter at least one byte")
            except ValueError as exc:
                self.statusBar().showMessage(str(exc))
                return

            def work():
                self.session._client().write_memory(address, data)
                return self.refresh()
            self.submit(work)

    def on_command(self):
        text = self.command.text().strip().split()
        if not text or self.busy or not self.connected:
            return
        try:
            if len(text) == 1 and text[0] in ("run", "step", "over", "out"):
                self.execute("continue" if text[0] == "run" else text[0])
            elif len(text) == 2 and text[0] in ("go", "dump", "bp"):
                {"go": self.goto, "dump": self.goto_dump, "bp": self.toggle_bp}[text[0]](
                    address_value(text[1]))
            else:
                raise ValueError("Unknown command. Use run, step, over, out, go, dump or bp.")
            self.command.clear()
        except ValueError as exc:
            self.statusBar().showMessage(str(exc))

    def closeEvent(self, event):
        if self.busy or self.connected:
            answer = QMessageBox.question(self, "Close debugger",
                                           "Disconnect the session and close the debugger?")
            if answer != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
        self.closing = True
        # Close the socket to release an outstanding resume; cleanup stays on
        # the worker to avoid racing launch and process teardown.
        if self.session.client:
            self.session.client.close()
        self.pool.submit(self.session.disconnect)
        self.pool.shutdown(wait=False)
        event.accept()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Linux debugger front end for Sogen")
    parser.add_argument("--connect", type=int, metavar="PORT", help="Connect to local Sogen RSP")
    args = parser.parse_args(argv)
    if args.connect is not None and not 1 <= args.connect <= 65535:
        parser.error("port must be 1..65535")
    app = QApplication(sys.argv[:1])
    app.setApplicationName("sogen-dbg")
    app.setStyle("Fusion")
    app.setStyleSheet(STYLE)
    window = MainWindow()
    window.show()
    if args.connect:
        window.connect_port(args.connect)
    app.exec()
