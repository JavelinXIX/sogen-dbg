"""Small, theme-independent icons for the debugger tool and tab bars."""
from PySide6.QtCore import QPointF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap, QPolygonF


COLORS = {
    "open": "#e8bd73",
    "connect": "#8fc2e9",
    "disconnect": "#e77d84",
    "run": "#87d4a6",
    "pause": "#e5c17b",
    "step": "#83bce9",
    "over": "#83bce9",
    "out": "#83bce9",
    "breakpoint": "#ff5968",
    "ip": "#83bce9",
    "goto": "#a5cce8",
    "dump": "#b0c4de",
    "cpu": "#87d4a6",
    "log": "#e5c17b",
    "modules": "#9bbce4",
}


def debugger_icon(name: str) -> QIcon:
    """Draw in a 24-unit coordinate space with distinct disabled colors."""
    icon = QIcon()
    for size in (24, 48):
        for mode in (QIcon.Mode.Normal, QIcon.Mode.Disabled):
            canvas = QPixmap(size, size)
            canvas.fill(Qt.GlobalColor.transparent)
            p = QPainter(canvas)
            p.setRenderHint(QPainter.RenderHint.Antialiasing)
            p.scale(size / 24, size / 24)
            color = QColor("#657281" if mode == QIcon.Mode.Disabled else COLORS[name])
            pen = QPen(color, 2)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            p.setPen(pen)

            def line(x1, y1, x2, y2):
                p.drawLine(QPointF(x1, y1), QPointF(x2, y2))

            def polygon(points, filled=False):
                p.save()
                if filled:
                    p.setPen(Qt.PenStyle.NoPen)
                    p.setBrush(color)
                p.drawPolygon(QPolygonF([QPointF(x, y) for x, y in points]))
                p.restore()

            def arrow_down(x, y):
                line(x - 4, y - 4, x, y)
                line(x, y, x + 4, y - 4)

            if name == "open":
                polygon([(2, 5), (9, 5), (11, 8), (21, 8), (21, 19), (2, 19)])
                polygon([(2, 19), (5, 11), (23, 11), (20, 19)], True)
            elif name == "connect":
                p.drawRoundedRect(7, 8, 10, 8, 2, 2)
                line(10, 4, 10, 8)
                line(14, 4, 14, 8)
                line(12, 16, 12, 21)
                line(8, 21, 12, 21)
            elif name == "disconnect":
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(color)
                p.drawRoundedRect(5, 5, 14, 14, 2, 2)
            elif name == "run":
                polygon([(6, 3), (21, 12), (6, 21)], True)
            elif name == "pause":
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(color)
                p.drawRoundedRect(6, 4, 4, 16, 1, 1)
                p.drawRoundedRect(14, 4, 4, 16, 1, 1)
            elif name == "step":
                line(12, 3, 12, 15)
                arrow_down(12, 15)
                line(5, 20, 19, 20)
            elif name == "over":
                path = QPainterPath(QPointF(4, 14))
                path.cubicTo(4, 3, 20, 3, 20, 14)
                p.drawPath(path)
                arrow_down(20, 14)
                line(6, 20, 18, 20)
            elif name == "out":
                line(12, 20, 12, 5)
                line(8, 9, 12, 5)
                line(12, 5, 16, 9)
                line(5, 20, 19, 20)
            elif name == "breakpoint":
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(color)
                p.drawEllipse(5, 5, 14, 14)
            elif name == "ip":
                p.drawEllipse(5, 5, 14, 14)
                line(12, 2, 12, 8)
                line(12, 16, 12, 22)
                line(2, 12, 8, 12)
                line(16, 12, 22, 12)
            elif name == "goto":
                p.drawRoundedRect(3, 4, 18, 16, 2, 2)
                line(6, 12, 17, 12)
                line(13, 8, 17, 12)
                line(17, 12, 13, 16)
            elif name == "dump":
                p.drawRoundedRect(3, 4, 18, 16, 2, 2)
                line(3, 9, 21, 9)
                line(3, 14, 21, 14)
                line(9, 4, 9, 20)
                line(15, 4, 15, 20)
            elif name == "cpu":
                p.drawRoundedRect(5, 5, 14, 14, 2, 2)
                p.drawRect(9, 9, 6, 6)
                for offset in (8, 12, 16):
                    line(offset, 2, offset, 5)
                    line(offset, 19, offset, 22)
                    line(2, offset, 5, offset)
                    line(19, offset, 22, offset)
            elif name == "modules":
                p.drawRoundedRect(3, 3, 12, 12, 2, 2)
                p.drawRoundedRect(9, 9, 12, 12, 2, 2)
                line(12, 13, 18, 13)
                line(12, 17, 18, 17)
            elif name == "log":
                p.drawRoundedRect(5, 3, 14, 18, 2, 2)
                for y in (8, 12, 16):
                    line(8, y, 16, y)
            p.end()
            icon.addPixmap(canvas, mode)
    return icon
