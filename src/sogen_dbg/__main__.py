"""GUI entry point (Qt is optional for headless CLI installations)."""


def main():
    try:
        from .ui import main as start_gui
    except ModuleNotFoundError as exc:
        if exc.name and exc.name.startswith("PySide6"):
            raise SystemExit("The GUI requires PySide6. Install sogen-dbg[gui].") from exc
        raise
    return start_gui()


if __name__ == "__main__":
    main()
