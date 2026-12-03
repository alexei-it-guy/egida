"""Build entry point reserved for PyInstaller packaging."""

from pathlib import Path


def main() -> None:
    print(f"Package root: {Path(__file__).parents[1]}")


if __name__ == "__main__":
    main()
