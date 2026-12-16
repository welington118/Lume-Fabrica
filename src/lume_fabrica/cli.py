"""Interface de linha de comando mínima para verificar a instalação."""
import argparse
from . import __version__


def main() -> None:
    parser = argparse.ArgumentParser(prog="lume-fabrica")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("command", nargs="?", choices=("status",), default="status")
    args = parser.parse_args()
    if args.command == "status":
        print(f"Lume Fábrica {__version__}: núcleo inicial instalado; execução de agentes externos desabilitada por padrão.")


if __name__ == "__main__":
    main()
