"""Command-line entry point."""

import argparse

from cloudthreat import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudthreat",
        description="Verified attack paths and validated detections from Azure Terraform.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    build_parser().parse_args(argv)
    print(f"cloudthreat {__version__}: nothing implemented yet (phase 0).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
