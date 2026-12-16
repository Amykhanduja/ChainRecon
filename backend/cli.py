"""Command-line entry point for ChainRecon."""

import sys
from backend import __version__
from backend.main import main as run_pipeline


BANNER = r"""
   ____ _           _         ____
  / ___| |__   __ _(_)_ __   |  _ \ ___  ___ ___  _ __
 | |   | '_ \ / _` | | '_ \  | |_) / _ \/ __/ _ \| '_ \
 | |___| | | | (_| | | | | | |  _ <  __/ (_| (_) | | | |
  \____|_| |_|\__,_|_|_| |_| |_| \_\___|\___\___/|_| |_|
"""

def main() -> None:
    """Display the startup banner and launch the ChainRecon pipeline."""
    if "--version" in sys.argv or "-V" in sys.argv:
        print(f"chainrecon {__version__}")
        return

    sys.stdout.write(BANNER)
    sys.stdout.write("\n  Multi-Stage Reconnaissance & Vulnerability Discovery\n\n")
    sys.stdout.flush()

    run_pipeline()


if __name__ == "__main__":
    main()
