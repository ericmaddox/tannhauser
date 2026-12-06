"""Allow running the CLI via `python -m tannhauser`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
