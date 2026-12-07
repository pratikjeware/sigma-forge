"""Download the datasets listed in ``datasets/manifest.yaml`` (same as ``forge datasets download``).

Usage:
    uv run python datasets/download.py [--only DATASET_ID ...]

Files land in ``datasets/data/`` (git-ignored) and are verified against their SHA-256.
"""

import sys

from forge.cli import app

if __name__ == "__main__":
    app(["datasets", "download", *sys.argv[1:]])
