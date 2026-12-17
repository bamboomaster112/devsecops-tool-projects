"""Lets each proof import the real code from ../app and ../app_fixed."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
