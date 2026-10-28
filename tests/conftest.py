import sys
from pathlib import Path

# Tests import the top-level modules (scanner, database, ...) directly.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
