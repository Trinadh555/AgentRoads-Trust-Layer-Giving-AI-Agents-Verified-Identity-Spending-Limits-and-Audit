import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# Isolated test environment: temp SQLite DB, no live partner calls, known admin token.
DB_FILE = ROOT / "test_agentroads.db"
try:
    if DB_FILE.exists():
        DB_FILE.unlink()
except OSError:
    pass
os.environ["DATABASE_URL"] = f"sqlite:///{DB_FILE.as_posix()}"
os.environ["ADMIN_TOKEN"] = "test-admin"
os.environ["CRUSTDATA_API_KEY"] = ""
os.environ["OLOSTEP_API_KEY"] = ""
os.environ["BITSBEE_WEBHOOK_URL"] = ""
