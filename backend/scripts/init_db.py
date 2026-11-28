"""Create database tables. Usage (from backend/): python -m scripts.init_db"""
from app.config import get_settings
from app.db.init_db import init_db

if __name__ == "__main__":
    init_db()
    print(f"Tables ready ({'SQLite' if get_settings().database_url.startswith('sqlite') else 'PostgreSQL'}).")
