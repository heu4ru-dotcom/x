"""
Bootstrap Admin User (Secure)
Uses core.config to load ecosystem.
"""
import sys
import os
import argparse
import logging

# Add root to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../')))

from core.config import load_env, settings
from storage.database import get_db
from core.auth import hash_password

# Load Env
load_env()

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("Bootstrap")

def bootstrap_admin(username, password):
    db = get_db()
    existing = db.get_user_by_username(username)
    if existing:
        logger.error("Username already exists.")
        sys.exit(1)
        
    pwd_hash = hash_password(password)
    with db._get_connection() as conn:
        conn.execute('''
            INSERT INTO users (username, password_hash, role, features, is_active)
            VALUES (?, ?, 'admin', '{"can_scan": true, "redteam": true}', 1)
        ''', (username, pwd_hash))
        conn.commit()
        
    logger.info(f"Admin user '{username}' created successfully.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--username", required=True)
    parser.add_argument("--password", required=True)
    args = parser.parse_args()
    
    bootstrap_admin(args.username, args.password)
