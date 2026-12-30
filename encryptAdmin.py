"""Create secrets/users.enc, which stores the admin action password encrypted.

Run once after filling in .env, and again whenever ADMIN_ACTION_PASSWORD changes.
"""
import json
import os

from cryptography.fernet import Fernet
from dotenv import load_dotenv

load_dotenv()

key = os.environ.get("APP_SECRET_KEY")
action_password = os.environ.get("ADMIN_ACTION_PASSWORD")

if not key or not action_password:
    raise SystemExit("Set APP_SECRET_KEY and ADMIN_ACTION_PASSWORD in .env first.")

data = {"admin_action_password": action_password}
encrypted = Fernet(key.encode()).encrypt(json.dumps(data).encode())

base_dir = os.path.dirname(os.path.abspath(__file__))
secret_dir = os.path.join(base_dir, "secrets")
os.makedirs(secret_dir, exist_ok=True)

with open(os.path.join(secret_dir, "users.enc"), "wb") as f:
    f.write(encrypted)

print("Encrypted credentials created successfully")
