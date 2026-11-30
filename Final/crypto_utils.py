import hashlib
import os

from cryptography.fernet import Fernet, InvalidToken

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SECRETS_FILE = os.path.join(BASE_DIR, "secrets.txt")


def sha256_file(path):
    hash_value = hashlib.sha256()

    with open(path, "rb") as file:
        data = file.read()
        hash_value.update(data)

    return hash_value.hexdigest()


def sha256_text(text):
    return hashlib.sha256(text.encode()).hexdigest()


def load_secrets():
    secrets = {}

    with open(SECRETS_FILE, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if line == "" or "=" not in line:
                continue
            key, value = line.split("=", 1)
            secrets[key] = value

    return secrets


def load_key():
    secrets = load_secrets()
    key = secrets["fernet_key"]

    return Fernet(key.encode())


def encrypt_evidence(message):
    fernet = load_key()
    token = fernet.encrypt(message.encode())

    return token.decode()


def decrypt_evidence(token):
    fernet = load_key()

    try:
        message = fernet.decrypt(token.encode())
    except InvalidToken:
        return None

    return message.decode()
