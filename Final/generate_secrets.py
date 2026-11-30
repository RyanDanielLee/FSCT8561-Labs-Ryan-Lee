import hashlib
import os
import time
import uuid

import pyotp
from cryptography.fernet import Fernet
from getpass import getpass

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SECRETS_FILE = os.path.join(BASE_DIR, "secrets.txt")

TEST_USERNAME = "alice"


def hash_password(password, salt):
    return hashlib.sha256((salt + password).encode()).hexdigest()


def main():
    print("This script creates secrets.txt for the test environment only.")
    print("Do not submit secrets.txt. Do not share it.")
    print("Run this script again to replace the test credentials.")

    password = getpass("Choose a test password: ")
    password_again = getpass("Type the test password again: ")

    if password != password_again:
        print("The two passwords do not match. No file was written.")
        return

    if password == "":
        print("The password cannot be empty. No file was written.")
        return

    salt = uuid.uuid4().hex
    totp_secret = pyotp.random_base32()
    fernet_key = Fernet.generate_key().decode()

    lines = [
        "username=" + TEST_USERNAME,
        "salt=" + salt,
        "password_hash=" + hash_password(password, salt),
        "totp_secret=" + totp_secret,
        "fernet_key=" + fernet_key
    ]

    with open(SECRETS_FILE, "w", encoding="utf-8") as file:
        file.write("\n".join(lines) + "\n")

    print("Test credentials written to:", SECRETS_FILE)
    print("Test username:", TEST_USERNAME)
    print("TOTP secret (add this to an authenticator app):", totp_secret)

    totp = pyotp.TOTP(totp_secret)
    seconds_remaining = 30 - (int(time.time()) % 30)
    print("Current test OTP:", totp.now(),
          "(" + str(seconds_remaining) + "s left in current window)")
    print("The Fernet key is stored in secrets.txt only.")
    print("It is not printed here and it is not written to any log.")


if __name__ == "__main__":
    main()
