import hashlib
import os
import socket
import time

import pyotp
from PIL import Image
from cryptography.fernet import Fernet
from getpass import getpass

from protocol import ProtocolConnection
from scanner import scan_port, scan_ports
from crypto_utils import load_secrets, encrypt_evidence, sha256_text
import extract_evidence

HOST = "127.0.0.1"
PORT = 12345

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_FILE = os.path.join(BASE_DIR, "test_results.log")
RECEIVED_FILE = os.path.join(BASE_DIR, "received_manifesto.txt")
MANIFESTO_FILE = os.path.join(BASE_DIR, "architect_manifesto.txt")

results = []


def record(test_id, description, expected, actual, passed):
    status = "Pass" if passed else "Fail"
    results.append((test_id, description, expected, actual, status))
    print(test_id + " " + status + " - " + actual)


def connect():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, PORT))
    return ProtocolConnection(sock)


def login(connection, password, otp_code):
    connection.send_message("AUTH|alice|" + password)
    response = connection.receive_message()

    if response != "OTP_REQUIRED":
        return False

    connection.send_message("OTP|" + otp_code)
    response = connection.receive_message()

    return response == "ACCESS_GRANTED"


def received_file_hash():
    if not os.path.exists(RECEIVED_FILE):
        return None
    return hashlib.sha256(open(RECEIVED_FILE, "rb").read()).hexdigest()


def test_t01_discovery_server_up():
    open_ports, lines = scan_ports(HOST, PORT, PORT)
    passed = PORT in open_ports
    record("T01", "Target server reachable, service available",
           "Correctly identify service availability",
           "Port " + str(PORT) + " open" if passed else "Port not found",
           passed)


def test_t02_discovery_server_down():
    open_ports, lines = scan_ports(HOST, PORT, PORT)
    passed = PORT not in open_ports
    record("T02", "Target server unavailable or unreachable",
           "Detect the failure and handle it appropriately",
           "Port " + str(PORT) + " closed, no service found" if passed
           else "Port reported open while the server is down",
           passed)


def test_t03_clean_image():
    clean_path = os.path.join(BASE_DIR, "clean_test.png")
    clean = Image.new("RGB", (200, 200), (120, 30, 200))
    clean.save(clean_path)

    try:
        message = extract_evidence.extract_message(clean_path)
        complete = extract_evidence.message_is_complete(message)
    except RuntimeError:
        message = ""
        complete = False

    os.remove(clean_path)
    passed = not complete
    record("T03", "Valid image containing no hidden manifesto",
           "Handle the absence of valid evidence without reporting success",
           "No valid manifesto found" if passed
           else "A message was wrongly reported",
           passed)


def test_t04_evidence_image():
    message = extract_evidence.extract_message("evidence.png")
    complete = extract_evidence.message_is_complete(message)
    passed = complete and len(message) == 263
    record("T04", "Valid evidence image containing the hidden manifesto",
           "Successfully recover the complete manifesto",
           "Manifesto recovered, " + str(len(message))
           + " characters, ends with the signature" if passed
           else "Recovery failed or message incomplete",
           passed)


def test_t05_correct_auth(secrets, password):
    connection = connect()
    otp_code = pyotp.TOTP(secrets["totp_secret"]).now()
    passed = login(connection, password, otp_code)
    connection.close()
    record("T05", "Correct password and valid OTP",
           "Grant authorized access",
           "Access granted" if passed else "Access denied",
           passed)


def test_t06_wrong_password(secrets):
    connection = connect()
    otp_code = pyotp.TOTP(secrets["totp_secret"]).now()
    passed = not login(connection, "WrongPass!", otp_code)
    connection.close()
    record("T06", "Incorrect password and valid OTP",
           "Deny access",
           "Access denied" if passed else "Access wrongly granted",
           passed)


def test_t07_expired_otp(secrets, password):
    connection = connect()
    old_time = int(time.time()) - 600
    expired_code = pyotp.TOTP(secrets["totp_secret"]).at(old_time)
    passed = not login(connection, password, expired_code)
    connection.close()
    record("T07", "Correct password and expired OTP",
           "Deny access",
           "Access denied" if passed else "Access wrongly granted",
           passed)


def test_t08_no_mfa():
    before = received_file_hash()
    connection = connect()
    message = open(MANIFESTO_FILE).read()
    token = encrypt_evidence(message)
    connection.send_message("EVIDENCE|" + sha256_text(message) + "|" + token)
    response = connection.receive_message()
    connection.close()
    after = received_file_hash()
    passed = response == "ACCESS_DENIED" and before == after
    record("T08", "Evidence transmission without successful MFA",
           "Prevent unauthorized evidence acceptance and storage",
           "Server replied ACCESS_DENIED, no file stored" if passed
           else "Server reply: " + str(response),
           passed)


def test_t09_interception():
    message = open(MANIFESTO_FILE).read()
    token = encrypt_evidence(message)
    evidence_message = "EVIDENCE|" + sha256_text(message) + "|" + token

    with open(os.path.join(BASE_DIR, "traffic_capture.txt"),
              "w", encoding="utf-8") as file:
        file.write(evidence_message + "\n")

    traffic = evidence_message.encode()
    plain_found = b"The Architect" in traffic or b"vault is not locked" in traffic
    passed = not plain_found
    record("T09", "Interception of network traffic during transmission",
           "The original manifesto must not be readable in the traffic",
           "Plaintext not found in the captured traffic, ciphertext only"
           if passed else "Plaintext found in the captured traffic",
           passed)


def test_t10_tampered_payload(secrets, password):
    before = received_file_hash()
    connection = connect()
    otp_code = pyotp.TOTP(secrets["totp_secret"]).now()
    login(connection, password, otp_code)

    message = open(MANIFESTO_FILE).read()
    token = encrypt_evidence(message)
    position = 20
    changed = "A" if token[position] != "A" else "B"
    bad_token = token[:position] + changed + token[position + 1:]

    connection.send_message("EVIDENCE|" + sha256_text(message) + "|" + bad_token)
    response = connection.receive_message()
    connection.close()
    after = received_file_hash()
    passed = response == "ERROR|Decryption failed" and before == after
    record("T10", "Modification of the encrypted payload",
           "Detect and reject the modified payload",
           "Server replied ERROR|Decryption failed, no file stored" if passed
           else "Server reply: " + str(response),
           passed)


def test_t11_interrupted(secrets):
    before = received_file_hash()
    message = open(MANIFESTO_FILE).read()
    token = encrypt_evidence(message)
    evidence_message = "EVIDENCE|" + sha256_text(message) + "|" + token

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, PORT))
    sock.sendall(evidence_message[:100].encode())
    sock.close()
    time.sleep(1)

    after = received_file_hash()
    connection = connect()
    connection.send_message("AUTH|alice|WrongPass!")
    response = connection.receive_message()
    connection.close()

    passed = before == after and response == "ACCESS_DENIED"
    record("T11", "Interrupted connection during evidence transmission",
           "Detect incomplete transmission and avoid reporting success",
           "No file stored, server still accepts new connections" if passed
           else "Server did not recover correctly",
           passed)


def test_t12_end_to_end(secrets, password):
    if os.path.exists(RECEIVED_FILE):
        os.remove(RECEIVED_FILE)

    connection = connect()
    otp_code = pyotp.TOTP(secrets["totp_secret"]).now()
    logged_in = login(connection, password, otp_code)

    message = open(MANIFESTO_FILE).read()
    token = encrypt_evidence(message)
    connection.send_message("EVIDENCE|" + sha256_text(message) + "|" + token)
    response = connection.receive_message()
    connection.send_message("EXIT")
    connection.receive_message()
    connection.close()

    original_hash = sha256_text(message)
    stored_hash = received_file_hash()
    passed = logged_in and response == "OK|Evidence received and verified" \
        and stored_hash == original_hash
    record("T12", "Successful end-to-end execution with hash comparison",
           "Demonstrate integration and verify the evidence is unchanged",
           "Server stored the file, SHA-256 matches the original" if passed
           else "End-to-end run failed, server reply: " + str(response),
           passed)


def test_t13_wrong_key(secrets, password):
    before = received_file_hash()
    connection = connect()
    otp_code = pyotp.TOTP(secrets["totp_secret"]).now()
    login(connection, password, otp_code)

    message = open(MANIFESTO_FILE).read()
    other_key = Fernet.generate_key()
    other_fernet = Fernet(other_key)
    bad_token = other_fernet.encrypt(message.encode()).decode()

    connection.send_message("EVIDENCE|" + sha256_text(message) + "|" + bad_token)
    response = connection.receive_message()
    connection.close()
    after = received_file_hash()
    passed = response == "ERROR|Decryption failed" and before == after
    record("T13", "Evidence encrypted with the wrong Fernet key",
           "Detect and reject evidence the server cannot decrypt",
           "Server replied ERROR|Decryption failed, no file stored" if passed
           else "Server reply: " + str(response),
           passed)


def test_t14_three_failed_logins():
    connection = connect()
    replies = []
    for _ in range(3):
        connection.send_message("AUTH|alice|WrongPass!")
        replies.append(connection.receive_message())
    last = connection.receive_message()
    connection.close()

    connection = connect()
    connection.send_message("AUTH|alice|WrongPass!")
    response = connection.receive_message()
    connection.close()

    passed = replies == ["ACCESS_DENIED", "ACCESS_DENIED", "ACCESS_DENIED"] \
        and last is None and response == "ACCESS_DENIED"
    record("T14", "Three failed password attempts in one connection",
           "Close the connection after the limit, keep the server running",
           "Connection closed after 3 failures, server still answers"
           if passed else "Replies: " + str(replies),
           passed)


def test_t15_tampered_hash(secrets, password):
    before = received_file_hash()
    connection = connect()
    otp_code = pyotp.TOTP(secrets["totp_secret"]).now()
    login(connection, password, otp_code)

    message = open(MANIFESTO_FILE).read()
    token = encrypt_evidence(message)
    wrong_hash = "0" * 64

    connection.send_message("EVIDENCE|" + wrong_hash + "|" + token)
    response = connection.receive_message()
    connection.close()
    after = received_file_hash()
    passed = response == "ERROR|Integrity check failed" and before == after
    record("T15", "Valid ciphertext with a tampered SHA-256 value",
           "Detect the integrity mismatch and reject the evidence",
           "Server replied ERROR|Integrity check failed, no file stored"
           if passed else "Server reply: " + str(response),
           passed)


def main():
    if not os.path.exists(os.path.join(BASE_DIR, "secrets.txt")):
        print("No test credentials found.")
        print("Run this command first: python generate_secrets.py")
        return

    secrets = load_secrets()

    password = getpass("Type the test password: ")
    expected = hashlib.sha256(
        (secrets["salt"] + password).encode()).hexdigest()
    if expected != secrets["password_hash"]:
        print("The test password does not match secrets.txt.")
        print("Run python generate_secrets.py again to make new test credentials.")
        return

    print("Running the final exam test plan...")
    print("")

    test_t02_discovery_server_down()

    print("")
    print("Start the server now in another terminal:")
    print("python server.py")
    input("Press Enter when the server is running...")

    if not scan_port(HOST, PORT):
        print("The server is not running yet. Test run stopped.")
        return

    test_t01_discovery_server_up()
    test_t03_clean_image()
    test_t04_evidence_image()
    test_t05_correct_auth(secrets, password)
    test_t06_wrong_password(secrets)
    test_t07_expired_otp(secrets, password)
    test_t08_no_mfa()
    test_t09_interception()
    test_t10_tampered_payload(secrets, password)
    test_t11_interrupted(secrets)
    test_t12_end_to_end(secrets, password)
    test_t13_wrong_key(secrets, password)
    test_t14_three_failed_logins()
    test_t15_tampered_hash(secrets, password)

    print("")
    print("Test ID | Test Description | Expected Result | Actual Result | Status")
    with open(RESULTS_FILE, "w", encoding="utf-8") as file:
        file.write("Test ID | Test Description | Expected Result | Actual Result | Status\n")
        for test_id, description, expected, actual, status in results:
            line = test_id + " | " + description + " | " + expected \
                + " | " + actual + " | " + status
            print(line)
            file.write(line + "\n")

    passed = sum(1 for row in results if row[4] == "Pass")
    print("")
    print(str(passed) + " of " + str(len(results)) + " tests passed.")
    print("Results written to:", RESULTS_FILE)


if __name__ == "__main__":
    main()
