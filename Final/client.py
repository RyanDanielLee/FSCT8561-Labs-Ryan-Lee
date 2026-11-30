import os
import socket
import time

from getpass import getpass

from protocol import ProtocolConnection
from scanner import scan_ports
from crypto_utils import encrypt_evidence, sha256_text
import extract_evidence

HOST = "127.0.0.1"
PORT = 12345

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DISCOVERY_FILE = os.path.join(BASE_DIR, "discovery.log")
TRAFFIC_FILE = os.path.join(BASE_DIR, "traffic_capture.txt")
MANIFESTO_FILE = os.path.join(BASE_DIR, "architect_manifesto.txt")


def print_menu():
    print("\n--- Evidence Delivery Client ---")
    print("1. Extract evidence from evidence.png")
    print("2. Log in (password + OTP)")
    print("3. Encrypt and send evidence")
    print("4. Exit")


def discover():
    print("Scanning for the evidence server...")
    open_ports, lines = scan_ports(HOST, PORT, PORT)

    for line in lines:
        print(line)

    with open(DISCOVERY_FILE, "a", encoding="utf-8") as log_file:
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        log_file.write(timestamp + " | discovery | target=" + HOST + "\n")
        for line in lines:
            log_file.write(timestamp + " | " + line + "\n")

    if PORT in open_ports:
        print("Evidence server found on port", PORT)
        return True

    print("Evidence server is not available on port", PORT)
    print("Check that server.py is running, then try again.")
    return False


def login(connection):
    username = input("Enter your username: ")
    password = getpass("Enter your password: ")

    connection.send_message("AUTH|" + username + "|" + password)
    response = connection.receive_message()
    print("Server:", response)

    if response != "OTP_REQUIRED":
        print("Login failed.")
        return False

    otp_code = input("Enter your 6-digit OTP: ")

    connection.send_message("OTP|" + otp_code)
    response = connection.receive_message()
    print("Server:", response)

    if response == "ACCESS_GRANTED":
        print("Login successful.")
        return True

    print("Login failed.")
    return False


def send_evidence(connection):
    if not os.path.exists(MANIFESTO_FILE):
        print("No extracted evidence found.")
        print("Choose option 1 first to extract the manifesto.")
        return False

    with open(MANIFESTO_FILE, "r", encoding="utf-8") as file:
        message = file.read()

    message_hash = sha256_text(message)
    token = encrypt_evidence(message)

    evidence_message = "EVIDENCE|" + message_hash + "|" + token

    with open(TRAFFIC_FILE, "w", encoding="utf-8") as file:
        file.write(evidence_message + "\n")

    print("Evidence encrypted. Sending", len(token), "characters of ciphertext.")
    connection.send_message(evidence_message)
    response = connection.receive_message()
    print("Server:", response)

    if response == "OK|Evidence received and verified":
        print("Evidence delivered and verified by the server.")
        return True

    print("Evidence was not accepted by the server.")
    return False


def main():
    if not discover():
        return

    client_socket = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )
    client_socket.connect((HOST, PORT))

    connection = ProtocolConnection(client_socket)
    print("Connected to the evidence server.")

    logged_in = False

    while True:
        print_menu()
        choice = input("Choose an option: ")

        if choice == "1":
            extract_evidence.main()
        elif choice == "2":
            logged_in = login(connection)
        elif choice == "3":
            if not logged_in:
                print("Log in first. Evidence is not sent without MFA.")
                continue
            send_evidence(connection)
        elif choice == "4":
            connection.send_message("EXIT")
            response = connection.receive_message()
            print("Server:", response)
            break
        else:
            print("Invalid option. Choose 1, 2, 3 or 4.")

    connection.close()
    print("Disconnected")


if __name__ == "__main__":
    main()
