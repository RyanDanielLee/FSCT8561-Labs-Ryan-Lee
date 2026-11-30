# FSCT 8561 Final Exam: Evidence Recovery and Secure Delivery

## What this system does

A client recovers a hidden manifesto from `evidence.png` with Stepic,
encrypts it with Fernet, and sends it to a server on this computer.
The server only accepts the evidence after password plus TOTP
authentication, decrypts it, checks its SHA-256 hash, and stores it
as `received_manifesto.txt`.

## Files

| File | Purpose |
| --- | --- |
| `extract_evidence.py` | Stepic extraction, signature check, saves `architect_manifesto.txt` |
| `scanner.py` | TCP port scan of this computer only (Lab 2 / Midterm code) |
| `protocol.py` | Framed socket messages, 4096 byte limit (Midterm code) |
| `crypto_utils.py` | Fernet encrypt/decrypt, SHA-256 helpers |
| `generate_secrets.py` | Creates the test credentials file `secrets.txt` |
| `server.py` | Evidence server: MFA, Fernet decrypt, SHA-256 check, logging |
| `client.py` | Menu client: discover, extract, log in, send evidence |
| `test_plan.py` | Runs tests T01 to T15 and writes `test_results.log` |
| `requirements.txt` | Python packages needed |
| `architect_manifesto.txt` | The recovered manifesto (263 characters) |
| `evidence.png` | The supplied evidence image (unchanged) |

## Setup

Install the packages first:

```
pip install -r requirements.txt
```

Create the test credentials (test environment only):

```
python generate_secrets.py
```

Type a test password twice when asked. The script writes
`secrets.txt` in this folder. It holds one value per line, in the
form `name=value`: the test username (`alice`), the salt and the
salted SHA-256 password hash, the TOTP secret, and the Fernet key.
It also prints the TOTP secret so it can be added to an
authenticator app, and the current test OTP.

Do not share it. Run the script again to replace the test credentials.

## Run order

1. Start the server in one terminal:

```
python server.py
```

The server prints the current test OTP. In the test environment this
is how the OTP is obtained. In a real deployment the TOTP secret
would go to an authenticator app and the server would never print a
code.

2. Run the client in a second terminal:

```
python client.py
```

The client scans for the server first. If the server is not running
it stops and says the service is unavailable. Then use the menu:

- `1` extracts the manifesto from `evidence.png`.
- `2` logs in with the test username, the test password, and the
  6-digit OTP.
- `3` encrypts the manifesto and sends it.
- `4` exits.

3. Check the result on the server side:

```
python -c "print(open('received_manifesto.txt').read())"
```

The file must match `architect_manifesto.txt` exactly. Compare the
SHA-256 values printed by the extraction step and the server log.

## Run the tests

```
python test_plan.py
```

Type the test password when asked. The script first runs T02 with
the server stopped, then asks you to start the server in another
terminal with `python server.py` and press Enter. It then runs T01
and T03 to T15, and writes `test_results.log`. Stop the server with
Ctrl+C when the run is done. If `secrets.txt` is missing, run
`python generate_secrets.py` first.

## How the key is shared in the test environment

The client and the server both read the Fernet key from the local
`secrets.txt` file. That is only acceptable because this is a
controlled lab on one computer. In a real deployment the key would be
exchanged out of band before the transfer, or held in a key
management system, and never stored next to the evidence.


## Known limits (test environment only)

- The server prints the current test OTP on startup and after a
  correct password. That is a test convenience from the Midterm. It
  must be removed before any real use.
- The password and the OTP travel in plaintext over a socket on this
  computer only. The lab scope is `127.0.0.1`. A real deployment
  needs TLS.
- One Fernet key is shared by the client and the server through a
  local file. There is no key rotation and no per-user key.
- The server stores the received evidence as plaintext after
  decryption. That matches the exam requirement to recover and store
  the original message, but a real system would protect stored
  evidence as well.
