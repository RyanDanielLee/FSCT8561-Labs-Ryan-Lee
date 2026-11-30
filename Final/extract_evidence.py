import hashlib

import stepic
from PIL import Image

IMAGE_FILE = "evidence.png"
OUTPUT_FILE = "architect_manifesto.txt"
SIGNATURE = "The Architect"


def sha256_file(path):
    hash_value = hashlib.sha256()

    with open(path, "rb") as file:
        data = file.read()
        hash_value.update(data)

    return hash_value.hexdigest()


def extract_message(image_path):
    image = Image.open(image_path)
    message = stepic.decode(image)

    return message


def message_is_complete(message):
    if message == "":
        return False

    for character in message:
        if character == "\n":
            continue
        if ord(character) < 32 or ord(character) > 126:
            return False

    text = message.strip()

    if SIGNATURE not in text:
        return False

    if not text.endswith(SIGNATURE + '"'):
        return False

    return True


def main():
    print("Image file:", IMAGE_FILE)

    hash_before = sha256_file(IMAGE_FILE)
    print("SHA-256 before extraction:", hash_before)

    try:
        message = extract_message(IMAGE_FILE)
    except RuntimeError:
        print("No hidden message found in this image.")
        print("The image does not contain a valid manifesto.")
        return

    if message == "":
        print("No hidden message found in this image.")
        print("The image does not contain a valid manifesto.")
        return

    if not message_is_complete(message):
        print("A hidden message was found, but it is not complete.")
        print("The message does not end with the signature:", SIGNATURE)
        print("Recovered text:", message)
        return

    with open(OUTPUT_FILE, "wb") as file:
        file.write(message.encode())

    print("Recovered message saved to:", OUTPUT_FILE)
    print("Message length:", len(message), "characters")
    print("Message SHA-256:", hashlib.sha256(message.encode()).hexdigest())
    print("Message:")
    print(message)

    hash_after = sha256_file(IMAGE_FILE)
    print("SHA-256 after extraction:", hash_after)

    if hash_before == hash_after:
        print("The original image is unchanged.")
    else:
        print("Warning: the original image has changed.")


if __name__ == "__main__":
    main()
