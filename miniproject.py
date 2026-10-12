

# pyrefly: ignore [missing-import]
import numpy as np
from PIL import Image
import os
import random
import string



def generate_random_key(length: int = 12) -> str:
    charset = string.ascii_letters + string.digits
    return "".join(random.choice(charset) for _ in range(length))


def xor_cipher(data: bytes, key: str) -> bytes:
    key_bytes = key.encode("utf-8")
    key_len = len(key_bytes)
    return bytes(b ^ key_bytes[i % key_len] for i, b in enumerate(data))



HEADER_BITS = 32   # bits used to store the ciphertext length


def _bytes_to_bits(data: bytes) -> str:
    return "".join(format(b, "08b") for b in data)


def _bits_to_bytes(bits: str) -> bytes:
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def encode_image(cover_image_path: str, cipher_bytes: bytes, output_image_path: str) -> None:
    """Hide cipher_bytes (length-prefixed) in the LSBs of the cover image."""
    image = Image.open(cover_image_path).convert("RGB")
    pixels = np.array(image)
    flat_pixels = pixels.flatten()

    header = format(len(cipher_bytes), f"0{HEADER_BITS}b")
    binary_data = header + _bytes_to_bits(cipher_bytes)
    data_len = len(binary_data)

    if data_len > flat_pixels.size:
        raise ValueError(
            "Secret message is too long to hide in this image. "
            "Use a larger cover image or a shorter message."
        )

    for i in range(data_len):
        flat_pixels[i] = (flat_pixels[i] & 0xFE) | int(binary_data[i])

    encoded_pixels = flat_pixels.reshape(pixels.shape)
    Image.fromarray(encoded_pixels.astype(np.uint8), "RGB").save(output_image_path)
    print(f"[+] Ciphertext hidden successfully -> '{output_image_path}'")


def decode_image(stego_image_path: str) -> bytes:
    """Extract the hidden ciphertext bytes from an image made by encode_image()."""
    image = Image.open(stego_image_path).convert("RGB")
    pixels = np.array(image).flatten()

    header_bits = "".join(str(pixels[i] & 1) for i in range(HEADER_BITS))
    data_len_bytes = int(header_bits, 2)

    start = HEADER_BITS
    end = HEADER_BITS + data_len_bytes * 8
    if end > pixels.size:
        raise ValueError("Image appears corrupted or does not contain valid hidden data.")

    data_bits = "".join(str(pixels[i] & 1) for i in range(start, end))
    return _bits_to_bytes(data_bits)



def generate_sample_image(path: str = "cover.png", width: int = 300, height: int = 300) -> None:
    """Create a random-noise RGB PNG to use as a test cover image."""
    random_pixels = np.random.randint(0, 256, (height, width, 3), dtype=np.uint8)
    Image.fromarray(random_pixels, "RGB").save(path)
    print(f"[+] Sample cover image generated -> '{path}' ({width}x{height})")



def run_encode_flow():
    cover_path = input("Enter path of the cover image (e.g. cover.png): ").strip()
    if not os.path.exists(cover_path):
        print("[!] File not found. Please check the path and try again.")
        return

    message = input("Enter the secret message to hide: ")
    key = generate_random_key()

    cipher_bytes = xor_cipher(message.encode("utf-8"), key)

    output_path = input("Enter output image name (e.g. stego_output.png): ").strip()
    try:
        encode_image(cover_path, cipher_bytes, output_path)
    except ValueError as e:
        print(f"[!] Error: {e}")
        return

    print("\n" + "=" * 50)
    print(f"  YOUR DECRYPTION KEY (save this now): {key}")
    print("  This key is NOT stored anywhere else.")
    print("  You will need it to decode the message later.")
    print("=" * 50)


def run_decode_flow():
    stego_path = input("Enter path of the stego image: ").strip()
    if not os.path.exists(stego_path):
        print("[!] File not found. Please check the path and try again.")
        return

    key = input("Enter the decryption key: ").strip()

    try:
        cipher_bytes = decode_image(stego_path)
        plain_bytes = xor_cipher(cipher_bytes, key)
        message = plain_bytes.decode("utf-8")
        print(f"[+] Decrypted original message: {message}")
    except ValueError as e:
        print(f"[!] Error: {e}")
    except UnicodeDecodeError:
        print("[!] Wrong key, or no valid hidden message in this image.")


def run_generate_sample_flow():
    path = input("Output filename for sample image [cover.png]: ").strip() or "cover.png"
    generate_sample_image(path)


def main():
    menu = {
        "1": ("Encode a secret message into an image", run_encode_flow),
        "2": ("Decode a hidden message from an image", run_decode_flow),
        "3": ("Generate a sample cover image (for testing)", run_generate_sample_flow),
        "4": ("Exit", None),
    }

    while True:
        print("\n===== Ciphertext Encoding via Steganography =====")
        for key, (label, _) in menu.items():
            print(f"{key}. {label}")

        choice = input("Enter your choice: ").strip()

        if choice == "4":
            print("Exiting. Goodbye!")
            break
        elif choice in menu:
            # pyrefly: ignore [not-callable]
            menu[choice][1]()
        else:
            print("[!] Invalid choice. Please select 1-4.")


if __name__ == "__main__":
    main()
