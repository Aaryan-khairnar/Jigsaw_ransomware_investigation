
#!/usr/bin/env python3
"""Decrypt Jigsaw .fun files using the hardcoded AES key and IV.
The decrypted content is written to a new file with the same name and path but without the .fun extension.

Usage:
    python3 decryptfun.py file1.fun file2.fun ...

Example:
    python3 decryptfun.py commands.txt.fun

Dependency:
    Install the required cryptographic library:
    python3 -m pip install cryptography
"""

import sys
import base64
import hashlib
import pathlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

KEY = base64.b64decode("OoIsAwwF23cICQoLDA0ODe==")
IV = bytes([0, 1, 0, 3, 5, 3, 0, 1, 0, 0, 2, 0, 6, 7, 6, 0])


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print(__doc__)
        sys.exit(0 if len(sys.argv) >= 2 else 1)

    for name in sys.argv[1:]:
        src = pathlib.Path(name)

        if not src.is_file():
            print(f"[!] File not found: {src}")
            continue

        try:
            dec = Cipher(
                algorithms.AES(KEY),
                modes.CBC(IV)
            ).decryptor()

            unpad = padding.PKCS7(128).unpadder()

            raw = dec.update(src.read_bytes()) + dec.finalize()
            plain = unpad.update(raw) + unpad.finalize()

            out = src.with_suffix("")
            out.write_bytes(plain)

            print(
                f"[+] {src.name} -> {out.name}  "
                f"{hashlib.sha256(plain).hexdigest().upper()}"
            )

        except Exception as e:
            print(f"[!] Failed to decrypt {src}: {e}")


if __name__ == "__main__":
    main()
