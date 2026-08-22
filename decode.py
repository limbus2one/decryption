from __future__ import annotations

import base64
import json
import re
from pathlib import Path


# From requester.CCENEPEABHA.ENKJBGKMAIN
KEY_HEX = (
    "A68B2C3E9769406954DE2F7909B413FB"
    "6F13BAE1471B130086521B8202E650AF"
    "34E769D2A37DEF2F8BF58731D110042E"
    "CF663AEF7CE1211335AC07020E0C75FE"
)

# Official request header: Content-Encrypted
CONTENT_ENCRYPTED = xxxxx # <- replace 

# Base64 body dump file
INPUT_FILE = Path("1") # <- replace


def load_base64_text(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    compact = re.sub(r"\s+", "", text)
    if not compact:
        raise ValueError(f"{path} is empty")
    if len(compact) % 4 == 1:
        raise ValueError(
            f"{path} contains invalid base64 length {len(compact)} (len % 4 == 1)"
        )
    padding = len(compact) % 4
    if padding:
        compact += "=" * (4 - padding)
    return compact


def xor_rolling(data: bytes, key: bytes, seed: int) -> bytes:
    offset = (seed - 3) % len(key)
    return bytes(data[i] ^ key[(offset + i) % len(key)] for i in range(len(data)))


def main() -> None:
    key = bytes.fromhex(KEY_HEX)
    cipher_b64 = load_base64_text(INPUT_FILE)
    cipher = base64.b64decode(cipher_b64)
    plain = xor_rolling(cipher, key, CONTENT_ENCRYPTED)
    offset = (CONTENT_ENCRYPTED - 3) % len(key)

    out_dir = Path("decrypted_output")
    out_dir.mkdir(exist_ok=True)

    raw_path = out_dir / "1.bin"
    txt_path = out_dir / "1.txt"
    json_path = out_dir / "1.json"

    raw_path.write_bytes(plain)

    text = plain.decode("utf-8")
    txt_path.write_text(text, encoding="utf-8")

    parsed = json.loads(text)
    json_path.write_text(
        json.dumps(parsed, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    print(f"input_file = {INPUT_FILE}")
    print(f"seed       = {CONTENT_ENCRYPTED}")
    print(f"offset     = {offset}")
    print(f"cipher_len = {len(cipher)}")
    print(f"plain_len  = {len(plain)}")
    print(f"raw        = {raw_path}")
    print(f"text       = {txt_path}")
    print(f"json       = {json_path}")


if __name__ == "__main__":
    main()
