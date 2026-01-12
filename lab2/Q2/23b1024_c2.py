""" 
Nischal - 23b1024
Challenge 2
"""

import argparse
from pathlib import Path

def read_blocks(path: Path, block_size: int = 16):
    data = path.read_bytes()
    return [data[i : i + block_size] for i in range(0, len(data), block_size)]

def build_mapping(blocks, prefix_text: str):
    # Map the ciphertext blocks that correspond to known prefix characters
    return {blk: ch for blk, ch in zip(blocks, prefix_text)}

def recover_flag(blocks, mapping, prefix_len: int):
    # For remaining blocks use mapping (default to empty string if unknown)
    return "".join(mapping.get(blk, "") for blk in blocks[prefix_len:])

def main():
    parser = argparse.ArgumentParser(description="Recover flag from ECB-encrypted blocks using a known plaintext prefix.")
    parser.add_argument("ciphertext", nargs="?", default="ciphertext.bin", help="Path to ciphertext file")
    parser.add_argument("--block-size", type=int, default=16, help="Block size in bytes (default: 16)")
    args = parser.parse_args()

    path = Path(args.ciphertext)
    if not path.exists():
        raise SystemExit(f"File not found: {path}")

    blocks = read_blocks(path, args.block_size)

    prefix_text = (
        "_Have you heard about the \\{quick\\} brown fox which jumps over the lazy dog?\n"
        "__The decimal number system uses the digits 0123456789!\n"
        "___The flag is: "
    )

    mapping = build_mapping(blocks, prefix_text)
    flag = recover_flag(blocks, mapping, len(prefix_text))

    print("Flag:", flag)

if __name__ == "__main__":
    main()