#!/usr/bin/env python3
# exploit_ch4.py
from pwn import remote
from Crypto.Util.strxor import strxor

HOST = "0.cloud.chals.io"
PORT = 23369

# Connect to server (same as in provided template)
target = remote(HOST, PORT)

def recvuntil(msg):
    resp = target.recvuntil(msg.encode()).decode()
    print(resp, end='')
    return resp

def sendline(msg):
    print(msg)
    target.sendline(msg.encode())

def recvline():
    resp = target.recvline().decode()
    print(resp, end='')
    return resp

def send_to_server(input_str: str) -> tuple[str, str]:
    """
    Sends the given input (string) to the server using the interactive prompts
    and returns (encrypted_input_hex, encrypted_output_hex)
    """
    recvuntil("$ ")
    sendline(input_str)
    recvuntil("Encrypted Input (hex): ")
    inp_enc = recvline().strip()
    recvuntil("Encrypted Output (hex): ")
    outp_enc = recvline().strip()
    return (inp_enc, outp_enc)


def main():
    # Strategy explained in the LaTeX writeup:
    # - The server uses AES-CTR with a global counter that increases by INCREMENT
    #   between the encryptions of input and output. Observing server source:
    #   for each request n: input_iv = 20*n, output_iv = 20*n + 10 (when INCREMENT=10).
    # - If we make the first request be a very long plaintext at request index 0,
    #   we will obtain the keystream starting at block 0 (ks_0). If the next
    #   request (request 1) is "!flag", the flag will be encrypted under the
    #   keystream starting at block 30. Therefore ks_flag = ks_0 shifted by 30 blocks.
    # - So craft a long plaintext whose length covers at least 30 blocks (30*16=480)
    #   plus the flag length; then XOR to recover the keystream slice and decrypt the flag.
    #
    # Choose a long plaintext length large enough to cover offset 30 blocks + expected flag length.
    padding_blocks = 30  # offset in blocks between input's keystream start and flag's keystream start
    block_size = 16
    extra = 200  # extra bytes to be safe for unknown flag length
    long_plain = "A" * (padding_blocks * block_size + extra)

    # 1) Send the very long plaintext as the first request (request 0).
    print("[*] Sending a long plaintext to harvest keystream starting at counter 0...")
    inp_enc_hex, outp_enc_hex = send_to_server(long_plain)
    inp_enc = bytes.fromhex(inp_enc_hex)
    # retrieved keystream for initial_value = 0 (ks_0) is inp_enc XOR plaintext
    ks_0 = strxor(inp_enc, long_plain.encode())

    print(f"[*] Received inp_enc length = {len(inp_enc)} bytes, keystream length = {len(ks_0)} bytes")

    # 2) Send "!flag" as the second request (request 1) to get encrypted flag
    print("[*] Sending '!flag' to receive encrypted FLAG (request 1)...")
    _, flag_enc_hex = send_to_server("!flag")
    flag_enc = bytes.fromhex(flag_enc_hex)
    print(f"[*] Received encrypted FLAG length = {len(flag_enc)} bytes")

    # 3) Extract keystream for the flag: it's ks_0 shifted by padding_blocks blocks
    offset_bytes = padding_blocks * block_size  # 30 * 16 = 480
    if offset_bytes + len(flag_enc) > len(ks_0):
        print("[!] Not enough keystream harvested. Increase long_plain size.")
        print(f"[!] needed: {offset_bytes + len(flag_enc)}, got: {len(ks_0)}")
        target.close()
        return

    ks_for_flag = ks_0[offset_bytes : offset_bytes + len(flag_enc)]

    # 4) Recover flag by XORing encrypted flag with keystream slice
    flag_bytes = strxor(flag_enc, ks_for_flag)
    try:
        flag = flag_bytes.decode()
    except:
        # print raw bytes if non-printable
        flag = repr(flag_bytes)
    print("\n[+] Recovered flag:")
    print(flag)

    target.close()

if __name__ == "__main__":
    main()