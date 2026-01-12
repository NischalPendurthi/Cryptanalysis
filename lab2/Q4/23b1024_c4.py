""" 
Nischal - 23b1024
Challenge 4
"""

from pwn import *
from Crypto.Cipher import AES
from Crypto.Util.strxor import strxor

HOST = "0.cloud.chals.io"
PORT = 23369

# Uncomment the 'process' line below when you want to test locally, uncomment the 'remote' line below when you want to execute your exploit on the server
# target = process(["python", "./server.py"])
target = remote(HOST, PORT)

def recvuntil(msg):
    resp = target.recvuntil(msg.encode()).decode()
    print(resp)
    return resp

def sendline(msg):
    print(msg)
    target.sendline(msg.encode())

def recvline():
    resp = target.recvline().decode()
    print(resp)
    return resp

def recvall():
    resp = target.recvall().decode()
    print(resp)
    return resp


def send_to_server(input: str) -> tuple[str, str]:
    recvuntil("$ ")
    sendline(input)
    recvuntil("Encrypted Input (hex): ")
    inp_enc = recvline().strip()
    recvuntil("Encrypted Output (hex): ")
    outp_enc = recvline().strip()
    return (inp_enc, outp_enc)


# ===== YOUR CODE BELOW =====
# Exploit the server's CTR mode vulnerability by harvesting keystream from a long plaintext
block_size = 16
offset_blocks = 20  # Counter offset between output (10) and flag (30) for request 1
long_input = "N" * (offset_blocks * block_size + 1000)  # Long plaintext to cover flag length

# Send long plaintext to get keystream from output encryption
_, enc_output_hex = send_to_server(long_input)
enc_output = bytes.fromhex(enc_output_hex)
keystream = strxor(enc_output, long_input.encode())

# Send "!flag" to get encrypted flag
_, flag_enc_hex = send_to_server("!flag")
flag_enc = bytes.fromhex(flag_enc_hex)

# Extract keystream slice for flag (offset by 20 blocks)
offset_bytes = offset_blocks * block_size
flag_keystream = keystream[offset_bytes:offset_bytes + len(flag_enc)]

# Decrypt flag by XORing with keystream slice
flag = strxor(flag_enc, flag_keystream).decode()
print("\nFlag:", flag)
# ===== YOUR CODE ABOVE =====

target.close()