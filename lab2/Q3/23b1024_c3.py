""" 
Nischal - 23b1024
Challenge 3
"""

from pwn import *
from Crypto.Util.Padding import pad, unpad
from Crypto.Cipher import AES
from Crypto.Util.strxor import strxor

HOST = "0.cloud.chals.io"
PORT = 11437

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


def choice1(params: str) -> str:
    recvuntil("parameters: ")
    sendline("1")
    recvuntil("parameters: ")
    sendline(params)
    recvuntil("hex): ")
    ciphertext_hex = recvline().strip()
    return ciphertext_hex

def choice2(params_enc: str) -> tuple[bool, str]:
    recvuntil("parameters: ")
    sendline("2")
    recvuntil("hex): ")
    sendline(params_enc)
    resp = recvline().strip()
    if resp == "Invalid parameters! Incorrect padding or Non-ASCII characters detected!":
        recvuntil("hex): ")
        return False, recvline().strip()
    elif resp == "Your parameters have been successfully submitted!":
        return False, ""
    elif resp == "Welcome, admin!":
        recvuntil("flag: ")
        return True, recvline().strip()
        


# ===== YOUR CODE BELOW =====
BLOCK_SIZE = 16

# Exploit the key=IV by sending zero ciphertext to leak decryption, recover key from XOR of first two plaintext blocks
zero_ct_hex = "00" * (2 * BLOCK_SIZE)
_, leaked_hex = choice2(zero_ct_hex)
leaked_bytes = bytes.fromhex(leaked_hex)
p1 = leaked_bytes[:BLOCK_SIZE]
p2 = leaked_bytes[BLOCK_SIZE:2*BLOCK_SIZE]
key = strxor(p1, p2)
print("[+] Recovered key (hex):", key.hex())

# Craft and encrypt a payload with admin=true using recovered key and IV=key
admin_params = b"a=1&admin=true"
padded_params = pad(admin_params, BLOCK_SIZE)
cipher = AES.new(key, AES.MODE_CBC, iv=key)
forged_ct = cipher.encrypt(padded_params)
forged_ct_hex = forged_ct.hex()

# Submit forged ciphertext to get admin access and encrypted flag
got_admin, enc_flag_hex = choice2(forged_ct_hex)
if got_admin:
    enc_flag = bytes.fromhex(enc_flag_hex)
    decipher = AES.new(key, AES.MODE_CBC, iv=key)
    flag = unpad(decipher.decrypt(enc_flag), BLOCK_SIZE).decode()
    print("[+] Flag:", flag)
else:
    print("[!] Failed to get admin access")
# ===== YOUR CODE ABOVE =====

try:
    target.close()
except:
    pass