from pwn import *
from Crypto.Util.number import bytes_to_long, long_to_bytes, inverse
import ast

HOST = "0.cloud.chals.io"
PORT = 26194

# target = remote(HOST, PORT)
target = process(["python", "./server.py"])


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

def recvall():
    resp = target.recvall().decode()
    print(resp, end='')
    return resp

recvuntil("Are you ready for the challenge?\n\n")

for i in range(25):
    recvuntil(f"Challenge #{i}:\n")

    ct_line = recvline().strip()
    ct_bytes = ast.literal_eval(ct_line)
    c = bytes_to_long(ct_bytes)

    v_line = recvline().strip()
    v = ast.literal_eval(v_line)

    pub_line = recvline().strip()
    pub = int(pub_line)

    # ===== MEET-IN-THE-MIDDLE ATTACK =====
    left_size = 16  # First 16 bits
    right_size = 16 # Last 16 bits
    
    # Precompute all left half products
    left_table = {}
    for left_mask in range(1 << left_size):
        product = 1
        for j in range(left_size):
            if left_mask & (1 << (left_size - 1 - j)):
                product = (product * v[j]) % pub
        left_table[product] = left_mask
    
    # Search for right half that matches
    found = False
    message_hex = None
    
    for right_mask in range(1 << right_size):
        right_product = 1
        for j in range(right_size):
            if right_mask & (1 << (right_size - 1 - j)):
                right_product = (right_product * v[left_size + j]) % pub
        
        # Compute target = c * inverse(right_product, pub) mod pub
        target_val = (c * inverse(right_product, pub)) % pub
        
        if target_val in left_table:
            left_bits = left_table[target_val]
            # Combine bits: left_bits (16 bits) + right_mask (16 bits)
            full_bits = (left_bits << right_size) | right_mask
            # Convert to 4-byte hex string
            message_bytes = full_bits.to_bytes(4, 'big')
            message_hex = message_bytes.hex()
            found = True
            break
    
    if not found:
        # Fallback: try all zeros case
        message_hex = '00000000'
    
    message = message_hex
    # ===== YOUR CODE ABOVE =====

    target.sendlineafter(b"Tell me the plaintext (hex): ", message.encode())

    # Check the response
    response = recvline()
    if b"Correct!" in response:
        log.success(f"Challenge #{i} solved correctly.")
    else:
        log.error(f"Incorrect solution for Challenge #{i}. Server response: {response.decode()}")
        break

# After 25 successful rounds, receive the flag
recvuntil(b"You have broken my unbreakable cipher, here is your reward:\n")
flag = recvline().strip().decode()
log.success(f"Flag: {flag}")

target.close()