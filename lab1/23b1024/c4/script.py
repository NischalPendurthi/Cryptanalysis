# read files
cipher_bytes = open("ciphertext.enc", "rb").read()
key_bytes    = open("keyfile", "rb").read()

# build large integer from ciphertext (big-endian)
cipher_val = 0
for b in cipher_bytes:
    cipher_val = cipher_val * 256 + b

# count how many base-255 digits we need
cnt = 0
tmp = cipher_val
while tmp > 0:
    tmp //= 255
    cnt += 1

# try every alignment of the key
for start in range(len(key_bytes) - cnt + 1):
    v = cipher_val
    dec_digits = []
    # subtract key (in base-255)
    for i in range(cnt):
        d = (v % 255)
        k = key_bytes[start + cnt - 1 - i]
        dec_digits.append((d - k + 1) % 255)
        v //= 255

    # rebuild the plaintext integer from dec_digits
    m_val = 0
    for i, d in enumerate(dec_digits):
        m_val += d * (255 ** i)

    # convert m_val back to bytes (little-endian)
    m_bytes = b""
    while m_val > 0:
        m_bytes += bytes([m_val % 256])
        m_val //= 256

    # check forward and reversed
    if m_bytes.startswith(b"cs409{"):
        print(m_bytes.decode())
        break
    if m_bytes[::-1].startswith(b"cs409{"):
        print(m_bytes[::-1].decode())
        break
