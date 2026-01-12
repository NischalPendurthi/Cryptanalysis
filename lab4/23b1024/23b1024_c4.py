from pwn import *
import hashlib
import ecdsa
import random
from Crypto.Util.number import inverse

HOST = "0.cloud.chals.io"
PORT = 24035

# Uncomment the 'process' line below when you want to test locally, uncomment the 'remote' line below when you want to execute your exploit on the server
# target = process(["python", "./server.py"])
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

def recvall():
    resp = target.recvall().decode()
    print(resp, end='')
    return resp

def point_to_tuple(point):
    return (int(point.x()), int(point.y()))

def tuple_to_point(tup):
    return ecdsa.ellipticcurve.Point(ecdsa.ellipticcurve.CurveFp(ecdsa.NIST256p.curve.p(), ecdsa.NIST256p.curve.a(), ecdsa.NIST256p.curve.b()), tup[0], tup[1])

# -----VARIANT 1-----
recvuntil("Public Key: ")
VARIANT1_PUBKEY = tuple_to_point(eval(recvline().strip()))

# ===== YOUR CODE BELOW =====
# Variables You Have:
#     - VARIANT1_PUBKEY: the public key point used in VARIANT 1 signatures
# Enter the five message (str) you want to get signed in the list 'msgs'

msgs = ["hello"] + ["a"] * 4
# ===== YOUR CODE ABOVE =====

assert len(msgs) == 5
sigs = []
for msg in msgs:
    recvuntil("]: ")
    sendline(msg)
    recvuntil("Signature: ")
    sigs.append(eval(recvline().strip()))
    sigs[-1] = (tuple_to_point(sigs[-1][0]), sigs[-1][1])

recvuntil("Variant 1: ")
challenge_msg_1 = recvline().strip().encode()

# ===== YOUR CODE BELOW =====
# Variables You Have:
#    - VARIANT1_PUBKEY: the public key point used in VARIANT 1 signatures
#    - msgs: the list of messages (str) you had submitted earlier
#    - sigs: list of respective (R, s) VARIANT 1 signatures for each of the messages you had submitted earlier
#    - challenge_msg_1: the message whose VARIANT 1 signature you have to provide
# Set the variable 'R' to the point R of the signature
# Set the variable 's' to the value s of the signature

G = ecdsa.NIST256p.generator
q = G.order()

# Use first signature to recover private key
R1, s1 = sigs[0]
r1 = int(hashlib.sha256(msgs[0].encode() + str(VARIANT1_PUBKEY.x()).encode()).hexdigest(), 16) % q
h1 = int(hashlib.sha256(str(R1.x()).encode() + str(VARIANT1_PUBKEY.x()).encode() + msgs[0].encode()).hexdigest(), 16) % q
privkey1 = ((s1 - r1) * inverse(h1, q)) % q

# Forge signature for challenge message
r_chal = int(hashlib.sha256(challenge_msg_1 + str(VARIANT1_PUBKEY.x()).encode()).hexdigest(), 16) % q
R_chal = r_chal * G
h_chal = int(hashlib.sha256(str(R_chal.x()).encode() + str(VARIANT1_PUBKEY.x()).encode() + challenge_msg_1).hexdigest(), 16) % q
s_chal = (r_chal + h_chal * privkey1) % q

R = R_chal
s = s_chal
# ===== YOUR CODE ABOVE =====

recvuntil(")): ")
sendline(f"({point_to_tuple(R)}, {int(s)})")


# -----VARIANT 2-----
recvuntil("Public Key: ")
VARIANT2_PUBKEY = tuple_to_point(eval(recvline().strip()))

# ===== YOUR CODE BELOW =====
# Variables You Have:
#     - VARIANT2_PUBKEY: the public key point used in VARIANT 1 signatures
# Enter the five message (str) you want to get signed in the list 'msgs'

half_len = 50
first_half = "a" * half_len
msg1 = first_half + "1"
msg2 = first_half + "2" 
msgs = [msg1, msg2] + ["a"] * 3
# ===== YOUR CODE ABOVE =====

assert len(msgs) == 5
sigs = []
for msg in msgs:
    recvuntil("]: ")
    sendline(msg)
    recvuntil("Signature: ")
    sigs.append(eval(recvline().strip()))
    sigs[-1] = (tuple_to_point(sigs[-1][0]), sigs[-1][1])

recvuntil("Variant 2: ")
challenge_msg_2 = recvline().strip().encode()

# ===== YOUR CODE BELOW =====
# Variables You Have:
#    - VARIANT2_PUBKEY: the public key point used in VARIANT 2 signatures
#    - msgs: the list of messages (str) you had submitted earlier
#    - sigs: list of respective (R, s) VARIANT 2 signatures for each of the messages you had submitted earlier
#    - challenge_msg_2: the message whose VARIANT 2 signature you have to provide
# Set the variable 'R' to the point R of the signature
# Set the variable 's' to the value s of the signature

G = ecdsa.NIST256p.generator
q = G.order()

# Use first two signatures to recover private key (nonce reuse attack)
R1, s1 = sigs[0]
R2, s2 = sigs[1]

# Verify we have nonce reuse
if R1 != R2:
    # If not, try other combinations
    for i in range(len(sigs)):
        for j in range(i+1, len(sigs)):
            if sigs[i][0] == sigs[j][0]:
                R1, s1 = sigs[i]
                R2, s2 = sigs[j]
                break

assert R1 == R2, "No nonce reuse found"
R_val = R1

h1 = int(hashlib.sha256(str(R_val.x()).encode() + str(VARIANT2_PUBKEY.x()).encode() + msgs[0].encode()).hexdigest(), 16) % q
h2 = int(hashlib.sha256(str(R_val.x()).encode() + str(VARIANT2_PUBKEY.x()).encode() + msgs[1].encode()).hexdigest(), 16) % q
privkey2 = ((s1 - s2) * inverse(h1 - h2, q)) % q

# Forge signature for challenge message
r_chal = int(hashlib.sha256(challenge_msg_2[:len(challenge_msg_2)//2] + str(privkey2).encode()).hexdigest(), 16) % q
R_chal = r_chal * G
h_chal = int(hashlib.sha256(str(R_chal.x()).encode() + str(VARIANT2_PUBKEY.x()).encode() + challenge_msg_2).hexdigest(), 16) % q
s_chal = (r_chal + h_chal * privkey2) % q

R = R_chal
s = s_chal
# ===== YOUR CODE ABOVE =====

recvuntil(")): ")
sendline(f"({point_to_tuple(R)}, {int(s)})")

target.close()