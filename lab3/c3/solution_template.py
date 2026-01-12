from pwn import *
import time
import os
import time
import statistics
HOST = "0.cloud.chals.io"
PORT = 30216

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


def send_guess(hmac_guess : str) -> int:
    recvuntil("omniscience: ")
    sendline(hmac_guess)
    resp = recvline()
    if "omniscient" in resp:
        recvline()
        return 1
    else:
        return -1


recvuntil("of length ")
msg_len = int(recvuntil(" ")[:-1])

# ===== YOUR CODE BELOW =====
# The variable "msg_len" contains the length of the message that the server is asking for
# Set the message that you want to send to the server (in hex, as str) in the variable "msg"

msg_bytes = os.urandom(msg_len)
msg = msg_bytes.hex()
# ===== YOUR CODE ABOVE =====

recvuntil("in hex): ")
sendline(msg)

# ===== YOUR CODE BELOW =====
# Use the function "send_guess(hmac_guess : str) -> int" to send your guess of the first 10 hexchars of the hmac to the server
#   A return value of -1 indicates that your guess was incorrect
#   A return value of 1 indicates the your guess was correct
hexchars = "0123456789abcdef"
known = ""   # recovered prefix (hex chars)

# number of timing samples per candidate (increase if network is noisy)
pos=0
while pos < 10:
    candidate_times = {}
    for c in hexchars:
        # construct a full-10-char guess: known + candidate + filler
        # filler length = remaining positions after this candidate
        filler = "0" * (9 - pos)
        guess = known + c + filler
        
        t0 = time.time()
        res = send_guess(guess)
        t1 = time.time()
        candidate_times[c]=t1-t0
        # print(t1-t0,pos)
        if(t1-t0-pos>1):
            best_char=c
            break
        # small sleep so server can settle (optional)
        time.sleep(0.02)

        # if server says omniscient (res == 1), we've succeeded early
        if res == 1:
            print(f"Found full prefix early: {guess}")
            known = guess[:pos+1]
            break
        if res == 1:
            break

    # if we already succeeded inside the samples, break out
    if len(known) == pos + 1 and res == 1:
        break
    
    best_time = candidate_times[best_char]
    print(best_time,pos)
    reiter=False
    for _ in range(3):
        filler = "0" * (9 - pos)
        guess = known +  best_char+ filler
        t0 = time.time()
        res = send_guess(guess)
        t1 = time.time()
        candidate_times[best_char]=t1-t0
        if(t1-t0-pos<1):
            reiter=True
            break
    if reiter:
        continue
    else:
        print(f"success for pos {pos}")
    known += best_char
    print(f"[pos {pos}] selected '{best_char}' (median time {best_time:.3f}s); recovered so far: {known}")
    pos+=1

# After loop, verify final 10-char string
final_guess = known
print("Final 10-char guess:", final_guess)
# send final guess to get the flag
send_guess(final_guess)

# ===== YOUR CODE ABOVE =====

target.close()
