from pwn import *

HOST = "0.cloud.chals.io"
PORT = 32320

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


# ===== YOUR CODE BELOW =====


payload = "00"*10000 # TODO: This variable should finally contain the hex-string you want to send
# ===== YOUR CODE ABOVE =====


recvuntil("string: ")
sendline(payload)

for level in range(100):
    recvuntil("c1: ")
    c1 = recvline().strip()

    recvuntil("c2: ")
    c2 = recvline().strip()
    
    recvuntil("c1 or c2: ")

    # ===== YOUR CODE BELOW =====
    # Write code here to decide whether to send c1 or c2
    # The variable c1 (which is of type str) contains the hex-encoded version of c1 returned by the server
    # The variable c2 (which is of type str) contains the hex-encoded version of c2 returned by the server
    

    def is_random(cb):
        return any(cb[i:i+2] == "00" for i in range(0,len(payload)-1,2))

    if is_random(c1):
        guess = 2  # c1 is random, so c2 must be Bob's encryption
    else:
        guess = 1  # c1 is Bob's encryption
    
    # ===== YOUR CODE ABOVE =====

    sendline(f"c{guess}")

recvall()
target.close()
