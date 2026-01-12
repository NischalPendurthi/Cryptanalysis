import hashlib
import random




def group_sub(m1: bytes, m2: bytes) -> bytes:
    assert len(m1) == len(m2)
    res = ""
    for i in range(len(m1)):
        res += chr((m1[i]-m2[i] + 128)%128)
    return res
        
with open("ciphertext.enc","rb") as f:
    c=f.read()
for key in range(128):
    key=chr(key).encode()
    for _ in range(1, len(c)):
        key += chr(hashlib.sha256(key).digest()[0]%128).encode()
    msg=group_sub(c,key)
    print(msg)
    if(msg[0:6]=="cs409{"):
        print(msg)
        break
    
