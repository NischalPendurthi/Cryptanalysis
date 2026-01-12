from Crypto.Random import get_random_bytes
from Crypto.Util.strxor import strxor

with open("ciphertext1.enc","rb") as f:
    c1=f.read()
with open("ciphertext2.enc","rb") as f:
    c2=f.read()
res=strxor(c1,c2)

msg1="cs409{"
msg2=""
key=""
for i in range(len(msg1)):
    k=c1[i]^ord(msg1[i])
    msg2+=chr(c2[i]^k)
    
print(msg2)

msg2="Cryptanalysis"
msg1=""
for i in range(len(msg2)):
    k=c2[i]^ord(msg2[i])
    msg1+=chr(c1[i]^k)
print(msg1)
msg2=""
msg1="cs409{one_time_pad"
for i in range(len(msg1)):
    k=c1[i]^ord(msg1[i])
    msg2+=chr(c2[i]^k)
    
print(msg2)

msg2="Cryptanalysis frequently "
msg1=""
for i in range(len(msg2)):
    k=c2[i]^ord(msg2[i])
    msg1+=chr(c1[i]^k)
print(msg1)

msg2=""
msg1="cs409{one_time_pad_key_reuse"
for i in range(len(msg1)):
    k=c1[i]^ord(msg1[i])
    msg2+=chr(c2[i]^k)
    
print(msg2)

msg2="Cryptanalysis frequently involves "
msg1=""
for i in range(len(msg2)):
    k=c2[i]^ord(msg2[i])
    msg1+=chr(c1[i]^k)
print(msg1)

msg2=""
msg1="cs409{one_time_pad_key_reuse_compromise"
for i in range(len(msg1)):
    k=c1[i]^ord(msg1[i])
    msg2+=chr(c2[i]^k)
    
print(msg2)

msg2="Cryptanalysis frequently involves statistical"
msg1=""
for i in range(len(msg2)):
    k=c2[i]^ord(msg2[i])
    msg1+=chr(c1[i]^k)
print(msg1)

msg2=""
msg1="cs409{one_time_pad_key_reuse_compromises_security"
for i in range(len(msg1)):
    k=c1[i]^ord(msg1[i])
    msg2+=chr(c2[i]^k)
    
print(msg2)

msg2="Cryptanalysis frequently involves statistical attacks"
msg1=""
for i in range(len(msg2)):
    k=c2[i]^ord(msg2[i])
    msg1+=chr(c1[i]^k)
print(msg1)

print(msg1 , msg2)            
    


