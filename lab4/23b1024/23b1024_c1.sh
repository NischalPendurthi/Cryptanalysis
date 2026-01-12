#!/bin/bash

# Decrypt the ciphertext using RSA-OAEP
openssl pkeyutl -decrypt -in cipher.bin -inkey priv.pem -out decrypted.txt -pkeyopt rsa_padding_mode:oaep

# Check if decryption was successful
if [ $? -eq 0 ]; then
    echo "Decryption successful. Flag:"
    cat decrypted.txt
else
    echo "Decryption failed."
    exit 1
fi