#!/bin/bash
# Nischal - 23b1024
# Challenge 1

# Decrypt the ciphertext using AES-128-CBC with key and IV from respective files
openssl enc -aes-128-cbc -d -in ciphertext.bin -out decrypted_output.txt \
    -K "$(< key.hex)" \
    -iv "$(< iv.hex)"

# Notify user of completion
echo "Decryption process finished. Output saved to decrypted_output.txt"