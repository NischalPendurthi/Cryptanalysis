#!/bin/bash

MESSAGE="Mac&Hash ft. openssl"
KEY="d8dc449d682400190364514ca7c77803"
IV="a364c513f99691f96e5c911ce5187f11"

echo -n "$MESSAGE" > message.txt

MAC1=$(openssl dgst -sha256 -mac hmac -macopt hexkey:$KEY message.txt | awk '{print $NF}' | tr 'a-f' 'A-F')
MAC2=$(openssl mac -in message.txt -macopt hexkey:$KEY -cipher AES-128-CBC CMAC)
MAC3=$(openssl mac -in message.txt -macopt hexkey:$KEY -macopt hexiv:$IV -cipher AES-128-GCM GMAC)

echo "cs409{$MAC1_$MAC2_$MAC3}"
cs409{95C1019640C7EBED98E9F30C835F95279F2201393352E1E5F48C75567B65DA92_5AF8912FF52AA094C492F07C319FFE48_813AA9D17A11C2913C643FC4AFD9D5D2}