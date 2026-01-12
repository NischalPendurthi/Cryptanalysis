from pwn import *
from hashlib import sha256
import itertools
import string

HOST = "0.cloud.chals.io"
PORT = 12145
target = process(["python", "./server.py"])
# target = remote(HOST, PORT)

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

def get_proof(index: int) -> tuple[int, list[str]]:
    recvuntil(f"-{DATA_LEN-1}: ")
    sendline(str(index))
    recvuntil("Value: ")
    val = int(recvline().strip())
    recvuntil("Proof: ")
    proof = eval(recvline().strip())
    return val, proof

def verify_merkle_proof(value, index, proof, root_hash, tree_size):
    """Verify a Merkle proof and return intermediate hashes"""
    current_hash = sha256(bytes([value])).digest()
    path_hashes = [current_hash]
    
    # Recreate the path to root
    level_size = tree_size
    idx = index
    
    for sibling_hash in proof:
        sibling_hash_bytes = bytes.fromhex(sibling_hash)
        
        if idx % 2 == 0:  # Current node is left child
            current_hash = sha256(current_hash + sibling_hash_bytes).digest()
        else:  # Current node is right child  
            current_hash = sha256(sibling_hash_bytes + current_hash).digest()
        
        path_hashes.append(current_hash)
        idx //= 2
        level_size //= 2
    
    return path_hashes if current_hash.hex() == root_hash else None

recvuntil("Data Length: ")
DATA_LEN = int(recvline().strip())
recvuntil("Root Hash: ")
ROOT_HASH = recvline().strip()

known = [None] * DATA_LEN

def get_sibling_ranges(index, tree_size):
    siblings = []
    start = 0
    end = tree_size
    cur_index = index
    while end - start > 1:
        print(end,start)
        mid = (start + end) // 2
        if cur_index < mid:
            siblings.append((mid, end))
            end = mid
        else:
            siblings.append((start, mid))
            start = mid
    return siblings

def compute_subtree_hash(start, end, leaves):
    if end - start == 1:
        return sha256(bytes([leaves[start]])).digest()
    mid = (start + end) // 2
    left_h = compute_subtree_hash(start, mid, leaves)
    right_h = compute_subtree_hash(mid, end, leaves)
    return sha256(left_h + right_h).digest()

charset = [ord(c) for c in string.printable]
max_brute_leaves = 4
queried = set()

while None in known and len(queried) < DATA_LEN // 4:
    print("...")
    best_pos = -1
    best_gain = 0
    for pos in range(DATA_LEN):
        if known[pos] is not None:
            continue
        gain = 1  # self
        sib_ranges = get_sibling_ranges(pos, DATA_LEN)
        print("pass1")
        for s_start, s_end in sib_ranges:
            unk_in = [j for j in range(s_start, s_end) if known[j] is None]
            n_unk = len(unk_in)
            if 0 < n_unk <= max_brute_leaves:
                gain += n_unk
        if gain > best_gain:
            best_gain = gain
            best_pos = pos
    if best_pos == -1:
        break
    # query
    val, proof = get_proof(best_pos)
    known[best_pos] = val
    queried.add(best_pos)
    # brute the siblings
    sib_ranges = get_sibling_ranges(best_pos, DATA_LEN)
    for i, (s_start, s_end) in enumerate(sib_ranges):
        target = bytes.fromhex(proof[i])
        unk_pos = [j for j in range(s_start, s_end) if known[j] is None]
        num_unk = len(unk_pos)
        if num_unk > 0 and num_unk <= max_brute_leaves:
            for assign in itertools.product(charset, repeat=num_unk):
                temp = known[:]
                for jj, vv in zip(unk_pos, assign):
                    temp[jj] = vv
                comp = compute_subtree_hash(s_start, s_end, temp)
                if comp == target:
                    known = temp
                    break
            else:
                print(f"No solution for range {s_start}-{s_end}")
                exit(1)

data_bytes = bytes(known)

# verify
computed_root = compute_subtree_hash(0, DATA_LEN, known).hex()
if computed_root != ROOT_HASH:
    print("Error, not matching")
    exit(1)

recvuntil("\nEnter data (in hex): ")
sendline(data_bytes.hex())

target.interactive()