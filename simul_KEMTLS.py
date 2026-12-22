# -*- coding: utf-8 -*-

import os, hashlib, random, time, sys
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

# functions for ML-KEM
# H function for first hash SHA3-256
def H(data):
    return hashlib.sha3_256(data).digest()
# G function for second hash SHA3-512
def G(data):
    return hashlib.sha3_512(data).digest()
# Allow user to help generate message m by inputting text
# As this is a simulation, it's not real crypto
def gen_m(text):
    user_rand = random.Random(text)
    return user_rand.randbytes(32)

def keygen():
    # start with seeds, d and z
    d = os.urandom(32)
    z = os.urandom(32)
    # generate decapsulation key using MLKEM lib passing catted seeds d, z
    dk = MLKEM768PrivateKey.from_seed_bytes(d + z)
    # generate encaps key from decaps key
    ek = dk.public_key()
    return ek, dk

#def simul_mask(ek, n):
    # function simulates encryption, ek is encaps key and n is for length
#    return hashlib.shake_256(ek).digest(n)

#def simul_encrypt(ek, m, r):
    # XOR is a simulation replacement for Lattice Math
    #mask = simul_mask(ek, len(m))
    #c2 = bytes(m_byte ^ mask_byte for m_byte, mask_byte in zip(m, mask))
    #c1 = hashlib.shake_256(ek + r).digest(16)
    #return c1 + c2
    #
    

#def simul_decrypt(ek, dk, c):
    # take ek as an arg to make the simulation work, 
    # real decaps pulls ek out of dk
#    mask = simul_mask(ek, 32)
#    return bytes(m_byte ^ mask_byte for m_byte, mask_byte in zip(c[16:], mask))

def encaps(ek):
    #ans =  input(
    #    "Would you like to seed the encaps generation? (Y/N)"
    #).strip().lower()
    #if (ans == "y"):
    #    user_text = input("Enter random text to seed the message: ")
    #    # Generate random msg m from user input
    #    m = gen_m(user_text)
    #elif(ans == "n" ):
    #    m = gen_m("")
    #else:
    #    print("User input error.")
    #    sys.exit(1)
    # Next we hash fingerprint concatenated with msg m
    #Kr_raw = G(m + H(ek))
    # Get shared key K from first 32 bytes of Kr_raw
    #K = Kr_raw[:32]
    # Get r aka coins from last 32 bytes of Kr_raw
    #r = Kr_raw[32:]
    # Get ciphertext from encrypting ek, m, and r
    #c = simul_encrypt(ek, m, r)
    # r was used to encrypt, it gets discarded and not returned
    #
    # Use MLKEM768PrivateKey to gen K and c
    K, c = ek.encapsulate()
    return K, c

def decaps(dk, c):    
    # start by decrypting to get bytes, m_prime is a decrypted m
    #m_prime = b"\x00"
    ans = input(
        "Would you like to simulate an attack? (Y/N) "
    ).strip().lower()
    #if (ans == "y"):
    #    m_prime = b"\xff" * 32
    #elif (ans == "n"):
    #    m_prime = simul_decrypt(ek, dk, c)
    #else:
    #    print("Error with m_prime.")
    #    sys.exit(1)
    #
    if (ans == "y"):
        c = b"\xff" * 1088
    elif (ans == "n"):
        return
    else:
        print("Error with c.")
        sys.exit(1)
    #
    # get K and r using m_prime
    #Kr_raw = G(m_prime + H(ek))
    # Get shared key K from first 32 bytes of Kr_raw
    #K = Kr_raw[:32]
    # Get r aka coins from last 32 bytes of Kr_raw
    #r = Kr_raw[32:]
    # decpas then checks to see if the msg m is correct, if not, return
    # fake key to prevent leakage attacks
    #
    # decrypt using MLKEM768Privatekey
    #
    return dk.decapsulate(c)        
    #if simul_encrypt(ek, m_prime, r) != c:
    #    fake_key = G(b"Potential attack, this is a fake key.")
    #    return fake_key[:32]
    #else:
    #    return K

# Functions for AESGCM
def initAES(keyA, keyB):
    client_aesbinding = AESGCM(keyA)
    server_aesbinding = AESGCM(keyB)
    return client_aesbinding, server_aesbinding

def encryptAES(aesbinding, nonce, cleartext):
    return aesbinding.encrypt(nonce, cleartext.encode(), None)

def decryptAES(aesbinding, nonce, ciphertext):
    return aesbinding.decrypt(nonce, ciphertext, None).decode()

# Functions for X25519


# Main program
# start by generating encaps and decaps keys
 
# Simulate server contact with button to contact server
input("Press any key to initiate the server connection.")
# Info user that encap and decap keys are being created
print("Preparing to connect to server, generating encapsulation "
       "and decapsulation keys")
# Generate simulated encapsulation and decapsulation keys
ek, dk = keygen()
for i in range(5):
    print(". ", end="")
    time.sleep(1)

# Show encap key to user
print("Client will send encaps key to the server:")
pub_bytes = ek.public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw
    )
print(f"ek Fingerprint:{hashlib.sha256(pub_bytes).hexdigest()[:16]}")
print(" ")
# Ask if they want to see the decap key, but ssshhhh it's secret
# NOT IMPLEMENTED - TODO
time.sleep(3)
# Bring up graphic of server receiving encap key
# NOT IMPLEMENTED - TODO
print("Server receives encaps key and generates m, r, and K")
time.sleep(2)
# Focus on server and put client in background
# NOT IMPLEMENTED - TODO

# Call encaps to generate K and c
server_K, c = encaps(ek)

print("We have now generated both the shared key on the server side and"
      " the coins, r.")
print("Here is the server derived key K: ")
print(server_K)
print(" ")
time.sleep(3)
#
print("Server sends ciphertext, which is m encrypted with the "
      "encaps key back to client.")
print(" ")
time.sleep(2)
print("Client receives server hello with encrypted ciphertext.")
print("Client decrypts m using decaps key.")
print(" ")
client_K = decaps(dk, c)
time.sleep(3)
print("Now we check if the client key matches the server key above.")
print("This is the client key K: ")
print(" ")
print(client_K)
print(" ")
if server_K == client_K:
    print("The keys match. Now we can enable symmetric encryption.")
else:
    print("The keys don't match. ML-KEM sends a fake key.")
print(" ")
# Start symmetric encryption
while (input("Press 'y' to transmit data with asymmetric encryption now. ")
       == "y"):
    client_aesbinding, server_aesbinding = initAES(client_K, server_K)
    print(" ")
    print("The AESGCM tunnel has been established using the shared key.")
    print("Per the spec, there is a sender key and a receiver key derived "
          "from the shared key K.")
    time.sleep(2)
    msg = input("Type the message you would like to send: ")
    # In real TLS, the implementation creates nonces and tracks them
    # to ensure there is no duplication etc, we just create a new one
    # each time we go through the loop
    print("First, we need a nonce. Let's generate one.")
    nonce = os.urandom(32)
    print("Here is the nonce: ", nonce)
    print("Next we generate the ciphertext using AESGCM")
    ciphertext = encryptAES(client_aesbinding, nonce, msg)
    time.sleep(3)
    print("Here is the ciphertext being sent to the server: ", ciphertext)
    print("Now decrypting the message on the server side.")
    time.sleep(3)
    try:
        cleartext = decryptAES(server_aesbinding, nonce, ciphertext)
    except InvalidTag:
        print("Decryption Error: Invalid Key")
        sys.exit(1)
    print("Here is the cleartext message decrypted by the server: " + cleartext)
    

# Announce to user that function H is running where m is hashed with SHA3-256
# show user resulting fingerprint, then offer next button
# show how fingerprint is contatenated with message m graphically and then
#    run through G which is hash SHA3-512 
# show user 64 byte output and how it's separated with shared key stored
#    in memory and 2nd part (r) is passed to KEM algo with encap key
#    to encrypt (m)
# the result sent as server hello back to client
# show client in foreground again and how it receives encrypted message
# Client pulls decap key out of memory to decrypt message (m)
# Client runs H SHA3-256 on (m) to get its own copy of fingerprint
# Client runs G SHA3-512 on contatenation just like server did, show graphics
# Result is 64 bytes, first 32 is pulled out as shared key
# second section of 32 bytes is used as randomness plus encaps key 
#    to encypt the (m) the client with the KEM algo using the encap key
#    as a check to make sure the ciphertext was correct by comparing the newly
#    encrypted m with the original ciphertext received from the server  