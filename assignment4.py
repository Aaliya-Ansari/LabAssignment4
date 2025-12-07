print("------Simple RSA Implementation (Without Libraries)----------")


# Step 1: Choose two small prime numbers
p = 17
q = 11

# Step 2: Compute n = p * q
n = p * q  # n = 187

# Step 3: Compute Euler's totient function phi(n) = (p-1)*(q-1)
phi = (p - 1) * (q - 1)  # phi = 160

# Step 4: Choose public exponent e such that 1 < e < phi(n) and gcd(e, phi) = 1
e = 7

# Step 5: Compute private key d such that (d * e) % phi = 1
def mod_inverse(e, phi):
    # Extended Euclidean Algorithm to find modular inverse
    def egcd(a, b):
        if a == 0:
            return (b, 0, 1)
        else:
            g, y, x = egcd(b % a, a)
            return (g, x - (b // a) * y, y)
    g, x, y = egcd(e, phi)
    if g != 1:
        raise Exception('Modular inverse does not exist')
    else:
        return x % phi

d = mod_inverse(e, phi)

# Step 6: Define encryption function
def encrypt(message, e, n):
    return [pow(ord(char), e, n) for char in message]

# Step 7: Define decryption function
def decrypt(cipher, d, n):
    return ''.join([chr(pow(char, d, n)) for char in cipher])

# Step 8: Test the implementation
message = input("enter your name: ")
ciphertext = encrypt(message, e, n)
print("Encrypted:", ciphertext)

decrypted_message = decrypt(ciphertext, d, n)
print("Decrypted:", decrypted_message)


print("---------RSA Implementation using PyCryptodome--------")

# RSA Implementation using PyCryptodome
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP

# Step 1: Generate a 2048-bit RSA key pair
key = RSA.generate(2048)
private_key = key
public_key = key.publickey()

# Step 2: Encrypt a message
message_input = input("Enter the message to encrypt: ")
message = message_input.encode()  # Convert string to bytes
cipher = PKCS1_OAEP.new(public_key)
ciphertext = cipher.encrypt(message)
print("Encrypted (hex):", ciphertext.hex())

# Step 3: Decrypt the message
decipher = PKCS1_OAEP.new(private_key)
decrypted_message = decipher.decrypt(ciphertext)
print("Decrypted:", decrypted_message.decode())



print("----------Digital Signature using RSA and SHA256------------")
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

# Step 1: Generate RSA key pair
key = RSA.generate(2048)
private_key = key
public_key = key.publickey()

# Step 2: Take user input for the original message
original_message_input = input("Enter the message to sign: ")
original_message = original_message_input.encode()  # Convert to bytes

# Step 3: Create a hash of the original message
hash_message = SHA256.new(original_message)

# Step 4: Sign the hash using private key
signature = pkcs1_15.new(private_key).sign(hash_message)
print("Signature (hex):", signature.hex())

# Step 5: Verify signature for the original message
try:
    pkcs1_15.new(public_key).verify(hash_message, signature)
    print("Original message verification: Successful!")
except (ValueError, TypeError):
    print("Original message verification: Failed!")

# Step 6: Take user input for a modified message
modified_message_input = input("Enter a modified message to test verification: ")
modified_message = modified_message_input.encode()  # Convert to bytes

# Step 7: Create hash of modified message and verify signature
hash_modified = SHA256.new(modified_message)
try:
    pkcs1_15.new(public_key).verify(hash_modified, signature)
    print("Modified message verification: Successful!")
except (ValueError, TypeError):
    print("Modified message verification: Failed due to message modification!")
