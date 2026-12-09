# SecureChat-Web

A small web chat that demonstrates **hybrid encryption**: RSA to exchange a key, AES to encrypt the messages.

- `crypto_utils.py` - all cryptography (RSA-2048 OAEP, AES-256-CBC with random IV, PKCS#7 padding).
- `app.py` - Flask server (the "network"); simulates Alice and Bob.
- `web/` - the browser UI (HTML/CSS/JS). It only displays the chat.

## How it works
1. Bob generates an RSA key pair and sends Alice his public key.
2. Alice generates a random AES-256 key, encrypts it with Bob's public key (RSA-OAEP) and sends it.
3. Bob decrypts it with his private key. Both now share the AES key.
4. Every chat message is encrypted with AES-CBC using a fresh random IV. The packet on the wire is `IV + ciphertext`.

## Run
```
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000

## Self test
```
python crypto_utils.py
```
