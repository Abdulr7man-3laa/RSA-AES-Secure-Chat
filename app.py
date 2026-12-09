"""
app.py - Secure Chat (AES + RSA) with a web UI.

Python (Flask) does ALL the cryptography using crypto_utils.py.
The browser (HTML/CSS/JS) only displays the chat.

Run:   python app.py      Link to test:  http://127.0.0.1:5000
"""
from flask import Flask, jsonify, render_template, request

import crypto_utils as cu

app = Flask(__name__, template_folder="web", static_folder="web", static_url_path="/static")

state = {}


def reset():
    state.clear()
    state.update(ready=False, log=[], wire=[], keys={})


def log(text):
    state["log"].append(text)


reset()


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/handshake")
def handshake():
    """RSA handshake: Alice and Bob agree on a shared AES key."""
    reset()

    # 1) Bob creates an RSA key pair
    bob_private, bob_public = cu.generate_rsa_keypair()
    log("1. Bob generates an RSA key pair (2048-bit). The private key never leaves Bob.")

    # 2) Bob sends his public key to Alice
    log("2. Bob sends his PUBLIC key to Alice (safe: it can only encrypt).")

    # 3) Alice creates a random AES key
    alice_aes = cu.generate_aes_key()
    log("3. Alice generates a random AES-256 key.")

    # 4) Alice encrypts the AES key with Bob's public key
    encrypted_key = cu.rsa_encrypt(bob_public, alice_aes)
    log("4. Alice encrypts the AES key with Bob's public key (RSA-OAEP) and sends it.")
    log("   On the wire: " + encrypted_key.hex()[:56] + "...")

    # 5) Bob decrypts it with his private key
    bob_aes = cu.rsa_decrypt(bob_private, encrypted_key)
    log("5. Bob decrypts it with his private key. Both now share the same AES key.")
    log("   (An eavesdropper only saw the encrypted key, so he cannot read the chat.)")

    state["keys"] = {"alice": alice_aes, "bob": bob_aes}
    state["ready"] = True
    return jsonify(ok=True)


@app.post("/api/send")
def send():
    data = request.get_json(force=True)
    sender = data.get("sender")
    text = (data.get("text") or "").strip()
    if not state["ready"] or sender not in state["keys"] or not text:
        return jsonify(ok=False, error="handshake not done or bad input"), 400

    # Encrypt with AES-CBC using the sender's key. Result = IV + ciphertext
    packet = cu.aes_encrypt(state["keys"][sender], text)
    state["wire"].append({"id": len(state["wire"]) + 1, "from": sender, "packet": packet})
    return jsonify(ok=True)


@app.get("/api/state")
def get_state():
    messages = []
    for m in state["wire"]:
        packet = m["packet"]
        messages.append({
            "id": m["id"],
            "from": m["from"],
            "iv": packet[:16].hex(),          # The IV (this is not a secret)
            "cipher": packet[16:].hex(),      # What someone watching the network can see
            # Each person decrypts the message with their own key
            "alice_sees": cu.aes_decrypt(state["keys"]["alice"], packet),
            "bob_sees": cu.aes_decrypt(state["keys"]["bob"], packet),
        })
    return jsonify(ready=state["ready"], log=state["log"], messages=messages)


if __name__ == "__main__":
    app.run(debug=False, port=5000)
