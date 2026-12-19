from flask import Flask, jsonify
import hashlib
app=Flask(__name__)
@app.route('/')
def i():
    h=b'x'
    for _ in range(200): h=hashlib.sha256(h).digest()
    return jsonify(ok=True,h=h.hex())
