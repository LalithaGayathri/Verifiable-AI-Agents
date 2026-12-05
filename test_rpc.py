import urllib.request
import json

req = urllib.request.Request(
    "http://127.0.0.1:8545",
    data=b'{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}',
    headers={
        "Content-Type": "application/json",
        "User-Agent": "curl/8.0"
    }
)
try:
    with urllib.request.urlopen(req, timeout=3) as resp:
        print("Success! Response:", resp.read().decode())
except Exception as e:
    print("Error:", type(e), e)
