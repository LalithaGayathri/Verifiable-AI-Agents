import urllib.request
import json
import socket

nodes = {
    "User (Node 1)": "http://127.0.0.1:8545",
    "Vendor (Node 2)": "http://127.0.0.1:8546",
    "Payment (Node 3)": "http://127.0.0.1:8547",
    "Auditor (Node 4)": "http://127.0.0.1:8548",
}

for name, url in nodes.items():
    try:
        req = urllib.request.Request(
            url,
            data=b'{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}',
            headers={"Content-Type": "application/json", "User-Agent": "curl/8.0"}
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
            block = int(data["result"], 16)
            print(f"[OK] {name} ({url}) -> Block Height: {block}")
    except Exception as e:
        print(f"[FAIL] {name} ({url}) -> {type(e).__name__}: {e}")
