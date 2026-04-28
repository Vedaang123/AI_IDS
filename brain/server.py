import requests
from flask import Flask, request, jsonify

app = Flask(__name__)

# This points to the Go Server we just built above
GO_ENFORCER_URL = "http://127.0.0.1:5000/predictions"

def trigger_enforcement(pid, comm):
    """Sends the malicious PID to the Go Daemon instantly via Webhook"""
    payload = [{
        "pid": str(pid),
        "comm": comm,
        "prediction": 1
    }]
    try:
        # We use a short timeout so the Brain doesn't hang
        requests.post(GO_ENFORCER_URL, json=payload, timeout=0.1)
    except Exception as e:
        print(f"Connection to Go Enforcer failed: {e}")

@app.route('/api/v1/logger', methods=['POST'])
def logger():
    data = request.json
    if not data or 'data' not in data:
        return {"status": "ok"}

    for entry in data['data']:
        stats = entry.get('columns', entry)
        path = str(stats.get('path', '')).lower()
        pid = stats.get('pid')

        if "rhythmbox" in path:
            print(f"!!! THREAT: {path} detected. Triggering Kernel Block.")
            trigger_enforcement(pid, path.split('/')[-1])

    return {"status": "ok"}

@app.route('/api/v1/enroll', methods=['POST'])
def enroll():
    # Osquery looks for a JSON response containing a 'node_key'
    # This key is then used in the headers of all future /logger requests
    return jsonify({
        "node_key": "vjti_secret_node_key_2026",
        "node_invalid": False
    })

@app.route('/api/v1/config', methods=['POST'])
def config():
    print("[+] Sending BPF monitoring configuration to Node...")
    return jsonify({
        "schedule": {
            "vjti_bpf_monitor": {
                # We use the specific BPF table for lower latency
                "query": "SELECT path, pid, cmdline FROM bpf_process_events WHERE path LIKE '%rhythmbox%';",
                "interval": 2
            }
        },
        "options": {
            # This must be true for that table to work!
            "enable_bpf_events": True,
            "verbose": True
        }
    })

if __name__ == '__main__':
    # Use your certs for osquery TLS
    app.run(port=8080, ssl_context=('cert.pem', 'key.pem'))