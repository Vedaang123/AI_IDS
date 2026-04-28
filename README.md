AI-IDS: AI-Driven eBPF Intrusion Detection & Enforcement

A distributed, low-latency Intrusion Detection and Prevention System (IDPS) that leverages eBPF for kernel-level enforcement and osquery for edge-case telemetry.
🚀 The Architecture

The system follows a triple-tiered microservices approach:

    Sensor (osquery): Monitors system events and ships logs over TLS.

    Brain (Python/Flask): Analyzes incoming logs and identifies malicious patterns.

    Enforcer (Go/eBPF): Hooks into the Linux Scheduler (sched_switch) to terminate threats with sub-millisecond latency.

🛠️ Key Features

    Kernel-Level Blocking: Uses bpf_send_signal(9) to terminate processes before they finish a CPU context switch.

    O(1) Enforcement: Threat lookups are performed in high-speed BPF Hash Maps.

    Secure Telemetry: Mutual TLS (mTLS) handshake between the sensor nodes and the central analysis brain.

    Decoupled Logic: The analysis engine (Python) is isolated from the enforcement engine (Go), ensuring system stability.

📁 Repository Structure

    /kernel: C source code for the eBPF programs.

    /brain: Python Flask server for log ingestion and classification.

    /enforcer: Go daemon for loading BPF bytecode and managing kernel maps.

    osquery.flags: Configuration for the TLS-based sensor enrollment.

🚦 Getting Started
1. The Brain
Bash

cd brain && source venv/bin/activate
python3 server.py

2. The Enforcer
Bash

# Generates Go types from C bytecode
go generate ./...
sudo go run .

3. The Sensor
Bash

sudo osqueryd --flagfile=osquery.flags

🧪 Demonstration

When a blacklisted process (e.g., rhythmbox) is initiated:

    osquery detects the execution and POSTs to the Brain.

    The Brain verifies the threat and sends a webhook to the Enforcer.

    The Enforcer updates the BPF kill_map.

    The Kernel triggers sched_switch, sees the PID in the map, and kills the process instantly.
