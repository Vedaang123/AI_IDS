This project is a high-performance Intrusion Detection and Prevention System (IDPS) designed for modern Linux environments. It moves beyond traditional user-space monitoring by utilizing Extended Berkeley Packet Filter (eBPF) to enforce security policies directly within the kernel.
🏛️ Theoretical Architecture

The system is built on a Decoupled Microservices Design, ensuring that the heavy lifting of data analysis does not interfere with the mission-critical stability of the kernel enforcement.
1. The Edge Sensor (osquery)

Instead of writing a custom agent, we utilize osquery, an industry-standard instrumentation framework. It treats the operating system as a relational database.

    Mechanism: It captures process events through the Linux audit subsystem or BPF tables.

    Communication: It uses a TLS-based remote enrollment protocol to heartbeat with the "Brain," ensuring all telemetry is encrypted and authenticated.

2. The Analysis Brain (Python/Flask)

This acts as the Control Plane. It is responsible for the "intelligence" of the system.

    Logic: It ingests JSON logs from the sensor, parses process paths and PIDs, and runs them against a threat model (which can be a simple blacklist or a complex Machine Learning classifier).

    Command: Once a threat is confirmed, it "pushes" a command to the Enforcer via a local or remote webhook.

3. The Kernel Enforcer (Go & eBPF)

This is the Data Plane and the most critical component.

    The Hook: It attaches to the sched_switch tracepoint. This tracepoint fires every time the CPU switches from one task to another.

    The Enforcement: It maintains a BPF Hash Map (a high-speed shared memory space between the Go app and the Kernel). If a PID in the map attempts to gain CPU time, the eBPF program calls bpf_send_signal(9) (SIGKILL) to terminate it instantly.

📁 Repository Structure

A clean, modular structure is essential for an eBPF project to manage the boundary between C code (kernel) and Go code (user-space).
Plaintext

.
├── brain/
│   ├── server.py           # Flask logic for TLS enrollment and threat analysis
│   ├── cert.pem            # TLS Certificate for secure sensor communication
│   └── key.pem             # Private Key for TLS
├── enforcer/
│   ├── main.go             # Go daemon that loads BPF code and listens for webhooks
│   └── killer_bpfel.go     # Auto-generated Go types (created by bpf2go)
├── kernel/
│   ├── killer.bpf.c        # The C source code for the eBPF scheduler hook
│   └── headers/            # Necessary Linux kernel headers for compilation
├── osquery.flags           # Configuration file defining the TLS endpoints and BPF settings
├── .gitignore              # Prevents binaries and certs from being committed
└── README.md               # Project documentation and setup guide
