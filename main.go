//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang killer kernel/killer.bpf.c -- -I../headers -I/usr/include/x86_64-linux-gnu
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// Prediction represents the JSON structure received from the Python Brain
type Prediction struct {
	PID        string `json:"pid"`        // PID as string
	Comm       string `json:"comm"`       // process name
	Prediction int    `json:"prediction"` // 1 = malicious, 0 = benign
}

// Global reference for the eBPF map
var killMap *ebpf.Map

func main() {
	log.Println("--- VJTI AI-IDS Enforcer Starting ---")

	// 1. Remove memlock limits so eBPF maps/programs can load into the kernel
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal("[ERROR] Removing memlock limit:", err)
	}

	// 2. Load the compiled eBPF objects (generated via go generate)
	objs := killerObjects{}
	if err := loadKillerObjects(&objs, nil); err != nil {
		log.Fatalf("[ERROR] Loading eBPF objects: %v", err)
	}
	defer objs.Close()
	killMap = objs.KillMap

	// 3. Attach the program to the sched_switch tracepoint
	// This ensures the kernel checks our map on every CPU context switch
	tp, err := link.Tracepoint("sched", "sched_switch", objs.HandleSchedSwitch, nil)
	if err != nil {
		log.Fatalf("[ERROR] Attaching sched_switch tracepoint: %v", err)
	}
	defer tp.Close()

	log.Println("[+] eBPF Program attached to Scheduler.")
	log.Println("[+] Listening for Brain triggers on http://localhost:5000/predictions")

	// 4. Setup the HTTP server to receive pushes from the Python Brain
	http.HandleFunc("/predictions", predictionsHandler)
	go func() {
		if err := http.ListenAndServe(":5000", nil); err != nil {
			log.Fatalf("[ERROR] HTTP server failed: %v", err)
		}
	}()

	// 5. Graceful shutdown handler
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop

	log.Println("\n[!] Shutting down Enforcer and detaching from Kernel...")
}

// predictionsHandler processes incoming threats from the Python script
func predictionsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var predictions []Prediction
	if err := json.NewDecoder(r.Body).Decode(&predictions); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	for _, p := range predictions {
		// Only act if the ML model marks it as malicious
		if p.Prediction == 1 {
			pidInt, err := strconv.Atoi(p.PID)
			if err != nil {
				log.Printf("[-] Invalid PID received: %s", p.PID)
				continue
			}

			pid := uint32(pidInt)
			value := uint8(1) // Flag to indicate blocking in the eBPF map

			// Update the Kernel Map instantly
			if err := killMap.Update(&pid, &value, ebpf.UpdateAny); err != nil {
				log.Printf("[-] Failed to update Kernel Map for PID %d: %v", pid, err)
			} else {
				log.Printf("[BLOCK] Injected PID %d (%s) into Scheduler Blacklist.", pid, p.Comm)

				// Optional: Immediate user-space kill as a backup
				// syscall.Kill(int(pid), syscall.SIGKILL)
			}
		}
	}

	w.WriteHeader(http.StatusOK)
	w.Write([]byte("Acknowledged"))
}
