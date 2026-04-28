#include <linux/bpf.h>
#include <linux/types.h>     // Add this for u32, u8 definitions
#include <bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);      // Use __u32 (double underscore) for BPF safety
    __type(value, __u8);     // Use __u8 for BPF safety
} kill_map SEC(".maps");

SEC("tp/sched/sched_switch")
int handle_sched_switch(void *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;

    __u8 *block = bpf_map_lookup_elem(&kill_map, &pid);
    if (block && *block == 1) {
        // The Verifier sometimes hates complex strings. 
        // We use a very simple one to pass the check.
        char msg[] = "Killed PID\n";
        bpf_trace_printk(msg, sizeof(msg)); 
        
        bpf_send_signal(9); 
    }
    return 0;
}

char _license[] SEC("license") = "GPL";