#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// ethernet protocol ID for ipv4
#define ETH_P_IP 0x0800


// struct to map kernel space ( c lang ) and user space ( go )
struct {
    __uint(type , BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key,__u32);
    __type(value,__u64);
    
} packet_counts SEC(".maps");


// attach this function to xdp hook on the network interface
SEC("xdp")

// function to count packets being transmitted in an instance
int count_packets(struct xdp_md *ctx){

    // points to start and end of a data packet buffer being transmitted
    void *data = (void *)(long) ctx->data;
    void *data_end = (void *)(long) ctx-> data_end;


    // parse ethernet header to do checking
    struct ethhdr *eth = data;

    // verify if ethernet header has reached the end of the buffer data
    if((void *)(eth + 1) > data_end){
        return XDP_PASS;
    }

    // if the protocol of the packet is not IPV4 , ignore and return
    if(eth -> h_proto != bpf_htons(ETH_P_IP)){
        return XDP_PASS;
    }

    // parse any ipv4 packet header
    struct ipdhr *ip = (void *)(eth + 1);
    

    // check if the the ipv4 packet header has reached the end of packet header data
    if((void *)(ip + 1) > data_end){
        return XDP_PASS;
    }

        // extract the source ip from the ipv4 packet
        __u32 src_ip = ip->saddr;

        // increment the counter of the packet extracted in the bpf map
        __u64 *count = bpf_map_lookup_elem(&packet_counts, &src_ip);

        
        // check the count in the packet , to ensure that there are no ongoing writes
        if (count){
            // increment so concurrent CPU cores dont overwrite each other's count
            __sync_fetch_and_add(count , 1);
        } else {

            // init the count by 1 as a value initializer
            // this is only for any new ip being extracted
            __u64 init_val = 1;

            // update the new ip count to bpf map
            bpf_map_update_elem(&packet_counts, &src_ip, &init_val, BPF_ANY);
        }

        // let the packet continue normal up the linux network stack
        return XDP_PASS;
    
}

// required by the eBPF verifier to access GPL-only BPF helper function
char LICENSE[] SEC("license") = "GPL";