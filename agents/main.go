package main

import (
	"encoding/binary"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cilium/ebpf/link"
)


func main(){

	// flag variables to set default value at top level and override the program
	// just need to change the items below to change the metadata of the entire go agents
	// serves as cli command in go program
	ifaceName := flag.String("iface", "eth0" , "Network interface to attach XDP program to")
	threshold := flag.Float64("threshold", 20.0, "Packets per second (PPS) threshold to trigger anomaly alert")
	intervalSec := flag.Int("interval" , 2 , "Polling interval in seconds")
	dryRun := flag.Bool("dry-run" , true , "Log anomaly alerts without calling AWS EC2 API")
	flag.Parse()

	
	var objs flowObjects

	// loads the bytecode into linux kernel, runs ebpf verifier
	if err := loadFlowObjects(&objs, nil); err != nil {
		log.Fatalf("loading ebpf objects: %v", err)
	}

	// closing hte kernel file descriptors for the program and map when main() returns
	defer objs.Close()

	// look into OS interface 
	iface, err := net.InterfaceByName(*ifaceName)

	if err != nil {
		log.Fatalf("lookup interface %q: %v" , *ifaceName, err)
	}

	// attach network interface to XDP listener
	l , err := link.AttachXDP(link.XDPOptions{
		Program: objs.CountPackets,
		Interface: iface.Index,
		Flags: link.XDPGenericMode,
	})

	if err != nil {
		log.Fatalf("attaching XDP to %s: %v", *ifaceName, err)
	}

	// detach the xdp program from eth0 when main() exits
	defer l.Close()

	log.Printf("Attached XDP flow counter to %s (press Ctrl+C to stop)...", *ifaceName)
	

	// buffered channel receiving OS stop signals
	sig := make(chan os.Signal, 1)

	// tells Go to send Ctrl+C or SIGTERM into sig instead of killing the process immediately
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)


	// init time variables to count each listener intervals into 2 seconds each
	interval := time.Duration(*intervalSec) * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	prevCounts := make(map[string] uint64)


	for {
		select {

		// runs once every interval timer counts
		case <- ticker.C:

			// init iterator over the kernel's packet_counts BPF hash map
			iter := objs.PacketCounts.Iterate()
			var key uint32
			var val uint64

			// reads each ip source , total packet size from the kernel
			for iter.Next(&key , &val){

			
				// format the source ip to ipv4
				ip:= make(net.IP, 4)
				binary.LittleEndian.PutUint32(ip, key)

				// change it to string
				ipStr := ip.String()

				// saves teh latest total for the next tick
				prev:= prevCounts[ipStr]
				delta := val - prev
				prevCounts[ipStr] = val

				// skips ips that didnt send any new packet 
				if delta == 0{
					continue
				}

				// packets per second for this ip during the window
				pps := float64(delta) / interval.Seconds()

				// logs alert if packet threshold exceeds high level config , different circumstances differ based on high level config, 
				if pps > *threshold {
					log.Printf("[ALERT] src_ip=%15s delta = %d pps=%.1f (threshold=%.1f) dry_run=%v", ipStr, delta, pps , *threshold, *dryRun)
				} else {
					log.Printf("src_ip=%-15s delta=%d pps=%.1f total=%d",
						ipStr, delta, pps, val)
				}

				
			}

			if err := iter.Err(); err != nil {
				log.Printf("map iteration error: %v" , err)
			}

		// event handler for key interruption such as key interruption during program runtime
		case <- sig:
			log.Println("Detaching and exiting...")
			return
		}
	}
}
