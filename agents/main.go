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
	ifaceName := flag.String("iface", "eth0" , "Network interface to attach XDP program to")
	flag.Parse()

	var objs flowObjects

	if err := loadFlowObjects(&objs, nil); err != nil {
		log.Fatalf("loading ebpf objects: %v", err)
	}

	defer objs.Close()

	iface, err := net.InterfaceByName(*ifaceName)

	if err != nil {
		log.Fatalf("lookup interface %q: %v" , *ifaceName, err)
	}

	l , err := link.AttachXDP(link.XDPOptions{
		Program: objs.CountPackets,
		Interface: iface.Index,
	})

	if err != nil {
		log.Fatalf("attaching XDP to %s: %v", *ifaceName, err)
	}

	defer l.Close()

	log.Printf("Attached XDP flow counter to %s (press Ctrl+C to stop)...", *ifaceName)
	

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()



	for {
		select {
		case <- ticker.C:
			iter := objs.PacketCounts.Iterate()
			var key uint32
			var val uint64

			for iter.Next(&key , &val){
				ip:= make(net.IP, 4)
				binary.LittleEndian.PutUint32(ip, key)
				log.Printf("src_ip=%-15s packets=%d" , ip.String(), val)
			}

			if err := iter.Err(); err != nil {
				log.Printf("map iteration error: %v" , err)
			}

		case <- sig:
			log.Println("Detaching and exiting...")
			return
		}
	}
}
