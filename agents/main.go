package main

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"
	"net/http"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/cilium/ebpf/link"
)

// helper function to call quarantine instance in case if a sudden spike of packet trasmitted is recorded
func quarantineInstance(ctx context.Context , client *ec2.Client, instanceID, quarantineSG string) error{
	_, err := client.ModifyInstanceAttribute(ctx, &ec2.ModifyInstanceAttributeInput {
		InstanceId: aws.String(instanceID),
		Groups: []string{quarantineSG},
	})


	return err
}

// helper function to send alert if critical packet tranmission is seen
func sendAlert(ctx context.Context, client *sns.Client, topicArn , subject , message string) error {
	_, err := client.Publish(ctx, &sns.PublishInput{
		TopicArn: aws.String(topicArn),
		Subject: aws.String(subject),
		Message: aws.String(message),
	})

	return err
}

func main(){

	// flag variables to set default value at top level and override the program
	// just need to change the items below to change the metadata of the entire go agents
	// serves as cli command in go program
	ifaceName := flag.String("iface", "eth0" , "Network interface to attach XDP program to")
	threshold := flag.Float64("threshold", 20.0, "Packets per second (PPS) threshold to trigger anomaly alert")
	intervalSec := flag.Int("interval" , 2 , "Polling interval in seconds")
	instanceId := flag.String("instance_id" , "" , "Used for defining default instance id to be used during runtime, points which ec2 instance we are using to do the metrics")
	quarantine_sg := flag.String("quarantine_sg" , "", "used to specify which security group we are using to do the telemetry")
	region := flag.String("region" , "ap-southeast-1", "specify aws region the ec2 instance is sitting under")
	send_sns_alert := flag.String("sns_alert", "" , "used to send alerts via aws sns to alert user of critical packet transmission")
	dryRun := flag.Bool("dry-run" , true , "Log anomaly alerts without calling AWS EC2 API")
	metricsAddr := flag.String("metrics_addr" , ":2112", "Address to expose Prometheus /metrics")
	flag.Parse()
	// simple go function to startup metrics , listen the ap
	go func(){
		http.Handle("/metrics" , promhttp.Handler())
		log.Printf("Serving Prometheus metrics on %s/metrics.", *metricsAddr)

		if err := http.ListenAndServe(*metricsAddr , nil); err != nil {
			log.Fatalf("Metrics server failed: %v", err)
		}
	}()


	
	// defined variable for  ec2 client in aws sdk
	var ec2Client *ec2.Client
	var snsClient *sns.Client

	

	// if dry run is false , perform checks on instance id and security group params
	if !*dryRun {
		if *instanceId == "" || *quarantine_sg == "" {
			log.Fatal("-instance_id and -quarantine_sg are required when -dry-run=False")
		}

		// load the default config 
		cfg, err := config.LoadDefaultConfig(context.Background(), config.WithRegion(*region))

		if err != nil {
			log.Fatalf("Loading aws config: %v", err )
		}

		ec2Client = ec2.NewFromConfig(cfg)

		if *send_sns_alert != ""{
		snsClient = sns.NewFromConfig(cfg)
		}
	}

	quarantined := false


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

				// added value for prometheus variables to display the metrics to dashboard
				packetsTotal.WithLabelValues(ipStr).Set(float64(val))
				packetPPS.WithLabelValues(ipStr).Set(pps)

				// logs alert if packet threshold exceeds high level config , different circumstances differ based on high level config, 
				if pps > *threshold {
					// start incrementing alerts total in prometheus , same as count in ebpf
					alertsTotal.Inc()
					log.Printf("[ALERT] src_ip=%15s delta = %d pps=%.1f (threshold=%.1f) dry_run=%v", ipStr, delta, pps , *threshold, *dryRun)

					// if dry run is false , perform this telemetry instead
					if !*dryRun && !quarantined {

						// if sns client is not null ( has parameters )
						if snsClient != nil {
						
						alertCtx, cancel := context.WithTimeout(context.Background(), 10 *time.Second)
						subject := fmt.Sprintf("[eBPF] Quarantining %s" , *instanceId)
						msg := fmt.Sprintf("Instance: %s\nSource IP: %s\nDelta: %d\nPPS: %.1f (threshold: %.1f)\nQuarantine SG: %s\nAlert Reason: Suspicious connection", *instanceId, ipStr, delta, pps, *threshold, *quarantine_sg)

						if err := sendAlert(alertCtx, snsClient, *send_sns_alert, subject, msg); err != nil {
							log.Printf("[ERROR] SNS publish failed: %v", err)
						} else {
							log.Printf("[ALERT SENT] Published SNS alert to %s", *send_sns_alert)
						}

						
						cancel()
					}

						

						log.Printf("[ACTION] Quarantining instance %s -> %s", *instanceId, *quarantine_sg)
						if err := quarantineInstance(context.Background(), ec2Client, *instanceId, *quarantine_sg); err != nil {
							log.Printf("[ERROR] quarantine failed: %v", err)
						} else {
							quarantined = true
							// set the quarantine gauge to true
							quarantinedGauge.Set(1)
							log.Printf("[SUCCESS] Instance %s isolated in %s", *instanceId, *quarantine_sg)
						}
					}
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
