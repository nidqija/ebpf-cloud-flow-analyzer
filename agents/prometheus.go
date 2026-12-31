package main


import (
	"github.com/prometheus/client_golang/prometheus"
)



var (
	packetsTotal = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "ebpf_packets_total",
			Help: "Total IPv4 packets observed per source ip",
		},
		[]string{"src_ip"},
	)

	packetPPS = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "ebpf_pps",
			Help: "Current packets per second per source IP",

		},
		[]string{"src_ip"},
	)

	alertsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "ebpf_alerts_total",
			Help: "Total anomaly alerts triggered",
		},
	)

	quarantinedGauge = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "ebpf_quarantined",
			Help :"1 if the instance has been quarantined, 0 otherwise",
		},
	)
)

func init(){
	prometheus.MustRegister(packetsTotal, packetPPS, alertsTotal, quarantinedGauge)
}


