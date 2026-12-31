# eBPF Cloud Flow Analyzer & Automated Anomaly Quarantine

A lightweight, real-time host-based security agent built on AWS that monitors network traffic directly inside the Linux kernel using **eBPF**, exposes live observability metrics to **Prometheus & Grafana**, sends critical alerts via **Amazon SNS**, and automatically isolates a compromised EC2 instance when suspicious activity is detected.

## Overview

Instead of relying on heavy user-space packet capture or expensive managed inspection appliances, this project attaches eBPF hooks directly to the EC2 instance's network interface (`ens5`) to inspect L2/L3/L4 packet metadata with minimal overhead. A Go user-space agent evaluates flows in real time, exposes a `/metrics` endpoint for local **Prometheus + Grafana** observability (with optional **Grafana Loki** log aggregation), ships periodic telemetry to a serverless AWS backend, and automatically quarantines the instance via the AWS EC2 API when a critical anomaly occurs.

## Architecture

```mermaid
flowchart LR
    subgraph EC2["EC2 Instance (Ubuntu 26.04 LTS / Kernel 7.0 + BTF)"]
        NIC["ens5 Network Interface<br/>(XDP / TC Ingress & Egress)"]
        EBPF["eBPF Program (C)<br/>L2/L3/L4 Metadata"]
        MAP["BPF Map / Ring Buffer"]
        AGENT["Go Agent (cilium/ebpf)<br/>Rules & Aggregation"]
        METRICS["HTTP /metrics (:2112)"]
        NIC --> EBPF --> MAP --> AGENT
        AGENT --> METRICS
    end

    subgraph AWS["AWS Control Plane & Serverless Telemetry"]
        SNS["Amazon SNS<br/>(ebpf-agents-alert)"]
        EC2API["EC2 API<br/>(ModifyInstanceAttribute & EBS Snapshot)"]
        SG["Quarantine Security Group<br/>(ebpf-agent-quarantine)"]
        APIGW["API Gateway + Lambda"]
        DDB["DynamoDB<br/>(24–48h TTL)"]
    end

    subgraph OBS["Local Observability Stack (Docker Compose — $0 AWS cost)"]
        PROM["Prometheus (:9090)<br/>Scrapes every 5s"]
        LOKI["Grafana Loki (optional)<br/>Alert & Event Logs"]
        GRAF["Grafana (:3000)<br/>Live Dashboards"]
        PROM --> GRAF
        LOKI --> GRAF
    end

    APP["React Native / Expo<br/>Mobile App"]

    AGENT -- "1. Critical alert (before isolation)" --> SNS
    AGENT -- "2. Critical anomaly" --> EC2API
    EC2API -- "Swap from ebpf_agent_normal" --> SG
    AGENT -- "Flow summary (every 10s)" --> APIGW --> DDB
    PROM -- "HTTP GET /metrics (from my_ip)" --> METRICS
    AGENT -. "Structured JSON logs (optional)" .-> LOKI
    DDB --> APP
    SNS --> APP
```

### Quarantine & Alert Sequence

Because `ebpf-agent-quarantine` blocks **all inbound and outbound traffic**, the agent sends the SNS alert **before** swapping the Security Group:

```mermaid
sequenceDiagram
    participant NIC as ens5 (XDP / TC)
    participant Agent as Go Agent
    participant SNS as Amazon SNS
    participant EC2 as AWS EC2 API
    participant Prom as Prometheus (Local)

    loop Every 5s (Normal Operation)
        Prom->>Agent: GET /metrics (:2112)
        Agent-->>Prom: ebpf_pps, ebpf_packets_total, ebpf_alerts_total
    end

    NIC->>Agent: Packet burst exceeds PPS threshold
    Agent->>SNS: Publish alert (10s timeout)
    SNS-->>Agent: Alert delivered (email / push)
    Agent->>EC2: ModifyInstanceAttribute (swap to ebpf-agent-quarantine)
    EC2-->>Agent: Instance isolated (0 ingress / 0 egress)
    Prom-xAgent: GET /metrics (blocked — target shows DOWN)
```

## How It Works

### 1. Kernel-Space Monitoring
- An eBPF program (`agents/ebpf/flow.c`) attaches to the EC2 instance's network interface (`ens5`) via **XDP** (and **TC** for both ingress and egress as the analyzer expands to outbound monitoring).
- Inspects L2/L3/L4 packet metadata—IPs, ports, protocols, TCP flags, and byte/packet rates—and records data in BPF maps / ring buffers.

### 2. User-Space Agent
- A Go agent (`agents/main.go`) powered by [`cilium/ebpf`](https://github.com/cilium/ebpf) uses `bpf2go` + Go's `//go:embed` to ship both the compiled Go code and eBPF bytecode in **one single binary**.
- Evaluates live packet-per-second (PPS) rates against a configurable `-threshold` (and extends to port scans, SYN floods, and unusual outbound bursts).

### 3. Automated Quarantine & Alerts
- When a critical anomaly triggers with `-dry-run=false`:
  1. Publishes a critical notification to **Amazon SNS** (`ebpf-agents-alert`) *before* cutting off outbound traffic.
  2. Calls the AWS EC2 API (`ec2:ModifyInstanceAttribute`) using its least-privilege IAM instance profile (`ebpf-agent-profile`) to swap the instance from `ebpf_agent_normal` into the zero-ingress/zero-egress `ebpf-agent-quarantine` security group.
  3. Can optionally trigger an **EBS volume snapshot** for forensic preservation.

### 4. Telemetry & Mobile Client
- Flow summaries are pushed to **API Gateway + AWS Lambda** and stored in **DynamoDB** with a **24–48h TTL** to keep storage minimal.
- A **React Native / Expo** mobile app displays live flow summaries alongside push alerts from SNS.

### 5. Observability Stack (Prometheus, Grafana & Loki)
- **Pull-based metrics (`Prometheus`):** The Go agent exposes a lightweight `GET /metrics` HTTP endpoint on port `2112` (restricted to `var.my_ip` in `ebpf_agent_normal`). Prometheus scrapes metrics such as `ebpf_packets_total`, `ebpf_pps`, `ebpf_alerts_total`, and `ebpf_quarantined` every 5 seconds.
- **Dashboards (`Grafana`):** Visualizes live traffic spikes, alert counts, and instance quarantine status (when the instance is isolated, Prometheus marks the scrape target `DOWN`).
- **Logs (`Grafana Loki`, optional):** Stores structured JSON alert/event logs (`[ALERT]`, `[ACTION]`, `[SUCCESS]`) so anomalies can be searched and correlated with traffic graphs in Grafana.
- **Zero extra AWS cost:** Prometheus, Grafana, and Loki run **locally via Docker Compose** instead of consuming RAM on the `t3.micro` / `t4g.nano` EC2 instance.

## Tech Stack

| Layer | Technology |
| --- | --- |
| Kernel Monitoring | eBPF (C), XDP / TC hooks, BPF Maps / Ring Buffer |
| User-Space Agent | Go, `cilium/ebpf`, `bpf2go` + `//go:embed`, AWS SDK for Go v2 (`ec2`, `sns`) |
| Infrastructure as Code | OpenTofu (`infra/`) |
| Compute | AWS EC2 — Ubuntu 26.04 LTS (Linux Kernel 7.0 with BTF), `t4g.nano` or `t3.micro` |
| Network & Isolation | AWS VPC (public subnet), Security Groups (`ebpf_agent_normal`, `ebpf-agent-quarantine`), IAM |
| Forensics & Alerting | AWS EBS Snapshots, Amazon SNS (`ebpf-agents-alert`) |
| Observability (Local) | Prometheus, Grafana, Grafana Loki (optional), Docker Compose |
| Telemetry Backend | Amazon API Gateway, AWS Lambda, Amazon DynamoDB (24–48h TTL) |
| Mobile Client | React Native / Expo |

## Cost-Efficient Setup

This project is designed to keep incremental AWS spend under **~$1/month** during development:

- **Public subnet deployment:** Places the EC2 instance directly in a public subnet to avoid the ~$32–$40/month cost of a NAT Gateway.
- **Minimal instance sizing:** Uses `t4g.nano` (ARM64) or `t3.micro` running **Ubuntu 26.04 LTS** (Linux Kernel 7.0 with BTF ready).
- **Local observability stack:** Runs Prometheus, Grafana, and Loki locally in Docker Compose (**\$0** extra AWS cost).
- **Short retention:** DynamoDB items expire automatically via a **24–48h TTL**, and SNS stays well inside the Always Free tier.
- **Tear down when idle:** Run `tofu destroy` after dev/test sessions so you only pay for active hours.

## Project Structure

```text
ebpf-network-project/
├── agents/
│   ├── ebpf/
│   │   └── flow.c       # eBPF C program (XDP packet counter)
│   ├── gen.go           # bpf2go code generation directive
│   ├── go.mod
│   ├── go.sum
│   └── main.go          # Go agent (monitoring, SNS alert, EC2 quarantine)
├── infra/
│   ├── main.tf          # Security groups & EC2/VPC lookups
│   ├── iam.tf           # Least-privilege IAM role, policy & instance profile
│   └── sns.tf           # SNS alert topic & email subscription
├── monitoring/          # (Planned) Docker Compose for Prometheus, Grafana & Loki
└── README.md
```

> As the project grows, backend Lambda handlers and the React Native / Expo mobile client will live in dedicated directories alongside `agents/`, `infra/`, and `monitoring/`.

## Development Workflow

- **Infrastructure (Windows/PowerShell or WSL):** Manage security groups (`ebpf_agent_normal`, `ebpf-agent-quarantine`), IAM roles/policies, SNS, API Gateway, and DynamoDB with **OpenTofu**.
- **Agent & eBPF compilation (Linux / WSL2):** Edit `agents/ebpf/flow.c`, regenerate bindings with `go generate ./...`, and compile a single static binary for EC2.
- **Observability (Local Docker Compose):** Run Prometheus + Grafana (+ optional Loki) locally to scrape `:2112/metrics` without adding load to the EC2 instance.

### 1. Infrastructure Lifecycle (OpenTofu)

Create `infra/terraform.tfvars` (ignored by Git):

```hcl
my_ip       = "<YOUR_PUBLIC_IP>/32"
alert_email = "<YOUR_EMAIL>"
```

Then from `infra/`:

```powershell
cd infra
tofu init
tofu plan
tofu apply
```

When you are finished testing, tear everything down to minimize costs:

```powershell
tofu destroy
```

### 2. Generate, Build & Run the Agent

Generate eBPF bindings (in WSL2 / Linux):

```bash
cd agents
go generate ./...
```

Cross-compile for EC2 (`amd64` for `t3.micro`, `arm64` for `t4g.nano`) and upload:

```powershell
cd agents
$env:GOOS = "linux"; $env:GOARCH = "amd64"
go build -o ebpf-agent .
scp -i ..\ebpf-dev-key.pem .\ebpf-agent ubuntu@<EC2_PUBLIC_IP>:~/
```

Run in **dry-run** mode first, then enable automated SNS alerting + quarantine:

```bash
# Dry run (logs alerts only, does not call AWS)
sudo ~/ebpf-agent -iface ens5 -threshold 10 -dry-run=true

# Live mode (publishes SNS alert, then swaps to quarantine SG)
sudo ~/ebpf-agent \
  -iface ens5 \
  -threshold 10 \
  -instance_id <EC2_INSTANCE_ID> \
  -quarantine_sg <QUARANTINE_SG_ID> \
  -sns_alert <SNS_TOPIC_ARN> \
  -region ap-southeast-1 \
  -dry-run=false
```
