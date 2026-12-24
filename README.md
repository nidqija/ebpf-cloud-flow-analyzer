# eBPF Cloud Flow Analyzer & Automated Anomaly Quarantine

A lightweight, real-time host-based security agent built on AWS that monitors network traffic directly inside the Linux kernel using **eBPF** and automatically isolates a compromised EC2 instance when suspicious activity is detected.

## Overview

Instead of relying on heavy user-space packet capture or expensive managed inspection appliances, this project attaches eBPF hooks directly to the EC2 instance's network interface (`ens5`) to inspect L2/L3/L4 packet metadata with minimal overhead. A Go user-space agent evaluates flows in real time, ships periodic telemetry to a serverless AWS backend, and can automatically quarantine the instance via the AWS EC2 API if a critical anomaly occurs.

## Architecture

```mermaid
flowchart LR
    subgraph EC2["EC2 Instance (Ubuntu 26.04 LTS / Kernel 7.0 + BTF)"]
        NIC["ens5 Network Interface<br/>(TC Ingress/Egress + XDP)"]
        EBPF["eBPF Program (C)<br/>L2/L3/L4 Metadata"]
        RB["Ring Buffer"]
        AGENT["Go Agent (cilium/ebpf)<br/>Rules & 10s Aggregation"]
        NIC --> EBPF --> RB --> AGENT
    end

    subgraph AWS["AWS Control Plane & Serverless Telemetry"]
        EC2API["EC2 API<br/>(ModifyInstanceAttribute & EBS Snapshot)"]
        SG["Quarantine Security Group<br/>(ebpf-agent-quarantine)"]
        SNS["Amazon SNS<br/>Critical Alerts"]
        APIGW["API Gateway + Lambda"]
        DDB["DynamoDB<br/>(24–48h TTL)"]
    end

    APP["React Native / Expo<br/>Mobile App"]

    AGENT -- "Critical anomaly" --> EC2API
    EC2API -- "Swap from ebpf-agent-normal" --> SG
    AGENT -- "Critical alert" --> SNS
    AGENT -- "Flow summary (every 10s)" --> APIGW --> DDB
    DDB --> APP
    SNS --> APP
```

## How It Works

### 1. Kernel-Space Monitoring
- An eBPF program attaches to the EC2 instance's network interface (`ens5`) via **XDP / TC hooks**.
- **TC (Traffic Control)** is used for both **ingress and egress** so inbound and outbound traffic are captured.
- Inspects L2/L3/L4 packet metadata—source/destination IPs, ports, protocols, TCP flags, and byte/packet rates—and streams events into an eBPF **ring buffer**.

### 2. User-Space Agent
- A Go agent powered by [`cilium/ebpf`](https://github.com/cilium/ebpf) consumes events from the ring buffer.
- Runs anomaly detection rules against live traffic (e.g., **port scans**, **SYN floods**, and **unusual outbound bursts**).
- Aggregates and sends periodic flow summaries every **10 seconds**.

### 3. Automated Quarantine & Alerts
- When a critical anomaly triggers, the agent calls the AWS EC2 API (`ec2:ModifyInstanceAttribute`) to swap the instance from its normal security group (`ebpf-agent-normal`) into a zero-ingress/zero-egress quarantine security group (`ebpf-agent-quarantine`).
- Can optionally trigger an **EBS volume snapshot** for forensic preservation.
- Publishes a critical alert to **Amazon SNS**.

### 4. Telemetry & Mobile Client
- Flow summaries are sent to **API Gateway + AWS Lambda** and persisted in **DynamoDB** with a **24–48h TTL** to keep storage minimal.
- A **React Native / Expo** mobile app displays live flow summaries alongside push alerts from SNS.

## Tech Stack

| Layer | Technology |
| --- | --- |
| Kernel Monitoring | eBPF (C), XDP / TC hooks, Ring Buffer |
| User-Space Agent | Go, `cilium/ebpf` |
| Infrastructure as Code | OpenTofu (`infra/`) |
| Compute | AWS EC2 — Ubuntu 26.04 LTS (Linux Kernel 7.0 with BTF), `t4g.nano` or `t3.micro` |
| Network & Isolation | AWS VPC (public subnet), Security Groups (`ebpf-agent-normal`, `ebpf-agent-quarantine`), IAM |
| Forensics & Alerting | AWS EBS Snapshots, Amazon SNS |
| Telemetry Backend | Amazon API Gateway, AWS Lambda, Amazon DynamoDB (24–48h TTL) |
| Mobile Client | React Native / Expo |

## Cost-Efficient Setup

This project is designed to keep incremental AWS spend under **~$1/month** during development:

- **Public subnet deployment:** Places the EC2 instance directly in a public subnet to avoid the ~$32–$40/month cost of a NAT Gateway.
- **Minimal instance sizing:** Uses `t4g.nano` (ARM64) or `t3.micro` running **Ubuntu 26.04 LTS** (Linux Kernel 7.0 with BTF ready).
- **Short retention:** DynamoDB items expire automatically via a **24–48h TTL**.
- **Tear down when idle:** Run `tofu destroy` after dev/test sessions so you only pay for active hours.

## Project Structure

```text
ebpf-network-project/
├── agents/
│   └── ebpf/          # eBPF C programs & Go user-space agent
├── infra/
│   └── main.tf        # OpenTofu configuration for AWS resources
└── README.md
```

> As the project grows, backend Lambda handlers and the React Native / Expo mobile client can live in dedicated directories alongside `agents/` and `infra/`.

## Development Workflow

- **Infrastructure (Windows/PowerShell or WSL):** Manage the VPC, EC2 instance, security groups (`ebpf-agent-normal`, `ebpf-agent-quarantine`), IAM roles/policies, SNS, API Gateway, and DynamoDB with **OpenTofu**.
- **Agent & eBPF compilation (Linux):** Edit and compile the eBPF C program and Go agent directly on Linux—either via SSH on the target EC2 instance or locally in **Debian / WSL2**.

### Infrastructure Lifecycle (OpenTofu)

From the `infra/` directory:

```powershell
cd infra
tofu init
tofu plan -var="my_ip=<YOUR_PUBLIC_IP>/32"
tofu apply -var="my_ip=<YOUR_PUBLIC_IP>/32"
```

When you are finished testing, tear everything down to minimize costs:

```powershell
tofu destroy -var="my_ip=<YOUR_PUBLIC_IP>/32"
```
