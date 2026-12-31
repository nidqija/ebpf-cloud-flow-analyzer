
terraform {
  // terraform required version
  required_version = ">= 1.7.0"

  // cloud providers we are using
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

// getting the aws region from aws cli and call the variable
provider "aws" {
  region = var.aws_region
}

// define aws region set default to ap-southeast-1 
variable "aws_region" {
  type    = string
  default = "ap-southeast-1"
}

// set my ip
variable "my_ip" {
  type        = string
  description = "Your current public IPV4 CIDR"
}

// data block , for read only lookup
// it will not modify the vpc
data "aws_vpc" "default" {
  default = true
}

// piece of infra OpenTofu to create , track , update and delete
resource "aws_security_group" "agent_normal" {
  name        = "ebpf_agent_normal"
  description = "Normal runtime SG for eBPF flow analyzer"
  vpc_id      = data.aws_vpc.default.id

  // allow certains ip to access ec2 instance
  // only allow my ip
  ingress {
    description = "SSH from dev IP"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.my_ip]
  }

   ingress {
    description = "Prometheus Telemetry"
    from_port   = 2112
    to_port     = 2112
    protocol    = "tcp"
    cidr_blocks = [var.my_ip]
  }

  // allow all ips to exit from ec2 instance
  // 0.0.0.0 for all outbounds
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

// piece of infra Opentofu will modify , keep track etc
resource "aws_security_group" "agent_quarantine" {
  name        = "ebpf-agent-quarantine"
  description = "Isolation SG applied by Go agent on anomaly"
  vpc_id      = data.aws_vpc.default.id
}

// something like print statement , for opentofu terminal
output "normal_sg_id" {
  value = aws_security_group.agent_normal.id
}

output "quarantine_sg_id" {
  value = aws_security_group.agent_quarantine.id
}


data "aws_instance" "target" {
  instance_id = "i-08a61acb650d52915"
}




