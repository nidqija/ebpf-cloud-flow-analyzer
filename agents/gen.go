package main
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang flow ebpf/flow.c -- -I./ebpf

