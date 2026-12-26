package main
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang flow bpf/flow.c -- -I./bpf
