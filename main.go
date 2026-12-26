package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64 bpf tracer.c -- -g -O2 -D__TARGET_ARCH_x86

type event struct {
	PID   uint32
	UID   uint32
	Comm  [16]byte
	SAddr uint32
	DAddr uint32
	SPort uint16
	DPort uint16
}

func main() {
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("removing memlock: %v", err)
	}

	objs := bpfObjects{}
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatalf("loading objects: %v", err)
	}
	defer objs.Close()

	kp, err := link.Kprobe("tcp_v4_connect", objs.TcpV4ConnectEntry, nil)
	if err != nil {
		log.Fatalf("attaching kprobe: %v", err)
	}
	defer kp.Close()

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatalf("creating ringbuf reader: %v", err)
	}
	defer rd.Close()

	go func() {
		<-signalChan()
		rd.Close()
	}()

	fmt.Println("Tracing TCP connections... Press Ctrl+C to exit.")
	fmt.Printf("%-8s %-16s %-22s %-22s\n", "PID", "COMM", "SRC", "DST")

	var ev event
	for {
		record, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				break
			}
			log.Printf("reading from reader: %v", err)
			continue
		}

		if err := binary.Read(bytes.NewBuffer(record.RawSample), binary.LittleEndian, &ev); err != nil {
			log.Printf("parsing event: %v", err)
			continue
		}

		srcIP := net.IPv4(
			byte(ev.SAddr),
			byte(ev.SAddr>>8),
			byte(ev.SAddr>>16),
			byte(ev.SAddr>>24),
		)
		dstIP := net.IPv4(
			byte(ev.DAddr),
			byte(ev.DAddr>>8),
			byte(ev.DAddr>>16),
			byte(ev.DAddr>>24),
		)

		comm := string(bytes.TrimRight(ev.Comm[:], "\x00"))
		fmt.Printf("%-8d %-16s %-8s:%-5d -> %-8s:%-5d\n",
			ev.PID, comm,
			srcIP, ev.SPort,
			dstIP, ev.DPort,
		)
	}
}

func signalChan() <-chan os.Signal {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGINT, syscall.SIGTERM)
	return c
}
