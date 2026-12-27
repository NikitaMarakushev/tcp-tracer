package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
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
	PID        uint32
	UID        uint32
	Comm       [16]byte
	SAddr      uint32
	DAddr      uint32
	SPort      uint16
	DPort      uint16
	DurationNs uint64
	EventType  uint8
}

func main() {
	targetPID := flag.Uint("pid", 0, "trace only this PID")
	targetComm := flag.String("comm", "", "trace only processes with this name")
	flag.Parse()

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("removing memlock: %v", err)
	}

	spec, err := loadBpf()
	if err != nil {
		log.Fatalf("loading spec: %v", err)
	}

	// Устанавливаем const volatile переменные через новый API
	if *targetPID > 0 {
		if err := spec.Variables["target_pid"].Set(uint32(*targetPID)); err != nil {
			log.Fatalf("setting target_pid: %v", err)
		}
	}

	if *targetComm != "" {
		var commBytes [16]byte
		copy(commBytes[:], *targetComm)
		if err := spec.Variables["target_comm"].Set(commBytes); err != nil {
			log.Fatalf("setting target_comm: %v", err)
		}
	}

	objs := bpfObjects{}
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		log.Fatalf("loading objects: %v", err)
	}
	defer objs.Close()

	kpConnect, err := link.Kretprobe("tcp_v4_connect", objs.TcpV4ConnectExit, nil)
	if err != nil {
		log.Fatalf("attaching kretprobe tcp_v4_connect: %v", err)
	}
	defer kpConnect.Close()

	kpClose, err := link.Kprobe("tcp_close", objs.TcpCloseEntry, nil)
	if err != nil {
		log.Fatalf("attaching kprobe tcp_close: %v", err)
	}
	defer kpClose.Close()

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
	if *targetPID > 0 {
		fmt.Printf("Filter: PID %d\n", *targetPID)
	}
	if *targetComm != "" {
		fmt.Printf("Filter: comm %s\n", *targetComm)
	}
	fmt.Printf("%-8s %-16s %-8s %-22s %-22s %-12s\n", "PID", "COMM", "EVENT", "SRC", "DST", "DURATION")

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
		eventType := "CONNECT"
		if ev.EventType == 1 {
			eventType = "CLOSE"
		}

		duration := ""
		if ev.DurationNs > 0 {
			durationMs := float64(ev.DurationNs) / 1e6
			duration = fmt.Sprintf("%.2f ms", durationMs)
		}

		fmt.Printf("%-8d %-16s %-8s %-22s %-22s %-12s\n",
			ev.PID, comm, eventType,
			fmt.Sprintf("%s:%d", srcIP, ev.SPort),
			fmt.Sprintf("%s:%d", dstIP, ev.DPort),
			duration,
		)
	}
}

func signalChan() <-chan os.Signal {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGINT, syscall.SIGTERM)
	return c
}
