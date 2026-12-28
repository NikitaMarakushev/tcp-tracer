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
	"sort"
	"syscall"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64 bpf tracer.c -- -g -O2 -D__TARGET_ARCH_x86

type event struct {
	DurationNs    uint64
	BytesAcked    uint64
	BytesReceived uint64
	PID           uint32
	UID           uint32
	SAddr         uint32
	DAddr         uint32
	SRTTUs        uint32
	Cwnd          uint32
	TotalRetrans  uint32
	SPort         uint16
	DPort         uint16
	EventType     uint8
	Comm          [16]byte
}

const (
	evConnect = iota
	evClose
	evRetrans
	evFailed
)

var eventNames = []string{"CONNECT", "CLOSE", "RETRANS", "FAILED", "ACCEPT"}

func main() {
	targetPID := flag.Uint("pid", 0, "trace only this PID")
	targetComm := flag.String("comm", "", "trace only processes with this name")
	statsInterval := flag.Duration("stats", 5*time.Second, "retransmit stats interval")
	flag.Parse()

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("removing memlock: %v", err)
	}

	spec, err := loadBpf()
	if err != nil {
		log.Fatalf("loading spec: %v", err)
	}
	if *targetPID > 0 {
		if err := spec.Variables["target_pid"].Set(uint32(*targetPID)); err != nil {
			log.Fatalf("setting target_pid: %v", err)
		}
	}
	if *targetComm != "" {
		var comm [16]byte
		copy(comm[:15], *targetComm)
		if err := spec.Variables["target_comm"].Set(comm); err != nil {
			log.Fatalf("setting target_comm: %v", err)
		}
	}

	objs := bpfObjects{}
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		log.Fatalf("loading objects: %v", err)
	}
	defer objs.Close()

	state, err := link.AttachTracing(link.TracingOptions{Program: objs.TraceSetState})
	if err != nil {
		log.Fatalf("attaching inet_sock_set_state: %v", err)
	}
	defer state.Close()

	retrans, err := link.AttachTracing(link.TracingOptions{Program: objs.TraceTcpRetransmitSkb})
	if err != nil {
		log.Fatalf("attaching tcp_retransmit_skb: %v", err)
	}
	defer retrans.Close()

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatalf("creating ringbuf reader: %v", err)
	}
	defer rd.Close()

	accept, err := link.Kretprobe("inet_csk_accept", objs.TraceAccept, nil)
	if err != nil {
		log.Fatalf("attaching inet_csk_accept: %v", err)
	}
	defer accept.Close()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		rd.Close()
	}()

	fmt.Println("Tracing TCP connections... Press Ctrl+C to exit.")
	fmt.Printf("%-8s %-6s %-16s %-8s %-22s %-22s %10s %9s %5s %7s %10s %10s\n",
		"PID", "UID", "COMM", "EVENT", "SRC", "DST", "TIME(ms)", "RTT(ms)", "CWND", "RETR", "TX(B)", "RX(B)")

	events := make(chan event, 1024)
	go func() {
		defer close(events)
		for {
			record, err := rd.Read()
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			if err != nil {
				log.Printf("reading ringbuf: %v", err)
				continue
			}
			var ev event
			if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &ev); err != nil {
				log.Printf("parsing event: %v", err)
				continue
			}
			events <- ev
		}
	}()

	ticker := time.NewTicker(*statsInterval)
	defer ticker.Stop()
	retransmits := map[string]int{}
	var lastLost uint64

	for {
		select {
		case ev, ok := <-events:
			if !ok {
				return
			}
			comm := string(bytes.TrimRight(ev.Comm[:], "\x00"))
			src := fmt.Sprintf("%s:%d", ipv4(ev.SAddr), ev.SPort)
			dst := fmt.Sprintf("%s:%d", ipv4(ev.DAddr), ev.DPort)
			if ev.EventType == evRetrans {
				retransmits[fmt.Sprintf("%d/%s %s -> %s", ev.PID, comm, src, dst)]++
			}
			fmt.Printf("%-8d %-6d %-16s %-8s %-22s %-22s %10.2f %9.2f %5d %7d %10d %10d\n",
				ev.PID, ev.UID, comm, eventNames[ev.EventType], src, dst,
				float64(ev.DurationNs)/1e6, float64(ev.SRTTUs)/1e3,
				ev.Cwnd, ev.TotalRetrans, ev.BytesAcked, ev.BytesReceived)

		case <-ticker.C:
			printStats(retransmits)
			retransmits = map[string]int{}

			var lost uint64
			if err := objs.LostEvents.Get(&lost); err != nil {
				log.Printf("reading lost_events: %v", err)
			} else if lost > lastLost {
				log.Printf("lost events: %d (total %d)", lost-lastLost, lost)
				lastLost = lost
			}
		}
	}
}

func printStats(counts map[string]int) {
	if len(counts) == 0 {
		return
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return counts[keys[i]] > counts[keys[j]] })

	fmt.Println("\n=== TCP Retransmit Stats (last interval) ===")
	for _, k := range keys[:min(10, len(keys))] {
		fmt.Printf("%-8d %s\n", counts[k], k)
	}
	fmt.Println()
}

func ipv4(n uint32) net.IP {
	return net.IPv4(byte(n), byte(n>>8), byte(n>>16), byte(n>>24))
}
