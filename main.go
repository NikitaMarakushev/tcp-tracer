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
	"sync"
	"syscall"
	"time"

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

type connKey struct {
	PID   uint32
	Comm  string
	SAddr string
	SPort uint16
	DAddr string
	DPort uint16
}

func (k connKey) String() string {
	return fmt.Sprintf("%d/%s %s:%d -> %s:%d", k.PID, k.Comm, k.SAddr, k.SPort, k.DAddr, k.DPort)
}

type Aggregator struct {
	mu       sync.Mutex
	counters map[connKey]uint64
}

func NewAggregator() *Aggregator {
	return &Aggregator{counters: make(map[connKey]uint64)}
}

func (a *Aggregator) Record(k connKey) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.counters[k]++
}

func (a *Aggregator) SnapshotAndReset() map[connKey]uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	snapshot := make(map[connKey]uint64, len(a.counters))
	for k, v := range a.counters {
		snapshot[k] = v
	}
	a.counters = make(map[connKey]uint64)
	return snapshot
}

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

	kpConnectEntry, err := link.Kprobe("tcp_v4_connect", objs.TraceTcpV4ConnectEntry, nil)
	if err != nil {
		log.Fatalf("attaching kprobe tcp_v4_connect: %v", err)
	}
	defer kpConnectEntry.Close()

	kpConnectExit, err := link.Kretprobe("tcp_v4_connect", objs.TraceTcpV4ConnectExit, nil)
	if err != nil {
		log.Fatalf("attaching kretprobe tcp_v4_connect: %v", err)
	}
	defer kpConnectExit.Close()

	kpRetrans, err := link.Kprobe("tcp_retransmit_skb", objs.TraceTcpRetransmitSkb, nil)
	if err != nil {
		log.Fatalf("attaching kprobe tcp_retransmit_skb: %v", err)
	}
	defer kpRetrans.Close()

	kpClose, err := link.Kprobe("tcp_close", objs.TraceTcpClose, nil)
	if err != nil {
		log.Fatalf("attaching kprobe tcp_close: %v", err)
	}
	defer kpClose.Close()

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatalf("creating ringbuf reader: %v", err)
	}
	defer rd.Close()

	agg := NewAggregator()

	go func() {
		ticker := time.NewTicker(*statsInterval)
		defer ticker.Stop()
		for range ticker.C {
			printRetransmitStats(agg)
		}
	}()

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		rd.Close()
	}()

	fmt.Println("Tracing TCP connections and retransmits... Press Ctrl+C to exit.")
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

		srcIP := uint32ToIPv4(ev.SAddr)
		dstIP := uint32ToIPv4(ev.DAddr)
		comm := string(bytes.TrimRight(ev.Comm[:], "\x00"))

		key := connKey{PID: ev.PID, Comm: comm, SAddr: srcIP.String(), SPort: ev.SPort, DAddr: dstIP.String(), DPort: ev.DPort}

		switch ev.EventType {
		case 0: // CONNECT
			fmt.Printf("%-8d %-16s %-8s %-22s %-22s %-12s\n", ev.PID, comm, "CONNECT", fmt.Sprintf("%s:%d", srcIP, ev.SPort), fmt.Sprintf("%s:%d", dstIP, ev.DPort), "")
		case 1: // CLOSE
			duration := ""
			if ev.DurationNs > 0 {
				duration = fmt.Sprintf("%.2f ms", float64(ev.DurationNs)/1e6)
			}
			fmt.Printf("%-8d %-16s %-8s %-22s %-22s %-12s\n", ev.PID, comm, "CLOSE", fmt.Sprintf("%s:%d", srcIP, ev.SPort), fmt.Sprintf("%s:%d", dstIP, ev.DPort), duration)
		case 2: // RETRANSMIT
			agg.Record(key)
			fmt.Printf("%-8d %-16s \033[33m%-8s\033[0m %-22s %-22s %-12s\n", ev.PID, comm, "RETRANS", fmt.Sprintf("%s:%d", srcIP, ev.SPort), fmt.Sprintf("%s:%d", dstIP, ev.DPort), "")
		}
	}
}

func printRetransmitStats(agg *Aggregator) {
	snapshot := agg.SnapshotAndReset()
	if len(snapshot) == 0 {
		return
	}

	type entry struct {
		key   connKey
		count uint64
	}
	entries := make([]entry, 0, len(snapshot))
	for k, v := range snapshot {
		entries = append(entries, entry{k, v})
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].count > entries[j].count
	})

	fmt.Println("\n\033[1m=== TCP Retransmit Stats (last interval) ===\033[0m")
	fmt.Printf("%-10s %s\n", "COUNT", "CONNECTION")
	topN := 10
	if len(entries) < topN {
		topN = len(entries)
	}
	for i := 0; i < topN; i++ {
		fmt.Printf("%-10d %s\n", entries[i].count, entries[i].key.String())
	}
	fmt.Println()
}

func uint32ToIPv4(n uint32) net.IP {
	return net.IPv4(byte(n), byte(n>>8), byte(n>>16), byte(n>>24))
}
