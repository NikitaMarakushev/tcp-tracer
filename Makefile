.PHONY: build clean run

build:
	go generate
	go build -o tcp-tracer .

clean:
	rm -f tcp-tracer bpf_*.go bpf_*.o

run: build
	sudo ./tcp-tracer