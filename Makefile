.PHONY: build clean run

build:
	go generate
	go build -o tcp-tracer main.go

clean:
	rm -f tcp-tracer tracer_bpfel.go tracer_bpfel.o

run: build
	sudo ./tcp-tracer