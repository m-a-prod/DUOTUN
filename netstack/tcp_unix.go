//go:build unix

package main

import "C"

import (
	"context"
	"io"
	"net"
	"os"
	"runtime/cgo"
)

// Take ownership of an already routed TCP connection.
//
//export DuoNetAttach
func DuoNetAttach(ticket C.ulonglong, fd C.int) {
	h := cgo.Handle(ticket)
	p := h.Value().(pending)
	h.Delete()
	file := os.NewFile(uintptr(fd), "routed-tcp")
	conn, err := net.FileConn(file)
	file.Close()
	if err != nil {
		p.stream.Close()
		return
	}
	upstream, ok := conn.(*net.TCPConn)
	if !ok {
		conn.Close()
		p.stream.Close()
		return
	}
	go p.relay(upstream)
}

func (p pending) relay(upstream *net.TCPConn) {
	closeBoth := func() { upstream.Close(); p.stream.Close() }
	stop := context.AfterFunc(p.ctx, closeBoth)
	defer func() {
		if stop() {
			closeBoth()
		}
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := io.Copy(upstream, p.stream); err != nil {
			closeBoth()
			return
		}
		upstream.CloseWrite()
	}()
	if _, err := io.Copy(p.stream, upstream); err != nil {
		closeBoth()
	} else {
		p.stream.CloseWrite()
	}
	<-done
}
