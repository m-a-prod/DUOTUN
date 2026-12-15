// The Go side terminates TCP on a virtual NIC and decodes UDP. The host
// keeps ownership of the TUN, routing decisions, SOCKS and DNS. Only
// integer handles, copied bytes and owned file descriptors cross the ABI.
package main

import "C"

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"runtime/cgo"
	"unsafe"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type bridge struct {
	ctx    context.Context
	cancel context.CancelFunc
	stack  *stack.Stack
	link   *channel.Endpoint
	events chan event
}

type event struct {
	id      stack.TransportEndpointID
	payload []byte
	stream  *gonet.TCPConn
}

type pending struct {
	ctx    context.Context
	stream *gonet.TCPConn
}

//export DuoNetOpen
func DuoNetOpen(mtu C.int, useTCP C.int) C.ulonglong {
	ctx, cancel := context.WithCancel(context.Background())
	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	}
	if useTCP != 0 {
		opts.TransportProtocols = append(opts.TransportProtocols, tcp.NewProtocol)
	}
	s := stack.New(opts)
	b := &bridge{ctx, cancel, s, channel.New(512, uint32(mtu), ""), make(chan event, 512)}
	if s.CreateNIC(1, b.link) != nil || s.SetPromiscuousMode(1, true) != nil || s.SetSpoofing(1, true) != nil {
		cancel()
		s.Close()
		return 0
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	if useTCP != 0 {
		f := tcp.NewForwarder(s, 0, 1024, b.accept)
		s.SetTransportProtocolHandler(tcp.ProtocolNumber, f.HandlePacket)
	}
	s.SetTransportProtocolHandler(udp.ProtocolNumber, b.datagram)
	go b.output()
	return C.ulonglong(cgo.NewHandle(b))
}

func (b *bridge) output() {
	for {
		pkt := b.link.ReadContext(b.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		data := append([]byte(nil), view.AsSlice()...)
		view.Release()
		pkt.DecRef()
		select {
		case b.events <- event{payload: data}:
		case <-b.ctx.Done():
			return
		}
	}
}

func (b *bridge) accept(r *tcp.ForwarderRequest) {
	id := r.ID()
	var q waiter.Queue
	ep, err := r.CreateEndpoint(&q)
	r.Complete(err != nil)
	if err != nil {
		return
	}
	c := gonet.NewTCPConn(&q, ep)
	select {
	case b.events <- event{id: id, stream: c}:
	default:
		c.Close()
	}
}

// Keep DUOTUN's full-cone associations (one per app socket), rather than
// opening a connected gVisor socket for each peer.
func (b *bridge) datagram(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	hdr := header.UDP(pkt.TransportHeader().Slice())
	size := pkt.Data().Size()
	valid, checksum := header.UDPValid(hdr, func() uint16 { return pkt.Data().Checksum() }, uint16(size),
		pkt.NetworkProtocolNumber, id.RemoteAddress, id.LocalAddress, pkt.RXChecksumValidated)
	if !valid || !checksum {
		return true
	}
	view := pkt.Data().AsRange().ToView()
	data := append([]byte(nil), view.AsSlice()...)
	view.Release()
	select {
	case b.events <- event{id: id, payload: data}:
	default:
	}
	return true
}

//export DuoNetPush
func DuoNetPush(h C.ulonglong, data unsafe.Pointer, n C.int) {
	if n <= 0 {
		return
	}
	b := cgo.Handle(h).Value().(*bridge)
	raw := C.GoBytes(data, n)
	proto := ipv4.ProtocolNumber
	switch raw[0] >> 4 {
	case 4:
	case 6:
		proto = ipv6.ProtocolNumber
	default:
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
	b.link.InjectInbound(proto, pkt)
	pkt.DecRef()
}

// Next returns -1 at shutdown or a payload length. The 38-byte header is
// kind (0=IP, 1=UDP, 2=TCP), address length, source and destination IP
// (16 bytes each), and source and destination port in network order.
//
//export DuoNetNext
func DuoNetNext(h C.ulonglong, metadata, data unsafe.Pointer, stream *C.ulonglong) C.int {
	b := cgo.Handle(h).Value().(*bridge)
	select {
	case <-b.ctx.Done():
		return -1
	case ev := <-b.events:
		meta := unsafe.Slice((*byte)(metadata), 38)
		meta[0] = 0
		if id := ev.id; id.RemoteAddress.Len() != 0 {
			meta[0] = 1
			meta[1] = byte(id.RemoteAddress.Len())
			copy(meta[2:18], id.RemoteAddress.AsSlice())
			copy(meta[18:34], id.LocalAddress.AsSlice())
			binary.BigEndian.PutUint16(meta[34:36], id.RemotePort)
			binary.BigEndian.PutUint16(meta[36:38], id.LocalPort)
			if ev.stream != nil {
				meta[0] = 2
				*stream = C.ulonglong(cgo.NewHandle(pending{b.ctx, ev.stream}))
			}
		}
		if len(ev.payload) > 65536 {
			return -1
		}
		return C.int(copy(unsafe.Slice((*byte)(data), 65536), ev.payload))
	}
}

// Take ownership of an already routed TCP connection. A negative fd
// rejects the stream, including when a Rust relay is cancelled.
//
//export DuoNetAttach
func DuoNetAttach(ticket C.ulonglong, fd C.int) {
	h := cgo.Handle(ticket)
	p := h.Value().(pending)
	h.Delete()
	if fd < 0 {
		p.stream.Close()
		return
	}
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

//export DuoNetStop
func DuoNetStop(h C.ulonglong) {
	b := cgo.Handle(h).Value().(*bridge)
	b.cancel()
	b.stack.Close()
}

//export DuoNetFree
func DuoNetFree(h C.ulonglong) {
	key := cgo.Handle(h)
	b := key.Value().(*bridge)
	key.Delete()
	b.link.Close()
	b.stack.Wait()
}

func main() {}
