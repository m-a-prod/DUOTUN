package main

/*
typedef void (*completion)(void *, int);
static inline void complete(completion done, void *token, int result) {
    done(token, result);
}
*/
import "C"

import (
	"io"
	"runtime/cgo"
	"unsafe"
)

// Fetch the stream before returning to Rust. Cancellation can then delete
// the handle and close the stream, waking any outstanding read and write.
// Each operation owns its buffer until exactly one completion, even on EOF.
//
//export DuoNetIo
func DuoNetIo(ticket C.ulonglong, write C.int, data unsafe.Pointer, n C.int, token unsafe.Pointer, done C.completion) {
	stream := cgo.Handle(ticket).Value().(pending).stream
	go func() {
		buf := unsafe.Slice((*byte)(data), n)
		var count int
		var err error
		switch {
		case write == 0:
			count, err = stream.Read(buf)
			if err == io.EOF {
				err = nil
			}
		case n == 0:
			err = stream.CloseWrite()
		default:
			count, err = stream.Write(buf)
		}
		if err != nil {
			count = -1
		}
		C.complete(done, token, C.int(count))
	}()
}
