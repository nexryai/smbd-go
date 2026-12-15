package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
)

const (
	idleTimeout = 5 * time.Minute
	// maxFrame bounds a direct TCP frame: an 8 MiB WRITE with its header,
	// a transform header, and compound padding.
	maxFrame = maxIO + 64<<10
	// Frames read ahead of the request being processed, and responses
	// queued behind it. Both overlap network I/O with request handling.
	readAhead  = 2
	writeQueue = 2
)

// pipeline serves one connection with three goroutines: a reader that
// frames requests, the caller's handler, which runs requests strictly in
// order, and a writer that seals encrypted responses and sends queued
// responses together with writev.
func pipeline(c net.Conn, handle func([]byte) (reply, error)) error {
	requests := make(chan []byte, readAhead)
	replies := make(chan reply, writeQueue)
	done := make(chan struct{})
	var once sync.Once
	var first error
	fail := func(err error) {
		once.Do(func() {
			first = err
			close(done)
			c.Close()
		})
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		defer close(requests)
		r := bufio.NewReaderSize(c, 32<<10)
		for {
			c.SetReadDeadline(time.Now().Add(idleTimeout))
			frame, err := readFrame(r)
			if err == io.EOF {
				return // The peer may still be reading replies.
			}
			if err != nil {
				fail(err)
				return
			}
			select {
			case requests <- frame:
			case <-done:
				return
			}
		}
	})
	wg.Go(func() {
		var buffers [2 * (writeQueue + 1)][]byte
		var headers [writeQueue + 1][4]byte
		for r := range replies {
			batch := net.Buffers(buffers[:0])
			for i := 0; ; i++ {
				msg, err := r.frame()
				if err != nil {
					fail(err)
					return
				}
				if len(msg) >= 1<<24 {
					fail(errors.New("response exceeds direct TCP frame limit"))
					return
				}
				headers[i] = [4]byte{0, byte(len(msg) >> 16), byte(len(msg) >> 8), byte(len(msg))}
				batch = append(batch, headers[i][:], msg)
				// Only this goroutine drains replies. Flush large frames immediately.
				if i == writeQueue || len(msg) >= 64<<10 || len(replies) == 0 {
					break
				}
				r = <-replies
			}
			c.SetWriteDeadline(time.Now().Add(idleTimeout))
			if _, err := batch.WriteTo(c); err != nil {
				fail(err)
				return
			}
		}
	})

dispatch:
	for frame := range requests {
		select {
		case <-done:
			break dispatch
		default:
		}
		r, err := handle(frame)
		if err != nil {
			fail(err)
			break
		}
		select {
		case replies <- r:
		case <-done:
			break dispatch
		}
	}
	close(replies)
	// Wait for the writer to flush before closing the connection.
	wg.Wait()
	fail(io.EOF)
	return first
}

// readFrame reads one direct TCP transport frame into a new buffer, which
// the handler owns.
func readFrame(r *bufio.Reader) ([]byte, error) {
	hdr, err := r.Peek(transport.HeaderLen)
	if err != nil {
		if err == io.EOF && len(hdr) != 0 {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if n > maxFrame {
		return nil, fmt.Errorf("frame of %d bytes exceeds %d", n, maxFrame)
	}
	frame := make([]byte, n, n+16) // room for the GCM tag
	return transport.ReadFrame(r, &frame)
}
