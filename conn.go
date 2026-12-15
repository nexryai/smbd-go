package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"sync"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
)

// Pool bulk transfers in power-of-two size classes. The extra space fits
// the SMB and transform headers and the tag appended by Go's GCM API.
type ioBuffer struct {
	data []byte
	pool *sync.Pool
}

const minBulk = 1 << 10

var bulkPools [14]sync.Pool // 1 KiB through 8 MiB, plus header room

func getBuffer(n int) *ioBuffer {
	if n < minBulk || n > maxIO+512 {
		return &ioBuffer{data: make([]byte, n+16)}
	}
	class := max(10, bits.Len(uint(n-512-1)))
	p := &bulkPools[class-10]
	if buf, ok := p.Get().(*ioBuffer); ok {
		buf.data = buf.data[:cap(buf.data)]
		return buf
	}
	return &ioBuffer{data: make([]byte, (1<<class)+512+16), pool: p}
}

func (b *ioBuffer) release() {
	if b != nil && b.pool != nil {
		b.pool.Put(b)
	}
}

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
	requests := make(chan *ioBuffer, readAhead)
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
		var pending [writeQueue + 1]*ioBuffer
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
				pending[i] = r.bulk
				// Only this goroutine drains replies. Flush large frames immediately.
				if i == writeQueue || len(msg) >= 64<<10 || len(replies) == 0 {
					break
				}
				r = <-replies
			}
			c.SetWriteDeadline(time.Now().Add(idleTimeout))
			count := len(batch) / 2
			if _, err := batch.WriteTo(c); err != nil {
				fail(err)
				return
			}
			for i := range count {
				pending[i].release()
				pending[i] = nil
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
		r, err := handle(frame.data)
		frame.release()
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

// readFrame owns the buffer until the ordered handler finishes. Responses
// and session state must not retain slices of the request.
func readFrame(r *bufio.Reader) (*ioBuffer, error) {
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
	frame := getBuffer(n)
	_, err = transport.ReadFrame(r, &frame.data)
	return frame, err
}
