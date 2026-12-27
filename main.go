package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// BHTTP Ultra (BHP1 compatibility build)
// Implementación conservadora basada en el wire format BHP1 recuperado.
// Conserva el transporte TCP del APK; no convierte BHTTP en SSH directo ni en UDP.
// La máscara SHA-256 se mantiene únicamente por compatibilidad con el cliente existente.
// IMPORTANTE: esta máscara no sustituye cifrado autenticado moderno.
// La optimización de máscara conserva exactamente SHA256(prefix || counter)
// para que los clientes existentes sigan siendo compatibles.
const (
	magicHeader     = "BHP1"
	maxPayload      = 4 * 1024 * 1024
	maxProbeSize    = 64 * 1024
	maxDownRaw      = 32 * 1024 * 1024
	readPauseHi     = 24 * 1024 * 1024
	readPauseLo     = 8 * 1024 * 1024
	maxDownChunks   = 512
	chunkTTL        = 60 * time.Second
	maxUpWindow     = 2048
	maxUpPending    = 2048
	maxChunkSize    = 1024 * 1024
	maxBatchCount   = 64
	backendReadSize = 256 * 1024
	sockBufBytes    = 1024 * 1024
	writeBufBytes   = 64 * 1024
	handshakeTO     = 30 * time.Second
	zombieIdle      = 300 * time.Second
)

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, backendReadSize)
		return &b
	},
}

func optimizeConn(c net.Conn) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(30 * time.Second)
	_ = tc.SetReadBuffer(sockBufBytes)
	_ = tc.SetWriteBuffer(sockBufBytes)
	if raw, err := tc.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
		})
	}
}

func maskInto(dst, data []byte, sess [16]byte, mode byte, seq uint64, direction byte) {
	if len(dst) < len(data) {
		panic("maskInto: destino demasiado pequeño")
	}
	var prefix [26]byte
	copy(prefix[:16], sess[:])
	prefix[16] = mode
	binary.BigEndian.PutUint64(prefix[17:25], seq)
	prefix[25] = direction

	var input [30]byte
	copy(input[:26], prefix[:])
	for off := 0; off < len(data); off += 32 {
		block := off / 32
		binary.BigEndian.PutUint32(input[26:30], uint32(block))
		sum := sha256.Sum256(input[:])
		n := len(data) - off
		if n > 32 {
			n = 32
		}
		for i := 0; i < n; i++ {
			dst[off+i] = data[off+i] ^ sum[i]
		}
	}
}

func maskBytes(data []byte, sess [16]byte, mode byte, seq uint64, direction byte) []byte {
	if len(data) == 0 {
		return nil
	}
	out := make([]byte, len(data))
	maskInto(out, data, sess, mode, seq, direction)
	return out
}

func probeReply(mode byte, size uint32) []byte {
	if size > maxProbeSize {
		size = maxProbeSize
	}
	n := int(size)
	if mode != 2 || n < 10 {
		n = 10
	}
	out := make([]byte, n)
	copy(out[:4], magicHeader)
	out[4] = 1
	out[5] = mode
	binary.BigEndian.PutUint32(out[6:10], size)
	for i := 10; i < n; i++ {
		out[i] = byte((i * 31) & 255)
	}
	return out
}

type chunkRecord struct {
	data []byte
	ts   time.Time
}

type Session struct {
	sess       [16]byte
	backend    string
	mu         sync.Mutex
	notify     chan struct{}
	writeMu    sync.Mutex
	upNext     uint64
	upPending  map[uint64][]byte
	downRaw    bytes.Buffer
	downChunks map[uint64]chunkRecord
	downAssign uint64
	eof        bool
	closed     bool
	conn       net.Conn
	lastActive atomic.Int64
	lastData   atomic.Int64
	resumeCh   chan struct{}
	closeOnce  sync.Once
}

func newSession(sess [16]byte, backend string) *Session {
	now := time.Now().UnixNano()
	s := &Session{
		sess:       sess,
		backend:    backend,
		notify:     make(chan struct{}, 1),
		upPending:  make(map[uint64][]byte),
		downChunks: make(map[uint64]chunkRecord),
		resumeCh:   make(chan struct{}, 1),
	}
	s.lastActive.Store(now)
	s.lastData.Store(now)
	s.signalResume()
	return s
}

func (s *Session) touch(data bool) {
	now := time.Now().UnixNano()
	s.lastActive.Store(now)
	if data {
		s.lastData.Store(now)
	}
}

func (s *Session) signalNotify() {
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

func (s *Session) signalResume() {
	select {
	case s.resumeCh <- struct{}{}:
	default:
	}
}

func (s *Session) connect() error {
	c, err := (&net.Dialer{Timeout: 10 * time.Second}).Dial("tcp", s.backend)
	if err != nil {
		return err
	}
	optimizeConn(c)
	s.conn = c
	go s.readerLoop()
	return nil
}

func (s *Session) readerLoop() {
	bp := bufPool.Get().(*[]byte)
	buf := *bp
	defer func() {
		bufPool.Put(bp)
		s.mu.Lock()
		s.eof = true
		s.mu.Unlock()
		s.signalNotify()
	}()
	for {
		s.mu.Lock()
		closed := s.closed
		cur := s.downRaw.Len()
		s.mu.Unlock()
		if closed {
			return
		}
		if cur >= readPauseHi {
			select {
			case <-s.resumeCh:
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}
		s.mu.Lock()
		avail := maxDownRaw - s.downRaw.Len()
		s.mu.Unlock()
		if avail <= 0 {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		toRead := backendReadSize
		if avail < toRead {
			toRead = avail
		}
		n, err := s.conn.Read(buf[:toRead])
		if n > 0 {
			s.mu.Lock()
			if !s.closed {
				_, _ = s.downRaw.Write(buf[:n])
				s.touch(true)
			}
			s.mu.Unlock()
			s.signalNotify()
		}
		if err != nil {
			return
		}
	}
}

func (s *Session) upload(seq uint64, data []byte) {
	s.mu.Lock()
	if s.closed || seq > s.upNext+maxUpWindow {
		s.mu.Unlock()
		return
	}
	if len(s.upPending) >= maxUpPending {
		if _, ok := s.upPending[seq]; !ok {
			s.mu.Unlock()
			return
		}
	}
	if len(data) > 0 {
		cp := make([]byte, len(data))
		copy(cp, data)
		s.upPending[seq] = cp
	}
	var batch [][]byte
	for {
		chunk, ok := s.upPending[s.upNext]
		if !ok {
			break
		}
		delete(s.upPending, s.upNext)
		batch = append(batch, chunk)
		s.upNext++
	}
	s.touch(len(batch) > 0)
	s.mu.Unlock()
	if len(batch) == 0 {
		return
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	for _, ch := range batch {
		if _, err := s.conn.Write(ch); err != nil {
			s.close()
			return
		}
	}
}

func (s *Session) download(seq uint64, maxLen int, deadline time.Time) []byte {
	if maxLen <= 0 {
		maxLen = 65536
	}
	if maxLen > maxChunkSize {
		maxLen = maxChunkSize
	}
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return nil
		}
		if seq < s.downAssign {
			rec, ok := s.downChunks[seq]
			s.mu.Unlock()
			if ok {
				return rec.data
			}
			return nil
		}
		if seq == s.downAssign {
			if s.downRaw.Len() > 0 {
				take := s.downRaw.Len()
				if take > maxLen {
					take = maxLen
				}
				chunk := make([]byte, take)
				_, _ = s.downRaw.Read(chunk)
				if s.downRaw.Len() <= readPauseLo {
					s.signalResume()
				}
				now := time.Now()
				if len(s.downChunks) >= maxDownChunks {
					for k, v := range s.downChunks {
						if now.Sub(v.ts) > chunkTTL {
							delete(s.downChunks, k)
						}
					}
					for len(s.downChunks) >= maxDownChunks {
						var okKey uint64
						var ot time.Time
						first := true
						for k, v := range s.downChunks {
							if first || v.ts.Before(ot) {
								okKey = k
								ot = v.ts
								first = false
							}
						}
						delete(s.downChunks, okKey)
					}
				}
				s.downChunks[seq] = chunkRecord{data: chunk, ts: now}
				s.downAssign++
				s.touch(true)
				s.mu.Unlock()
				s.signalNotify()
				return chunk
			}
			if s.eof {
				s.touch(false)
				s.mu.Unlock()
				return nil
			}
		}
		eof := s.eof
		s.mu.Unlock()
		rem := time.Until(deadline)
		if eof || rem <= 0 {
			// No avanzar downAssign por timeout: el cliente puede reintentar
			// la misma secuencia sin provocar un hueco ni descartar datos.
			s.mu.Lock()
			s.touch(false)
			s.mu.Unlock()
			return nil
		}
		select {
		case <-s.notify:
		case <-time.After(rem):
		}
	}
}

func (s *Session) ack(seq uint64) {
	now := time.Now()
	s.mu.Lock()
	for k, v := range s.downChunks {
		if k <= seq || now.Sub(v.ts) > chunkTTL {
			delete(s.downChunks, k)
		}
	}
	s.touch(false)
	s.mu.Unlock()
}

func (s *Session) close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.eof = true
		s.mu.Unlock()
		s.signalResume()
		s.signalNotify()
		if s.conn != nil {
			_ = s.conn.Close()
		}
	})
}

type Server struct {
	listenAddr string
	backend    string
	maxSess    int
	idleTO     time.Duration
	longPoll   time.Duration
	logLevel   int
	mu         sync.Mutex
	sessions   map[[16]byte]*Session
	conns      atomic.Uint64
	bytesUp    atomic.Uint64
	bytesDown  atomic.Uint64
}

func (srv *Server) getOrCreateSession(sess [16]byte) (*Session, error) {
	var victim *Session
	srv.mu.Lock()
	if s, ok := srv.sessions[sess]; ok {
		s.mu.Lock()
		closed := s.closed
		s.mu.Unlock()
		if !closed {
			s.touch(false)
			srv.mu.Unlock()
			return s, nil
		}
		delete(srv.sessions, sess)
	}
	if len(srv.sessions) >= srv.maxSess {
		var vk [16]byte
		var vt int64
		first := true
		for k, s := range srv.sessions {
			t := s.lastActive.Load()
			if first || t < vt {
				vk = k
				vt = t
				first = false
			}
		}
		victim = srv.sessions[vk]
		delete(srv.sessions, vk)
	}
	s := newSession(sess, srv.backend)
	srv.sessions[sess] = s
	srv.mu.Unlock()
	if victim != nil {
		victim.close()
	}
	if err := s.connect(); err != nil {
		srv.mu.Lock()
		if srv.sessions[sess] == s {
			delete(srv.sessions, sess)
		}
		srv.mu.Unlock()
		s.close()
		return nil, err
	}
	return s, nil
}

func writeFrame(w *bufio.Writer, typ byte, body []byte) error {
	var hdr [5]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(body)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(body) > 0 {
		if _, err := w.Write(body); err != nil {
			return err
		}
	}
	return nil
}

func (srv *Server) sendData(w *bufio.Writer, sess [16]byte, mode byte, seq uint64, data []byte) error {
	realLen := uint32(len(data))
	body := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(body[:4], realLen)
	if len(data) > 0 {
		maskInto(body[4:], data, sess, mode, seq, 1)
	}
	srv.bytesDown.Add(uint64(realLen))
	return writeFrame(w, 2, body)
}

func (srv *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	optimizeConn(conn)
	srv.conns.Add(1)
	bw := bufio.NewWriterSize(conn, writeBufBytes)
	defer bw.Flush()
	var hdr [29]byte
	first := true
	zeroAck := [5]byte{0, 0, 0, 0, 0}
	for {
		if first {
			_ = conn.SetReadDeadline(time.Now().Add(handshakeTO))
		} else {
			_ = conn.SetReadDeadline(time.Time{})
		}
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return
		}
		first = false
		mode := hdr[0]
		var sess [16]byte
		copy(sess[:], hdr[1:17])
		seq := binary.BigEndian.Uint64(hdr[17:25])
		ln := binary.BigEndian.Uint32(hdr[25:29])
		if ln > maxPayload {
			return
		}
		var payload []byte
		if ln > 0 && mode <= 3 {
			raw := make([]byte, ln)
			if _, err := io.ReadFull(conn, raw); err != nil {
				return
			}
			maskInto(raw, raw, sess, mode, seq, 0)
			payload = raw
			if mode == 1 {
				srv.bytesUp.Add(uint64(len(payload)))
			}
		}
		if len(payload) >= 4 && string(payload[:4]) == magicHeader {
			var sz uint32
			if len(payload) >= 10 {
				sz = binary.BigEndian.Uint32(payload[6:10])
			}
			pmode := mode
			if len(payload) >= 6 {
				pmode = payload[5]
			}
			body := maskBytes(probeReply(pmode, sz), sess, mode, seq, 1)
			if writeFrame(bw, 0, body) != nil || bw.Flush() != nil {
				return
			}
			continue
		}
		if mode == 0 {
			if _, err := bw.Write(zeroAck[:]); err != nil || bw.Flush() != nil {
				return
			}
			continue
		}
		s, err := srv.getOrCreateSession(sess)
		if err != nil {
			return
		}
		// Modos BHP1 del cliente existente:
		// 1 = subida, 2 = descarga, 3 = descarga por lotes, 4 = ACK.
		// No cambiar estos valores ni la estructura de los frames sin modificar el APK.
		switch mode {
		case 1:
			s.upload(seq, payload)
			if _, err := bw.Write(zeroAck[:]); err != nil || bw.Flush() != nil {
				return
			}
		case 2:
			chunk := s.download(seq, int(ln), time.Now().Add(srv.longPoll))
			if srv.sendData(bw, sess, mode, seq, chunk) != nil || bw.Flush() != nil {
				return
			}
		case 3:
			chunkSize, count := 65536, 4
			if len(payload) >= 6 {
				chunkSize = int(binary.BigEndian.Uint32(payload[:4]))
				count = int(payload[5])
			}
			if chunkSize < 1 {
				chunkSize = 1
			}
			if chunkSize > maxChunkSize {
				chunkSize = maxChunkSize
			}
			if count < 1 {
				count = 1
			}
			if count > maxBatchCount {
				count = maxBatchCount
			}
			dlBatch := time.Now().Add(srv.longPoll)
			gotData := false
			for i := 0; i < count; i++ {
				cur := seq + uint64(i)
				dl := dlBatch
				if gotData {
					dl = time.Now()
				}
				chunk := s.download(cur, chunkSize, dl)
				if len(chunk) > 0 {
					gotData = true
				}
				if srv.sendData(bw, sess, mode, cur, chunk) != nil {
					return
				}
			}
			if bw.Flush() != nil {
				return
			}
		case 4:
			s.ack(seq)
			if _, err := bw.Write(zeroAck[:]); err != nil || bw.Flush() != nil {
				return
			}
		default:
			return
		}
	}
}

func (srv *Server) reaper() {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for range t.C {
		now := time.Now().UnixNano()
		var victims []*Session
		srv.mu.Lock()
		for k, s := range srv.sessions {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			idle := time.Duration(now - s.lastActive.Load())
			zombie := time.Duration(now - s.lastData.Load())
			if closed || idle > srv.idleTO || zombie > zombieIdle {
				victims = append(victims, s)
				delete(srv.sessions, k)
			}
		}
		srv.mu.Unlock()
		for _, s := range victims {
			s.close()
		}
	}
}

func listenReusePort(addr string) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var se error
			_ = c.Control(func(fd uintptr) {
				se = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, 15, 1)
			})
			return se
		},
	}
	return lc.Listen(context.Background(), "tcp", addr)
}

func (srv *Server) Run() error {
	ln, err := listenReusePort(srv.listenAddr)
	if err != nil {
		ln, err = net.Listen("tcp", srv.listenAddr)
		if err != nil {
			return err
		}
	}
	go srv.reaper()
	if srv.logLevel > 0 {
		log.Printf("[bhttp-go] %s -> %s (GOMAXPROCS=%d)", srv.listenAddr, srv.backend, runtime.GOMAXPROCS(0))
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go srv.handleConn(c)
	}
}

func main() {
	host := flag.String("host", "0.0.0.0", "")
	port := flag.Int("port", 80, "Puerto TCP de escucha")
	bh := flag.String("backend-host", "127.0.0.1", "")
	bp := flag.Int("backend-port", 22, "Puerto SSH de destino")
	ms := flag.Int("max-sessions", 512, "")
	idle := flag.Float64("session-idle", 120, "")
	lp := flag.Float64("longpoll", 2.0, "")
	ll := flag.Int("log-level", 1, "0=sin logs, 1=eventos básicos")
	flag.Parse()
	srv := &Server{
		listenAddr: fmt.Sprintf("%s:%d", *host, *port),
		backend:    fmt.Sprintf("%s:%d", *bh, *bp),
		maxSess:    *ms,
		idleTO:     time.Duration(*idle * float64(time.Second)),
		longPoll:   time.Duration(*lp * float64(time.Second)),
		logLevel:   *ll,
		sessions:   make(map[[16]byte]*Session),
	}
	if err := srv.Run(); err != nil {
		log.Fatal(err)
	}
}
