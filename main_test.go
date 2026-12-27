package main

import (
	"bytes"
	"testing"
	"time"
)

func TestDownloadTimeoutDoesNotSkipSequence(t *testing.T) {
	s := newSession([16]byte{}, "127.0.0.1:22")
	defer s.close()
	got := s.download(1, 1024, time.Now().Add(15*time.Millisecond))
	if got != nil { t.Fatalf("expected empty timeout response, got %q", got) }
	if s.downAssign != 0 { t.Fatalf("timeout skipped sequence: downAssign=%d", s.downAssign) }
}

func TestDownloadRetryReturnsSameChunk(t *testing.T) {
	s := newSession([16]byte{}, "127.0.0.1:22")
	defer s.close()
	s.downRaw.Write([]byte("SSH-2.0-test\r\n"))
	first := s.download(0, 1024, time.Now().Add(time.Second))
	second := s.download(0, 1024, time.Now().Add(time.Second))
	if !bytes.Equal(first, second) { t.Fatalf("retry mismatch: first=%q second=%q", first, second) }
	if string(first) != "SSH-2.0-test\r\n" { t.Fatalf("unexpected chunk: %q", first) }
}
