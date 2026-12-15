package relayproto

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, FrameSend, []byte("key"), []byte("payload")); err != nil {
		t.Fatal(err)
	}
	typ, body, err := ReadFrame(&buf, nil)
	if err != nil {
		t.Fatal(err)
	}
	if typ != FrameSend || string(body) != "keypayload" {
		t.Fatalf("got type %d body %q", typ, body)
	}
}

func TestEmptyBody(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, FramePing); err != nil {
		t.Fatal(err)
	}
	typ, body, err := ReadFrame(&buf, nil)
	if err != nil || typ != FramePing || len(body) != 0 {
		t.Fatalf("got %d %q %v", typ, body, err)
	}
}

func TestRejectsOversizedFrameOnWrite(t *testing.T) {
	var buf bytes.Buffer
	err := WriteFrame(&buf, FrameSend, make([]byte, MaxBody+1))
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("err = %v, want ErrFrameTooLarge", err)
	}
	if buf.Len() != 0 {
		t.Fatal("nothing must be written for an oversized frame")
	}
}

func TestRejectsOversizedFrameOnRead(t *testing.T) {
	hdr := []byte{FrameSend, 0xFF, 0xFF} // claims 65535 bytes
	_, _, err := ReadFrame(bytes.NewReader(hdr), nil)
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("err = %v, want ErrFrameTooLarge", err)
	}
}

func TestTruncatedFrame(t *testing.T) {
	var buf bytes.Buffer
	_ = WriteFrame(&buf, FrameSend, []byte("0123456789"))
	cut := buf.Bytes()[:buf.Len()-4]
	if _, _, err := ReadFrame(bytes.NewReader(cut), nil); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("err = %v, want ErrUnexpectedEOF", err)
	}
}

func TestTwoFramesInOneStream(t *testing.T) {
	var buf bytes.Buffer
	_ = WriteFrame(&buf, FramePing)
	_ = WriteFrame(&buf, FramePong)
	r := bytes.NewReader(buf.Bytes())
	t1, _, _ := ReadFrame(r, nil)
	t2, _, _ := ReadFrame(r, nil)
	if t1 != FramePing || t2 != FramePong {
		t.Fatalf("types = %d, %d", t1, t2)
	}
}

func TestTokenIsBoundToKeyAndSecret(t *testing.T) {
	secret := []byte("0123456789abcdef")
	var a, b Key
	a[0], b[0] = 1, 2

	tok := Token(secret, a)
	if !VerifyToken(secret, a, tok[:]) {
		t.Fatal("valid token rejected")
	}
	if VerifyToken(secret, b, tok[:]) {
		t.Fatal("token for key A accepted for key B")
	}
	if VerifyToken([]byte("another-secret-xx"), a, tok[:]) {
		t.Fatal("token accepted under a different secret")
	}
	if VerifyToken(secret, a, tok[:len(tok)-1]) {
		t.Fatal("short token accepted")
	}
}
