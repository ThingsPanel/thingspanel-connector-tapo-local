// KLAP-v2 protocol implementation based on publicly available MIT reference
// insomniacslk/tapo v1.2.0, preserving only authenticated read methods. No
// unauthenticated fallback or credential probing. Standard Go cryptography.
package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"time"
)

const maxWire = 256 << 10

type session struct {
	endpoint, cookie string
	client           *http.Client
	key              [16]byte
	sig              [28]byte
	iv               [12]byte
	seq              int32
}

func sum(parts ...[]byte) [32]byte {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
func authHash(user, password string) [32]byte {
	u := sha1.Sum([]byte(user))
	p := sha1.Sum([]byte(password))
	return sum(u[:], p[:])
}
func derive(local, remote []byte, auth [32]byte) *session {
	x := &session{}
	k := sum([]byte("lsk"), local, remote, auth[:])
	copy(x.key[:], k[:16])
	sig := sum([]byte("ldk"), local, remote, auth[:])
	copy(x.sig[:], sig[:28])
	iv := sum([]byte("iv"), local, remote, auth[:])
	copy(x.iv[:], iv[:12])
	x.seq = int32(binary.BigEndian.Uint32(iv[28:32]))
	return x
}
func (s *session) parts(seq int32) ([4]byte, [16]byte) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(seq))
	var iv [16]byte
	copy(iv[:12], s.iv[:])
	copy(iv[12:], b[:])
	return b, iv
}
func (s *session) sealAt(raw []byte, seq int32) ([]byte, error) {
	if len(raw) == 0 || len(raw) > maxWire-64 {
		return nil, errors.New("invalid payload length")
	}
	pad := aes.BlockSize - len(raw)%aes.BlockSize
	plaintext := make([]byte, len(raw)+pad)
	copy(plaintext, raw)
	for i := len(raw); i < len(plaintext); i++ {
		plaintext[i] = byte(pad)
	}
	b, iv := s.parts(seq)
	block, e := aes.NewCipher(s.key[:])
	if e != nil {
		return nil, errors.New("cipher init")
	}
	cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(plaintext, plaintext)
	signature := sum(s.sig[:], b[:], plaintext)
	out := make([]byte, 32+len(plaintext))
	copy(out[:32], signature[:])
	copy(out[32:], plaintext)
	return out, nil
}
func (s *session) openAt(raw []byte, seq int32) ([]byte, error) {
	if len(raw) < 48 || len(raw) > maxWire || (len(raw)-32)%aes.BlockSize != 0 {
		return nil, errors.New("invalid KLAP response frame")
	}
	b, iv := s.parts(seq)
	payload := raw[32:]
	expected := sum(s.sig[:], b[:], payload)
	if subtle.ConstantTimeCompare(raw[:32], expected[:]) != 1 {
		return nil, errors.New("KLAP response signature mismatch")
	}
	block, e := aes.NewCipher(s.key[:])
	if e != nil {
		return nil, errors.New("cipher init")
	}
	plain := make([]byte, len(payload))
	cipher.NewCBCDecrypter(block, iv[:]).CryptBlocks(plain, payload)
	p := int(plain[len(plain)-1])
	if p < 1 || p > aes.BlockSize || p > len(plain) {
		return nil, errors.New("invalid KLAP padding")
	}
	for i := len(plain) - p; i < len(plain); i++ {
		if int(plain[i]) != p {
			return nil, errors.New("invalid KLAP padding")
		}
	}
	return plain[:len(plain)-p], nil
}
func post(ctx context.Context, client *http.Client, endpoint, path, cookie string, payload []byte, now time.Time) ([]byte, []*http.Cookie, error) {
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+path, bytes.NewReader(payload))
	if e != nil {
		return nil, nil, errors.New("invalid KLAP request")
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: "TP_SESSIONID", Value: cookie})
	}
	resp, e := client.Do(req)
	if e != nil {
		return nil, nil, errors.New("KLAP network/timeout/TLS")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		pe := &pollError{reason: fmt.Sprintf("KLAP HTTP status %d", resp.StatusCode)}
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			pe.retryAfter = 5 * time.Minute
		}
		if resp.StatusCode == 429 || resp.StatusCode == 503 {
			r := resp.Header.Get("Retry-After")
			if n, e := strconv.Atoi(r); e == nil && n > 0 && n <= 86400 {
				pe.retryAfter = time.Duration(n) * time.Second
			} else if t, e := http.ParseTime(r); e == nil && t.After(now) {
				pe.retryAfter = t.Sub(now)
			}
		}
		return nil, nil, pe
	}
	raw, e := io.ReadAll(io.LimitReader(resp.Body, maxWire+1))
	if e != nil || len(raw) > maxWire {
		return nil, nil, errors.New("KLAP response limit")
	}
	return raw, resp.Cookies(), nil
}
func newSession(ctx context.Context, c pollConfig, client *http.Client, now time.Time) (*session, error) {
	var local [16]byte
	if _, e := rand.Read(local[:]); e != nil {
		return nil, errors.New("random source failure")
	}
	// Only user's explicit credentials are used. A proof mismatch stops immediately.
	raw, cookies, e := post(ctx, client, c.Endpoint, "/app/handshake1", "", local[:], now)
	if e != nil {
		return nil, e
	}
	if len(raw) != 48 {
		return nil, &pollError{"unsupported KLAPv2 handshake response", 5 * time.Minute}
	}
	remote := raw[:16]
	serverProof := raw[16:48]
	auth := authHash(c.Username, c.Password)
	proof := sum(local[:], remote, auth[:])
	if subtle.ConstantTimeCompare(serverProof, proof[:]) != 1 {
		return nil, &pollError{"device credential proof mismatch", 5 * time.Minute}
	}
	cookie := ""
	for _, ck := range cookies {
		if ck.Name == "TP_SESSIONID" {
			if cookie != "" || ck.Value == "" || len(ck.Value) > 256 || ck.Valid() != nil {
				return nil, errors.New("invalid session cookie")
			}
			cookie = ck.Value
		}
	}
	if cookie == "" {
		return nil, errors.New("missing authorized session cookie")
	}
	reply := sum(remote, local[:], auth[:])
	// Device auth proof was verified before sending our client proof.
	if _, _, e = post(ctx, client, c.Endpoint, "/app/handshake2", cookie, reply[:], now); e != nil {
		return nil, e
	}
	s := derive(local[:], remote, auth)
	s.endpoint, s.cookie, s.client = c.Endpoint, cookie, client
	return s, nil
}
func (s *session) read(ctx context.Context, method string, now time.Time) (map[string]any, error) {
	if method != "get_device_info" && method != "get_energy_usage" {
		return nil, errors.New("read-only device method denied")
	}
	// The only generated payload is one of the two fixed read method names.
	raw, e := json.Marshal(map[string]any{"method": method, "requestTimeMils": time.Now().UnixMilli()})
	if e != nil {
		return nil, errors.New("request marshal")
	}
	if s.seq == math.MaxInt32 {
		return nil, errors.New("session sequence exhausted")
	}
	s.seq++
	encrypted, e := s.sealAt(raw, s.seq)
	if e != nil {
		return nil, e
	}
	payload, _, e := post(ctx, s.client, s.endpoint, "/app/request?seq="+strconv.FormatInt(int64(s.seq), 10), s.cookie, encrypted, now)
	if e != nil {
		return nil, e
	}
	plain, e := s.openAt(payload, s.seq)
	if e != nil {
		return nil, e
	}
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.UseNumber()
	var frame map[string]any
	if dec.Decode(&frame) != nil || frame == nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid KLAP JSON response")
	}
	code, ok := number(frame["error_code"])
	if !ok || code != 0 {
		return nil, errors.New("Tapo rejected read method")
	}
	result := asMap(frame["result"])
	if result == nil {
		return nil, errors.New("missing authenticated result")
	}
	return result, nil
}
