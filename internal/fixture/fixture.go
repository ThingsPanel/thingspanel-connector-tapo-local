// Synthetic KLAP-v2 peer, deliberately implemented independently of connector session code.
package fixture

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
)

const User = "lab-tapo@example.invalid"
const Password = "synthetic-tapo-password"
const MAC = "aabbccddeeff"

type attempt struct {
	local, remote []byte
	auth          [32]byte
	active        bool
	seq           int32
}
type Device struct {
	MACAddr  string
	Model    string
	Fault    atomic.Int64
	Hand1    atomic.Int64
	Hand2    atomic.Int64
	Reads    atomic.Int64
	Writes   atomic.Int64
	mu       sync.Mutex
	sessions map[string]*attempt
}

func sha(parts ...[]byte) [32]byte { return sha256.Sum256(bytes.Join(parts, nil)) }
func auth() [32]byte {
	u := sha1.Sum([]byte(User))
	p := sha1.Sum([]byte(Password))
	return sha(u[:], p[:])
}
func (s *attempt) keyIV(seq int32) ([]byte, []byte, []byte) {
	key := sha([]byte("lsk"), s.local, s.remote, s.auth[:])
	ivhash := sha([]byte("iv"), s.local, s.remote, s.auth[:])
	sig := sha([]byte("ldk"), s.local, s.remote, s.auth[:])
	iv := append([]byte{}, ivhash[:12]...)
	iv = binary.BigEndian.AppendUint32(iv, uint32(seq))
	return key[:16], iv, sig[:28]
}
func (s *attempt) decode(b []byte, seq int32) ([]byte, bool) {
	key, iv, sig := s.keyIV(seq)
	if len(b) < 48 || (len(b)-32)%16 != 0 {
		return nil, false
	}
	expected := sha(sig, iv[12:], b[32:])
	if !bytes.Equal(b[:32], expected[:]) {
		return nil, false
	}
	block, _ := aes.NewCipher(key)
	plain := append([]byte{}, b[32:]...)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, plain)
	p := int(plain[len(plain)-1])
	if p < 1 || p > 16 {
		return nil, false
	}
	for _, v := range plain[len(plain)-p:] {
		if int(v) != p {
			return nil, false
		}
	}
	return plain[:len(plain)-p], true
}
func (s *attempt) encode(plain []byte, seq int32) []byte {
	key, iv, sig := s.keyIV(seq)
	p := 16 - len(plain)%16
	data := append(append([]byte{}, plain...), bytes.Repeat([]byte{byte(p)}, p)...)
	block, _ := aes.NewCipher(key)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(data, data)
	hash := sha(sig, iv[12:], data)
	return append(hash[:], data...)
}
func (d *Device) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sessions == nil {
		d.sessions = map[string]*attempt{}
	}
	if r.Method != "POST" {
		d.Writes.Add(1)
		w.WriteHeader(405)
		return
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, 1<<19))
	if e != nil {
		w.WriteHeader(400)
		return
	}
	fault := d.Fault.Load()
	switch r.URL.Path {
	case "/app/handshake1":
		d.Hand1.Add(1)
		if len(raw) != 16 || r.Header.Get("Cookie") != "" {
			w.WriteHeader(400)
			return
		}
		remote := []byte("synthetic-seed!!")
		if len(remote) != 16 {
			panic("fixture seed")
		}
		s := &attempt{local: append([]byte{}, raw...), remote: remote, auth: auth()}
		ivhash := sha([]byte("iv"), s.local, s.remote, s.auth[:])
		s.seq = int32(binary.BigEndian.Uint32(ivhash[28:]))
		cookie := fmt.Sprintf("fixture-%d", d.Hand1.Load())
		d.sessions[cookie] = s
		http.SetCookie(w, &http.Cookie{Name: "TP_SESSIONID", Value: cookie, Path: "/app"})
		proof := sha(s.local, s.remote, s.auth[:])
		if fault == 1 {
			proof[0] ^= 1
		}
		if fault == 2 {
			w.Write(raw[:1])
			return
		}
		w.Write(append(append([]byte{}, remote...), proof[:]...))
	case "/app/handshake2":
		d.Hand2.Add(1)
		ck, e := r.Cookie("TP_SESSIONID")
		if e != nil {
			w.WriteHeader(403)
			return
		}
		s, ok := d.sessions[ck.Value]
		if !ok {
			w.WriteHeader(403)
			return
		}
		proof := sha(s.remote, s.local, s.auth[:])
		if !bytes.Equal(raw, proof[:]) || fault == 3 {
			w.WriteHeader(403)
			return
		}
		s.active = true
		w.WriteHeader(200)
	case "/app/request":
		ck, e := r.Cookie("TP_SESSIONID")
		if e != nil {
			w.WriteHeader(403)
			return
		}
		s, ok := d.sessions[ck.Value]
		if !ok || !s.active {
			w.WriteHeader(403)
			return
		}
		seq64, e := strconv.ParseInt(r.URL.Query().Get("seq"), 10, 32)
		seq := int32(seq64)
		if e != nil || seq != s.seq+1 {
			w.WriteHeader(403)
			return
		}
		s.seq = seq
		plain, ok := s.decode(raw, seq)
		if !ok {
			w.WriteHeader(403)
			return
		}
		var req map[string]any
		if json.Unmarshal(plain, &req) != nil {
			w.WriteHeader(400)
			return
		}
		method := req["method"]
		if method != "get_device_info" && method != "get_energy_usage" {
			d.Writes.Add(1)
			w.WriteHeader(405)
			return
		}
		d.Reads.Add(1)
		if fault == 4 {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(429)
			return
		}
		if fault == 5 {
			w.WriteHeader(403)
			return
		}
		var res map[string]any
		if method == "get_device_info" {
			model := d.Model
			if model == "" {
				model = "P110"
			}
			mac := d.MACAddr
			if mac == "" {
				mac = MAC
			}
			res = map[string]any{"mac": mac, "model": model, "type": "SMART.TAPOPLUG", "device_on": false}
			if fault == 6 {
				res["mac"] = "112233445566"
			}
		} else {
			power := float64(0)
			if d.Model == "P115" {
				power = -32000
			}
			res = map[string]any{"current_power": power, "today_energy": 1234, "month_energy": 3456}
			if fault == 7 {
				res["today_energy"] = nil
			}
		}
		frame := map[string]any{"error_code": 0, "result": res}
		if method == "get_energy_usage" && fault == 8 {
			frame["error_code"] = -1001
		}
		if method == "get_energy_usage" && fault == 9 {
			delete(frame, "error_code")
		}
		bytes, _ := json.Marshal(frame)
		payload := s.encode(bytes, seq)
		if fault == 10 {
			payload[0] ^= 1
		}
		if fault == 11 {
			payload = payload[:31]
		}
		_, _ = w.Write(payload)
	default:
		d.Writes.Add(1)
		w.WriteHeader(404)
	}
}
