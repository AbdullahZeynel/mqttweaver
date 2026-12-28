// SPDX-License-Identifier: AGPL-3.0-or-later

package pcap

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"os"
	"strings"
)

// Keys holds the TLS secrets from a key log in NSS format, indexed by client random.
type Keys map[[32]byte]secrets

// secrets holds the traffic secrets of a connection, of the client and of the server.
type secrets struct{ handshake, application [2][]byte }

// LoadKeys reads a key log file.
func LoadKeys(path string) (Keys, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	k := Keys{}
	s := bufio.NewScanner(f)
	for s.Scan() {
		w := strings.Fields(s.Text())
		if len(w) != 3 || strings.HasPrefix(w[0], "#") {
			continue
		}
		secret, err := hex.DecodeString(w[2])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		random, err := hex.DecodeString(w[1])
		if err != nil || len(random) != 32 {
			continue
		}
		x := k[[32]byte(random)]
		switch w[0] {
		case "CLIENT_HANDSHAKE_TRAFFIC_SECRET":
			x.handshake[0] = secret
		case "SERVER_HANDSHAKE_TRAFFIC_SECRET":
			x.handshake[1] = secret
		case "CLIENT_TRAFFIC_SECRET_0":
			x.application[0] = secret
		case "SERVER_TRAFFIC_SECRET_0":
			x.application[1] = secret
		}
		k[[32]byte(random)] = x
	}
	return k, s.Err()
}

// session decrypts one TLS 1.3 connection.
type session struct {
	keys    Keys
	secrets secrets // of this connection
	hash    func() hash.Hash
	size    int          // AES key length in bytes
	dir     [2]direction // 0 client, 1 server
}

// direction is the record protection state of one sender.
type direction struct {
	secret    []byte
	gcm       cipher.AEAD
	iv, nonce []byte
	seq       uint64
	handshake []byte // incomplete handshake messages
	appKeys   bool   // Finished seen, application traffic keys in use
}

const (
	recordHandshake = 22
	recordData      = 23
)

// side returns the index of a sender in session.dir and in secrets.
func side(server bool) int {
	if server {
		return 1
	}
	return 0
}

// forget frees the state of a sender that sends no more records.
func (s *session) forget(server bool) { s.dir[side(server)] = direction{} }

// record processes one TLS record and returns its application data. The data is
// decrypted in place, in the memory of body.
func (s *session) record(server bool, head, body []byte) ([]byte, error) {
	n := side(server)
	h := &s.dir[n]
	if head[0] == recordHandshake && len(body) >= 38 && (body[0] == 1 || body[0] == 2) {
		return nil, s.hello(body)
	}
	if head[0] != recordData {
		return nil, nil // change_cipher_spec, sent for middlebox compatibility
	}
	if h.gcm == nil {
		return nil, errors.New("the TLS handshake is incomplete")
	}
	h.nonce = append(h.nonce[:0], h.iv...)
	for i := range 8 {
		h.nonce[len(h.nonce)-1-i] ^= byte(h.seq >> (8 * i))
	}
	h.seq++
	plain, err := h.gcm.Open(body[:0], h.nonce, body, head)
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt a TLS record: %w", err)
	}
	for len(plain) > 0 && plain[len(plain)-1] == 0 { // padding
		plain = plain[:len(plain)-1]
	}
	if len(plain) == 0 {
		return nil, nil
	}
	kind := plain[len(plain)-1]
	plain = plain[:len(plain)-1]
	switch kind {
	case recordData:
		return plain, nil
	case recordHandshake:
		h.handshake = append(h.handshake, plain...)
		return nil, s.handshake(n, h)
	}
	return nil, nil // alert
}

// hello takes the secrets from the ClientHello random, and the cipher suite from
// the ServerHello.
func (s *session) hello(b []byte) error {
	if b[0] == 1 {
		var ok bool
		if s.secrets, ok = s.keys[[32]byte(b[6:38])]; !ok {
			return errors.New("keys.log has no key for this connection")
		}
		return nil
	}
	if len(b) < 39 || len(b) < 41+int(b[38]) {
		return errors.New("the ServerHello is missing")
	}
	switch suite := binary.BigEndian.Uint16(b[39+int(b[38]):]); suite {
	case 0x1301:
		s.hash, s.size = sha256.New, 16
	case 0x1302:
		s.hash, s.size = sha512.New384, 32
	default:
		return fmt.Errorf("TLS cipher suite 0x%04x is not supported", suite)
	}
	if err := s.setKeys(0, s.secrets.handshake[0]); err != nil {
		return err
	}
	return s.setKeys(1, s.secrets.handshake[1])
}

// handshake parses handshake messages to find where the keys change.
func (s *session) handshake(n int, h *direction) error {
	for len(h.handshake) >= 4 {
		size := 4 + int(h.handshake[1])<<16 + int(h.handshake[2])<<8 + int(h.handshake[3])
		if len(h.handshake) < size {
			return nil
		}
		kind := h.handshake[0]
		h.handshake = h.handshake[size:]
		switch {
		case kind == 20 && !h.appKeys: // Finished: switch to the application keys
			h.appKeys = true
			if err := s.setKeys(n, s.secrets.application[n]); err != nil {
				return err
			}
		case kind == 24: // KeyUpdate
			next, err := s.expandLabel(h.secret, "traffic upd", len(h.secret))
			if err != nil {
				return err
			}
			if err := s.setKeys(n, next); err != nil {
				return err
			}
		}
	}
	if len(h.handshake) == 0 {
		h.handshake = nil
	}
	return nil
}

// setKeys derives the key and IV of direction n and resets its record number.
func (s *session) setKeys(n int, secret []byte) error {
	if secret == nil {
		return errors.New("keys.log lacks a key of this connection")
	}
	key, err := s.expandLabel(secret, "key", s.size)
	if err != nil {
		return err
	}
	iv, err := s.expandLabel(secret, "iv", 12)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	h := &s.dir[n]
	h.gcm, err = cipher.NewGCM(block)
	h.secret, h.iv, h.seq = secret, iv, 0
	return err
}

// expandLabel is HKDF-Expand-Label of RFC 8446.
func (s *session) expandLabel(secret []byte, label string, size int) ([]byte, error) {
	label = "tls13 " + label
	info := append([]byte{byte(size >> 8), byte(size), byte(len(label))}, label...)
	return hkdf.Expand(s.hash, secret, string(append(info, 0)), size)
}
