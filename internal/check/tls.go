// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"os"
)

// The two ends of a connection.
const (
	client = iota
	server
)

// trafficSecrets are the secrets of one TLS connection, each for the data of the
// client and for that of the server.
type trafficSecrets struct{ handshake, application [2][]byte }

// readKeys reads a key log in the format of NSS. Every line has a label, the
// random value in the ClientHello and a secret. The result is by random value.
func readKeys(path string) (map[[32]byte]*trafficSecrets, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	keys := map[[32]byte]*trafficSecrets{}
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		words := bytes.Fields(lines.Bytes())
		if len(words) != 3 || len(words[1]) != 64 {
			continue
		}
		var random [32]byte
		secret := make([]byte, len(words[2])/2)
		_, errRandom := hex.Decode(random[:], words[1])
		_, errSecret := hex.Decode(secret, words[2])
		if errRandom != nil || errSecret != nil {
			continue
		}
		known := keys[random]
		if known == nil {
			known = &trafficSecrets{}
		}
		switch string(words[0]) {
		case "CLIENT_HANDSHAKE_TRAFFIC_SECRET":
			known.handshake[client] = secret
		case "SERVER_HANDSHAKE_TRAFFIC_SECRET":
			known.handshake[server] = secret
		case "CLIENT_TRAFFIC_SECRET_0":
			known.application[client] = secret
		case "SERVER_TRAFFIC_SECRET_0":
			known.application[server] = secret
		default:
			continue
		}
		keys[random] = known
	}
	return keys, lines.Err()
}

// cipherSuite is one of the two suites that the broker offers, both with AES-GCM.
type cipherSuite struct {
	keySize int
	hash    func() hash.Hash
}

var cipherSuites = map[uint16]*cipherSuite{
	0x1301: {16, sha256.New},
	0x1302: {32, sha512.New384},
}

// expand is HKDF-Expand-Label without a context (RFC 8446, section 7.1).
func (c *cipherSuite) expand(secret []byte, label string, size int) []byte {
	label = "tls13 " + label
	info := binary.BigEndian.AppendUint16(nil, uint16(size))
	info = append(info, byte(len(label)))
	info = append(append(info, label...), 0)
	out, _ := hkdf.Expand(c.hash, secret, string(info), size) // the size is far below the limit
	return out
}

// Record and handshake types (RFC 8446, sections 4 and 5.1).
const (
	recordChangeCipherSpec = 20
	recordHandshake        = 22
	recordApplicationData  = 23

	clientHello = 1
	serverHello = 2
	finished    = 20
	keyUpdate   = 24
)

const (
	recordHeader = 5
	maxRecord    = recordHeader + 1<<14 + 256
)

// helloRetryRequest is the random value of a ServerHello that asks the client for
// another ClientHello (RFC 8446, section 4.1.3).
var helloRetryRequest = sha256.Sum256([]byte("HelloRetryRequest"))

// tlsSession decrypts a TLS 1.3 connection (RFC 8446).
type tlsSession struct {
	keys    map[[32]byte]*trafficSecrets
	secrets *trafficSecrets // those of this connection
	suite   *cipherSuite
	ends    [2]tlsEnd
}

// tlsEnd is what one end of the connection sends.
type tlsEnd struct {
	record  []byte // the start of an incomplete record
	message []byte // the start of an incomplete handshake message

	secret     []byte
	cipher     cipher.AEAD // nil before the first encrypted record
	iv         []byte
	number     uint64 // of the next record with this secret
	unreadable bool
}

// read takes the next data of one end and calls each with the application data of
// every record that is complete now.
func (s *tlsSession) read(from int, data []byte, each func([]byte)) {
	e := &s.ends[from]
	if len(e.record) > 0 {
		e.record = append(e.record, data...)
		data = e.record
	}
	for !e.unreadable && len(data) >= recordHeader {
		size := recordHeader + int(binary.BigEndian.Uint16(data[3:]))
		if data[0] < recordChangeCipherSpec || data[0] > recordApplicationData || data[1] != 3 || size > maxRecord {
			e.unreadable = true // not TLS
			break
		}
		if len(data) < size {
			break
		}
		kind, content := data[0], data[recordHeader:size]
		if kind == recordApplicationData {
			kind, content = e.decrypt(data[:recordHeader], content)
		} else if e.cipher != nil {
			kind = 0 // only an alert or a ChangeCipherSpec, which has no meaning
		}
		switch kind {
		case recordHandshake:
			s.handshake(from, content)
		case recordApplicationData:
			each(content)
		}
		data = data[size:]
	}
	if e.unreadable {
		*e = tlsEnd{unreadable: true}
		return
	}
	e.record = append(e.record[:0], data...)
}

// decrypt opens a protected record in place and returns the type and the content
// inside. The number of the record determines the nonce (RFC 8446, section 5.2).
func (e *tlsEnd) decrypt(header, sealed []byte) (kind byte, content []byte) {
	if e.cipher == nil {
		e.unreadable = true
		return 0, nil
	}
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], e.number)
	for i := range nonce {
		nonce[i] ^= e.iv[i]
	}
	e.number++
	content, err := e.cipher.Open(sealed[:0], nonce[:], sealed, header)
	content = bytes.TrimRight(content, "\x00") // padding
	if err != nil || len(content) == 0 {
		e.unreadable = true
		return 0, nil
	}
	return content[len(content)-1], content[:len(content)-1]
}

// handshake follows the handshake messages of one end, which determine the keys.
func (s *tlsSession) handshake(from int, data []byte) {
	e := &s.ends[from]
	e.message = append(e.message, data...)
	for len(e.message) >= 4 {
		size := 4 + int(e.message[1])<<16 + int(binary.BigEndian.Uint16(e.message[2:]))
		if len(e.message) < size {
			return
		}
		kind, body := e.message[0], reader(e.message[4:size])
		e.message = e.message[size:]
		if encrypted := e.cipher != nil; encrypted != (kind != clientHello && kind != serverHello) {
			continue
		}
		switch kind {
		case clientHello:
			body.next(2) // version
			if random := body.next(32); len(random) == 32 {
				s.secrets = s.keys[[32]byte(random)]
			}
		case serverHello:
			body.next(2)
			random := body.next(32)
			body.next(int(body.byte())) // session identifier
			if bytes.Equal(random, helloRetryRequest[:]) {
				continue
			}
			s.suite = cipherSuites[uint16(body.number())]
			if s.secrets == nil {
				s.secrets = &trafficSecrets{}
			}
			for i := range s.ends {
				s.ends[i].protect(s.suite, s.secrets.handshake[i])
			}
		case finished:
			e.protect(s.suite, s.secrets.application[from])
		case keyUpdate:
			e.protect(s.suite, s.suite.expand(e.secret, "traffic upd", s.suite.hash().Size()))
		}
	}
}

// protect sets the secret from which the keys for the following records are
// derived (RFC 8446, section 7.3).
func (e *tlsEnd) protect(suite *cipherSuite, secret []byte) {
	if suite == nil || secret == nil {
		e.unreadable = true
		return
	}
	block, err := aes.NewCipher(suite.expand(secret, "key", suite.keySize))
	if err == nil {
		e.cipher, err = cipher.NewGCM(block)
	}
	e.secret, e.iv, e.number = secret, suite.expand(secret, "iv", 12), 0
	e.unreadable = err != nil
}
