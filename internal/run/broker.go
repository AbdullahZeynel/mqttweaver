// SPDX-License-Identifier: AGPL-3.0-or-later

package run

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/gate"
)

// brokerFiles writes the Mosquitto configuration and returns a random password
// per client. The passwords are only used inside the internal network.
func brokerFiles(dir string, s *config.Spec) (map[string]string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	// Without set_tcp_nodelay, Mosquitto holds the reply to a new TLS connection back
	// until the client has acknowledged the session ticket, which takes 40 ms.
	conf := []string{fmt.Sprintf("listener %d 0.0.0.0", s.Broker.Port), "persistence false", "user root", "set_tcp_nodelay true",
		"log_dest file /mosquitto/log/broker.log", "log_timestamp_format %Y-%m-%dT%H:%M:%S",
		"log_type error", "log_type warning", "log_type notice", "log_type information"}
	var secure []string
	if s.Broker.TLS {
		if err := certificates(dir, s.Broker.IP); err != nil {
			return nil, err
		}
		secure = []string{"certfile /mosquitto/config/server.crt", "keyfile /mosquitto/config/server.key",
			"tls_version tlsv1.3", "ciphers_tls1.3 TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"}
		conf = append(conf, secure...)
	}
	if s.Broker.WS != 0 {
		conf = append(conf, fmt.Sprintf("listener %d 0.0.0.0", s.Broker.WS), "protocol websockets")
		conf = append(conf, secure...)
	}
	passwords := map[string]string{}
	if s.Broker.Login == "none" {
		conf = append(conf, "allow_anonymous true")
	} else {
		conf = append(conf, "allow_anonymous false", "password_file /mosquitto/config/passwd")
		var lines, acl []string
		add := func(user string, rules ...string) error {
			pw := make([]byte, 9)
			rand.Read(pw)
			passwords[user] = base64.RawURLEncoding.EncodeToString(pw)
			hash, err := mosquittoHash(passwords[user])
			lines = append(lines, user+":"+hash)
			acl = append(acl, "user "+user)
			acl = append(acl, rules...)
			return err
		}
		for _, d := range s.Devices {
			rules := []string{"topic readwrite " + d.Topic + "/#"}
			for _, t := range gate.Topics(&d) {
				if t != d.Topic && !strings.HasPrefix(t, d.Topic+"/") {
					rules = append(rules, "topic readwrite "+t)
				}
			}
			if d.Status.Enabled {
				rules = append(rules, "topic readwrite "+d.Status.Topic)
			}
			if err := add(d.Name, rules...); err != nil {
				return nil, err
			}
		}
		for _, l := range s.Listeners {
			var rules []string
			for _, t := range l.Topics {
				rules = append(rules, "topic read "+t)
			}
			if err := add(l.Name, rules...); err != nil {
				return nil, err
			}
		}
		if err := write(dir, "passwd", strings.Join(lines, "\n")+"\n", 0o600); err != nil {
			return nil, err
		}
		if s.Broker.ACL == "own-topic" {
			conf = append(conf, "acl_file /mosquitto/config/acl")
			if err := write(dir, "acl", strings.Join(acl, "\n")+"\n", 0o600); err != nil {
				return nil, err
			}
		}
	}
	return passwords, write(dir, "mosquitto.conf", strings.Join(conf, "\n")+"\n", 0o644)
}

// mosquittoHash hashes a password in Mosquitto's $7$ format (PBKDF2-SHA512).
func mosquittoHash(password string) (string, error) {
	const rounds = 101
	salt := make([]byte, 12)
	rand.Read(salt)
	key, err := pbkdf2.Key(sha512.New, password, salt, rounds, 64)
	b := base64.StdEncoding
	return fmt.Sprintf("$7$%d$%s$%s", rounds, b.EncodeToString(salt), b.EncodeToString(key)), err
}

// certificates writes a CA and a server certificate for this run.
func certificates(dir, ip string) error {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	from, to := time.Now().Add(-24*time.Hour), time.Now().AddDate(1, 0, 0)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Local CA"},
		NotBefore:    from,
		NotAfter:     to,
		KeyUsage:     x509.KeyUsageCertSign | x509.KeyUsageCRLSign,

		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	srv := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "broker"},
		NotBefore:    from,
		NotAfter:     to,
		IPAddresses:  []net.IP{net.ParseIP(ip)},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srv, ca, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	block := func(kind string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	if err := write(dir, "ca.crt", block("CERTIFICATE", caDER), 0o644); err != nil {
		return err
	}
	if err := write(dir, "server.crt", block("CERTIFICATE", srvDER), 0o644); err != nil {
		return err
	}
	return write(dir, "server.key", block("PRIVATE KEY", keyDER), 0o600)
}

func write(dir, name, text string, mode os.FileMode) error {
	return os.WriteFile(filepath.Join(dir, name), []byte(text), mode)
}

func shortID(s string) string {
	h := sha512.Sum512([]byte(s))
	return hex.EncodeToString(h[:4])
}
