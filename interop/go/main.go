// Interop peer for pqc-bench: a Go crypto/tls server or client restricted to
// one key-exchange group.
//
//	interop server <port> <group>
//	interop client <host:port> <group> <count> <ca.pem>
//
// The client makes <count> sequential handshakes and prints one line per
// attempt ("ok" or the error), so the caller can see each outcome.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"os"
	"strconv"
	"time"
)

var groups = map[string]tls.CurveID{
	"X25519MLKEM768":     tls.X25519MLKEM768,
	"SecP256r1MLKEM768":  tls.SecP256r1MLKEM768,
	"SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024,
	"MLKEM1024":          tls.MLKEM1024,
	"X25519":             tls.X25519,
	"secp256r1":          tls.CurveP256,
	"secp384r1":          tls.CurveP384,
}

func selfSigned() tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "usage: interop server <port> <group> | client <addr> <group> <count> <ca.pem>")
		os.Exit(2)
	}
	// "default" leaves Go's own curve preferences in place.
	var prefs []tls.CurveID
	if os.Args[3] != "default" {
		g, ok := groups[os.Args[3]]
		if !ok {
			fmt.Fprintln(os.Stderr, "unknown group", os.Args[3])
			os.Exit(2)
		}
		prefs = []tls.CurveID{g}
	}
	switch os.Args[1] {
	case "server":
		cfg := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: prefs,
			Certificates:     []tls.Certificate{selfSigned()},
		}
		ln, err := tls.Listen("tcp", ":"+os.Args[2], cfg)
		if err != nil {
			panic(err)
		}
		fmt.Println("listening", os.Args[2], os.Args[3])
		for {
			c, err := ln.Accept()
			if err != nil {
				continue
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				if err := c.(*tls.Conn).Handshake(); err != nil {
					fmt.Println("handshake error:", err)
					return
				}
				st := c.(*tls.Conn).ConnectionState()
				fmt.Println("handshake ok, group", st.CurveID)
			}(c)
		}
	case "client":
		count, _ := strconv.Atoi(os.Args[4])
		pem, err := os.ReadFile(os.Args[5])
		if err != nil {
			panic(err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		cfg := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: prefs,
			RootCAs:          pool,
			ServerName:       "localhost",
		}
		for i := 0; i < count; i++ {
			d := &net.Dialer{Timeout: 5 * time.Second}
			c, err := tls.DialWithDialer(d, "tcp", os.Args[2], cfg)
			if err != nil {
				fmt.Println(i, "error:", err)
				time.Sleep(50 * time.Millisecond)
				continue
			}
			fmt.Println(i, "ok", c.ConnectionState().CurveID)
			c.Close()
		}
	}
}
