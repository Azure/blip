// Command jproxy is the jepsen network-partition nemesis: a TLS-terminating TCP proxy for the
// Tenon peer mesh (node<->node and node<->coordinator). It sits in front of one listening port per
// peer slot and forwards application bytes to that slot's real peer port. Terminating TLS lets the
// proxy learn the *source* identity from the mTLS client certificate (CN tenon:node:N /
// tenon:coordinator:N), which is what makes one-way cuts and bridges possible without touching the
// kernel firewall: a rule (src_slot, dst_slot) drops traffic only in that direction. The proxy
// re-originates TLS with the source's certificate, so the destination's Net sees the same
// authenticated peer as before; and it presents the destination's certificate to the source, so
// the source's post-handshake `id_of(server cert) == expected peer` check still passes.
// Control (localhost HTTP): GET /stats, POST /cuts {"cuts":[["n0","n1"],...],"delay_ms":0,
// "jitter_ms":0,"reset_permille":0} (replaces the fault set; empty heals), POST /slot
// {"slot":"n0","id":7,"dial":"...","cert":"...","key":"..."} to follow a membership replace.
// Delay and reset apply to every link. Build: (cd tests/jepsen && go build -o jproxy./proxy).
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type slotConf struct {
	Name   string `json:"name"`
	Role   string `json:"role"`
	ID     uint32 `json:"id"`
	Listen string `json:"listen"`
	Dial   string `json:"dial"`
	Cert   string `json:"cert"`
	Key    string `json:"key"`
}

type config struct {
	CA      string     `json:"ca"`
	Control string     `json:"control"`
	Slots   []slotConf `json:"slots"`
}

type slot struct {
	name, role, listen string
	id                 uint32
	dial               string
	certPath, keyPath  string
	cert               *tls.Certificate
	ln                 net.Listener
}

// proxy state: slots and rules are only mutated through the control endpoint, under mu.
type proxy struct {
	mu    sync.Mutex
	slots map[string]*slot
	byID  map[string]string // "node:1" -> "n0"
	cuts  map[[2]string]bool
	// delay+rand(jitter) per forwarded chunk; reset aborts a connection on that share of chunks
	delay, jitter time.Duration
	reset         int

	bytes    atomic.Uint64 // application bytes dropped
	conns    atomic.Uint64 // connections refused/aborted by a cut
	events   atomic.Uint64 // control updates
	delayed  atomic.Uint64 // chunks held by delay/jitter
	resets   atomic.Uint64 // connections aborted by reset
	midFrame atomic.Uint64 // resets that left a peer frame partially delivered
	active   atomic.Int64
	ca       *x509.CertPool
}

func peerID(chain []*x509.Certificate) (string, bool) {
	if len(chain) == 0 {
		return "", false
	}
	cn := chain[0].Subject.CommonName
	switch {
	case strings.HasPrefix(cn, "tenon:node:"):
		return "node:" + strings.TrimPrefix(cn, "tenon:node:"), true
	case strings.HasPrefix(cn, "tenon:coordinator:"):
		return "coordinator:" + strings.TrimPrefix(cn, "tenon:coordinator:"), true
	}
	return "", false
}

func loadCert(cert, key string) (*tls.Certificate, error) {
	if cert == "" || key == "" {
		return nil, nil
	}
	c, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// serverConfig terminates a source's TLS with the destination slot's current certificate.
func (p *proxy) serverConfig(dst *slot) *tls.Config {
	return &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			p.mu.Lock()
			defer p.mu.Unlock()
			if dst.cert == nil {
				return nil, fmt.Errorf("slot %s has no certificate", dst.name)
			}
			return dst.cert, nil
		},
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  p.ca,
		MinVersion: tls.VersionTLS12,
	}
}

func (p *proxy) handle(dst *slot, raw net.Conn) {
	defer raw.Close()
	tlsSrc := tls.Server(raw, p.serverConfig(dst))
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tlsSrc.Handshake(); err != nil {
		return
	}
	_ = raw.SetDeadline(time.Time{})
	id, ok := peerID(tlsSrc.ConnectionState().PeerCertificates)
	if !ok {
		return
	}
	p.mu.Lock()
	srcName := p.byID[id]
	var src *slot
	var srcCert *tls.Certificate
	var dial string
	cut := false
	if srcName != "" {
		src = p.slots[srcName]
		srcCert = src.cert
		dial = dst.dial
		cut = p.cuts[[2]string{srcName, dst.name}]
	}
	p.mu.Unlock()
	if src == nil || srcCert == nil || dial == "" {
		return
	}
	if cut {
		p.conns.Add(1)
		return
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{*srcCert},
		RootCAs:      p.ca,
		ServerName:   "tenon",
		MinVersion:   tls.VersionTLS12,
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	dstConn, err := tls.DialWithDialer(d, "tcp", dial, cfg)
	if err != nil {
		return
	}
	p.active.Add(1)
	defer p.active.Add(-1)
	var once sync.Once
	closeBoth := func() { once.Do(func() { _ = tlsSrc.Close(); _ = dstConn.Close() }) }
	// abort skips TLS close_notify and sends an RST on both TCP connections.
	abort := func() {
		once.Do(func() {
			for _, c := range []net.Conn{raw, dstConn.NetConn()} {
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetLinger(0)
				}
				_ = c.Close()
			}
		})
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); p.pipe(tlsSrc, dstConn, src.name, dst.name, abort); closeBoth() }()
	go func() { defer wg.Done(); p.pipe(dstConn, tlsSrc, dst.name, src.name, abort); closeBoth() }()
	wg.Wait()
}

// framer follows the peer framing (4-byte big-endian length, then payload) to count resets that
// cut a frame.
type framer struct {
	hdr, body int
	n         uint32
}

func (f *framer) advance(b []byte) {
	for len(b) > 0 {
		if f.body > 0 {
			k := min(f.body, len(b))
			f.body, b = f.body-k, b[k:]
			continue
		}
		f.n, f.hdr, b = f.n<<8|uint32(b[0]), f.hdr+1, b[1:]
		if f.hdr == 4 {
			f.body, f.hdr, f.n = int(f.n), 0, 0
		}
	}
}

// pipe forwards one direction. A cut closes the connection instead of skipping bytes, so a frame
// is never partially delivered (a suppressed chunk would desynchronise the length-prefixed stream).
// A reader goroutine keeps reading while the writer holds each chunk until delay+jitter after it
// was read, so delay adds latency without limiting throughput and keeps the byte order. A reset
// forwards a random prefix of the chunk and then aborts both sides.
func (p *proxy) pipe(from, to net.Conn, a, b string, abort func()) {
	type chunk struct {
		b  []byte
		at time.Time
	}
	ch := make(chan chunk, 64)
	done := make(chan struct{})
	defer close(done)
	go func() {
		defer close(ch)
		buf := make([]byte, 32<<10)
		for {
			n, err := from.Read(buf)
			if n > 0 {
				select {
				case ch <- chunk{append([]byte(nil), buf[:n]...), time.Now()}:
				case <-done:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	var fr framer
	for c := range ch {
		p.mu.Lock()
		cut := p.cuts[[2]string{a, b}]
		delay, jitter, reset := p.delay, p.jitter, p.reset
		p.mu.Unlock()
		if cut {
			p.bytes.Add(uint64(len(c.b)))
			p.conns.Add(1)
			return
		}
		if jitter > 0 {
			delay += rand.N(jitter)
		}
		if delay > 0 {
			p.delayed.Add(1)
			time.Sleep(time.Until(c.at.Add(delay)))
		}
		if reset > 0 && rand.IntN(1000) < reset {
			k := rand.IntN(len(c.b))
			_, _ = to.Write(c.b[:k])
			fr.advance(c.b[:k])
			p.resets.Add(1)
			if fr.hdr > 0 || fr.body > 0 {
				p.midFrame.Add(1)
			}
			abort()
			return
		}
		if _, err := to.Write(c.b); err != nil {
			return
		}
		fr.advance(c.b)
	}
}

func (p *proxy) setCuts(pairs [][2]string, delay, jitter time.Duration, reset int) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.delay, p.jitter, p.reset = delay, jitter, reset
	p.cuts = make(map[[2]string]bool, len(pairs))
	for _, pr := range pairs {
		if _, ok := p.slots[pr[0]]; !ok {
			continue
		}
		if _, ok := p.slots[pr[1]]; !ok {
			continue
		}
		p.cuts[pr] = true
	}
	return len(p.cuts)
}

// updateSlot follows a membership replace: the slot's listening port and rule name stay fixed, but
// its current id, real dial address and certificate change.
func (p *proxy) updateSlot(c slotConf) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.slots[c.Name]
	if s == nil {
		return fmt.Errorf("unknown slot %q", c.Name)
	}
	if c.ID == 0 {
		if s.id != 0 {
			delete(p.byID, s.role+":"+fmt.Sprint(s.id))
		}
		s.id, s.cert = 0, nil
		s.certPath, s.keyPath = "", ""
		return nil
	}
	cert, err := loadCert(c.Cert, c.Key)
	if err != nil {
		return err
	}
	if cert == nil {
		return fmt.Errorf("slot %s: id %d without cert/key", c.Name, c.ID)
	}
	if s.id != 0 && s.id != c.ID {
		delete(p.byID, s.role+":"+fmt.Sprint(s.id))
	}
	if old := p.byID[s.role+":"+fmt.Sprint(c.ID)]; old != "" && old != c.Name {
		return fmt.Errorf("id %s already mapped to slot %s", s.role+":"+fmt.Sprint(c.ID), old)
	}
	s.id, s.dial = c.ID, c.Dial
	s.certPath, s.keyPath = c.Cert, c.Key
	s.cert = cert
	p.byID[s.role+":"+fmt.Sprint(c.ID)] = c.Name
	return nil
}

func (p *proxy) serve() {
	for _, s := range p.slots {
		go func(s *slot) {
			for {
				c, err := s.ln.Accept()
				if err != nil {
					return
				}
				go p.handle(s, c)
			}
		}(s)
	}
}

func main() {
	cfgPath := flag.String("config", "", "proxy JSON config")
	flag.Parse()
	b, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	var cfg config
	if err := json.Unmarshal(b, &cfg); err != nil {
		log.Fatal(err)
	}
	pem, err := os.ReadFile(cfg.CA)
	if err != nil {
		log.Fatal(err)
	}
	p := &proxy{slots: map[string]*slot{}, byID: map[string]string{}, cuts: map[[2]string]bool{},
		ca: x509.NewCertPool()}
	if !p.ca.AppendCertsFromPEM(pem) {
		log.Fatalf("no certificates in %s", cfg.CA)
	}
	for _, c := range cfg.Slots {
		cert, err := loadCert(c.Cert, c.Key)
		if err != nil {
			log.Fatal(err)
		}
		ln, err := net.Listen("tcp", c.Listen)
		if err != nil {
			log.Fatal(err)
		}
		p.slots[c.Name] = &slot{name: c.Name, role: c.Role, listen: c.Listen, id: c.ID, dial: c.Dial,
			certPath: c.Cert, keyPath: c.Key, cert: cert, ln: ln}
		if c.ID != 0 {
			p.byID[c.Role+":"+fmt.Sprint(c.ID)] = c.Name
		}
	}
	p.serve()

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("/stats", func(w http.ResponseWriter, _ *http.Request) {
		p.mu.Lock()
		cuts := len(p.cuts)
		p.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"bytes_dropped":       p.bytes.Load(),
			"connections_dropped": p.conns.Load(),
			"control_events":      p.events.Load(),
			"chunks_delayed":      p.delayed.Load(),
			"resets":              p.resets.Load(),
			"resets_mid_frame":    p.midFrame.Load(),
			"active":              p.active.Load(),
			"cuts":                cuts,
		})
	})
	mux.HandleFunc("/cuts", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Cuts   [][2]string `json:"cuts"`
			Delay  int         `json:"delay_ms"`
			Jitter int         `json:"jitter_ms"`
			Reset  int         `json:"reset_permille"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		n := p.setCuts(req.Cuts, time.Duration(req.Delay)*time.Millisecond,
			time.Duration(req.Jitter)*time.Millisecond, req.Reset)
		p.events.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]int{"cuts": n})
	})
	mux.HandleFunc("/slot", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST", http.StatusMethodNotAllowed)
			return
		}
		var c slotConf
		if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := p.updateSlot(c); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		p.events.Add(1)
		_, _ = io.WriteString(w, "ok\n")
	})
	log.Printf("jproxy: %d slots, control %s", len(p.slots), cfg.Control)
	log.Fatal(http.ListenAndServe(cfg.Control, mux))
}
