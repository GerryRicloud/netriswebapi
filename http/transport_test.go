package http

import (
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

// redirectWithBody answers 301 with a body whatever the method
// (http.Redirect writes one only for GET and HEAD).
func redirectWithBody(w http.ResponseWriter, location string) {
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusMovedPermanently)
	w.Write(make([]byte, 512))
}

// countingServer counts the TCP connections it accepts.
func countingServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, *int64) {
	t.Helper()
	var conns int64
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			atomic.AddInt64(&conns, 1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, &conns
}

func TestRequestsReuseOneConnection(t *testing.T) {
	srv, conns := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"isSuccess":true,"data":[]}`))
	})
	cred, err := NewHTTPCredentials(srv.URL, "u", "p", 5)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if _, err := cred.GetRequest(srv.URL + "/a"); err != nil {
			t.Fatal(err)
		}
		if _, err := cred.Post(srv.URL+"/b", []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	if got := atomic.LoadInt64(conns); got != 1 {
		t.Fatalf("20 sequential requests opened %d connections, want 1", got)
	}
}

func TestRedirectAndLoginDoNotLeakConnections(t *testing.T) {
	srv, conns := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/old":
			redirectWithBody(w, "/new")
		case "/r/api/auth":
			redirectWithBody(w, "/api/auth")
		case "/api/auth":
			http.SetCookie(w, &http.Cookie{Name: "connect.sid", Value: "s"})
			w.Write([]byte(`{}`))
		default:
			w.Write([]byte(`{}`))
		}
	})
	cred, err := NewHTTPCredentials(srv.URL, "u", "p", 5)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		reply, err := cred.GetRequest(srv.URL + "/old")
		if err != nil || reply.StatusCode != http.StatusOK {
			t.Fatalf("redirected GET: %v %d", err, reply.StatusCode)
		}
	}
	if got := atomic.LoadInt64(conns); got != 1 {
		t.Fatalf("redirected GETs opened %d connections, want 1 (a redirect body not read to its end costs its connection)", got)
	}
	for i := 0; i < 5; i++ {
		reply, err := cred.Post(srv.URL+"/old", []byte(`{}`))
		if err != nil || reply.StatusCode != http.StatusOK {
			t.Fatalf("redirected POST: %v %d", err, reply.StatusCode)
		}
	}
	for i := 0; i < 3; i++ {
		if err := cred.LoginUser(); err != nil {
			t.Fatal(err)
		}
	}
	if got := atomic.LoadInt64(conns); got != 1 {
		t.Fatalf("redirected GETs and POSTs and logins opened %d connections in all, want 1", got)
	}
	// A login through a redirect: a cred whose address answers 301 on
	// /api/auth, sharing nothing with the first.
	redirected, err := NewHTTPCredentials(srv.URL+"/r", "u", "p", 5)
	if err != nil {
		t.Fatal(err)
	}
	before := atomic.LoadInt64(conns)
	for i := 0; i < 3; i++ {
		if err := redirected.LoginUser(); err != nil {
			t.Fatal(err)
		}
	}
	if got := atomic.LoadInt64(conns) - before; got != 1 {
		t.Fatalf("redirected logins opened %d connections, want 1", got)
	}
	if cred.ConnectSID != "s" {
		t.Fatalf("login did not keep the session cookie: %q", cred.ConnectSID)
	}
}

func TestInsecureVerifyRebuildsTransport(t *testing.T) {
	cred, err := NewHTTPCredentials("https://example.invalid", "u", "p", 5)
	if err != nil {
		t.Fatal(err)
	}
	a := cred.httpTransport(false)
	if b := cred.httpTransport(false); a != b {
		t.Fatal("transport not shared")
	}
	cred.InsecureVerify(true)
	c := cred.createHTTPClient().Transport.(*http.Transport)
	if c == a || !c.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("InsecureVerify(true) did not take effect on the transport")
	}
}

// After a concurrent burst, later requests reuse the burst's connections
// (run under -race, it also checks the shared transport's locking).
func TestConcurrentRequestsShareTransport(t *testing.T) {
	srv, conns := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{}`))
	})
	cred, err := NewHTTPCredentials(srv.URL, "u", "p", 5)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := cred.GetRequest(srv.URL + "/c"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	burst := atomic.LoadInt64(conns)
	for i := 0; i < 16; i++ {
		if _, err := cred.GetRequest(srv.URL + "/c"); err != nil {
			t.Fatal(err)
		}
	}
	if got := atomic.LoadInt64(conns); got != burst {
		t.Fatalf("16 requests after the burst opened %d new connections, want 0", got-burst)
	}
}

// A login concurrent with requests: under -race, checks that loginUser builds
// its client under the cred's lock, as requests do.
func TestLoginConcurrentWithRequests(t *testing.T) {
	srv, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth" {
			http.SetCookie(w, &http.Cookie{Name: "connect.sid", Value: "s"})
		}
		w.Write([]byte(`{}`))
	})
	cred, err := NewHTTPCredentials(srv.URL, "u", "p", 5)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := cred.LoginUser(); err != nil {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := cred.GetRequest(srv.URL + "/c"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}
