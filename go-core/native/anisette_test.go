package native

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidateAnisetteURL(t *testing.T) {
	allowed := []string{
		"http://127.0.0.1:6969",
		"http://localhost:6969",
		"http://[::1]:6969",
		"https://192.168.31.10:6969",
		"https://10.0.0.5:6969",
		"https://172.16.5.20:6969",
		"https://[fd00::1]:6969",
	}
	for _, u := range allowed {
		if err := ValidateAnisetteURL(u); err != nil {
			t.Errorf("expected allowed URL %q, got error: %v", u, err)
		}
	}

	rejected := []string{
		"https://new.ani.sidestore.io/",
		"https://anisette.example.com:8443/v1",
		"http://macbook.local:6969",
		"http://192.168.31.10:6969",
		"https://8.8.8.8/",
		"http://user:pass@127.0.0.1/",
		"http://127.0.0.1/?secret=x",
		"http://127.0.0.1/#fragment",

		"",
		"http://example.com/anisette",
		"http://8.8.8.8:6969",
		"http://172.32.0.1:6969",
		"file:///etc/passwd",
		"ftp://192.168.1.2/a",
		"javascript:alert(1)",
	}
	for _, u := range rejected {
		if err := ValidateAnisetteURL(u); err == nil {
			t.Errorf("expected rejected URL %q, got nil", u)
		}
	}
}

func TestFetchAnisetteBlocksPublicRedirectBypass(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://8.8.8.8/stolen", http.StatusFound)
	}))
	defer srv.Close()

	if _, err := FetchAnisette(srv.URL + "/secret-token"); err == nil {
		t.Fatalf("expected FetchAnisette to reject 302 redirect to public http://8.8.8.8")
	}
}

func TestMaybeGunzipNeutralizesGzipBomb(t *testing.T) {
	// 65 MiB of zeros compresses into ~64 KiB (exceeds maxNativeGunzipBytes = 64 MiB).
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	chunk := make([]byte, 1024*1024)
	for i := 0; i < 65; i++ {
		if _, err := zw.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	_ = zw.Close()

	bomb := buf.Bytes()
	out := maybeGunzip(bomb)
	if len(out) > maxNativeGunzipBytes {
		t.Fatalf("maybeGunzip expanded beyond limit: got %d bytes", len(out))
	}
	if !bytes.Equal(out, bomb) {
		t.Fatalf("expected oversized gzip bomb to be rejected safely without truncated partial payload")
	}
}

func TestFetchAnisetteBlocksLocalRedirect(t *testing.T) {
	var reached bool
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
	}))
	defer dest.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dest.URL, http.StatusFound)
	}))
	defer src.Close()
	if _, err := FetchAnisette(src.URL); err == nil || reached {
		t.Fatal("redirect to another server must never be followed")
	}
}

func TestFetchAnisetteLocalProvider(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("request must not include credentials")
		}
		w.Write([]byte(`{"X-Apple-I-MD":"code","X-Apple-I-MD-M":"machine","X-Mme-Device-Id":"device"}`))
	}))
	defer srv.Close()
	a, err := FetchAnisette(srv.URL)
	if err != nil || a["X-Apple-I-MD"] != "code" {
		t.Fatalf("local provider failed: %v", err)
	}
}
