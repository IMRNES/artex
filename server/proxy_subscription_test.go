package server

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "modernc.org/sqlite"
)

// subscriptionServer builds a Server backed by an in-memory settings table so
// proxySubCheck can read proxy_check_url / global_proxy_subscription without
// a Postgres instance.
func subscriptionServer(t *testing.T) *Server {
	t.Helper()
	raw, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	raw.SetMaxOpenConns(1)
	if _, err := raw.Exec(`CREATE TABLE settings (
		key TEXT PRIMARY KEY, value TEXT NOT NULL,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		t.Fatal(err)
	}
	return &Server{m: &Manager{pg: &db.DB{DB: raw}}}
}

func TestProxySubCheckUsesEchoURL(t *testing.T) {
	serverTLS, pool := testTLS(t)
	trustTestTLS(t, pool)

	// A healthy SOCKS5 node that answers the configured echo URL with an exit IP,
	// and a second node with the wrong password.
	good := newFakeSOCKS5(t, 0x02, "u", checkSecret, serverTLS, ipReply("198.51.100.9"))
	bad := newFakeSOCKS5(t, 0x02, "u", checkSecret, serverTLS, ipReply("198.51.100.10"))

	sub := strings.Join([]string{
		"socks5://u:" + checkSecret + "@" + good.addr,
		"socks5://u:wrong@" + bad.addr,
	}, "\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(sub))

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(encoded))
	}))
	t.Cleanup(subSrv.Close)

	s := subscriptionServer(t)
	if _, err := s.m.PG().Exec(`INSERT INTO settings (key,value) VALUES
		('global_proxy_subscription',$1),('proxy_check_url',$2)`,
		subSrv.URL, "https://example.com/ip"); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.proxySubCheck(rec, httptest.NewRequest(http.MethodGet, "/api/settings/proxy-subscription/check", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	var body struct {
		Nodes []struct {
			Proxy    string `json:"proxy"`
			OK       bool   `json:"ok"`
			Mode     string `json:"mode"`
			EgressIP string `json:"egress_ip"`
			Error    string `json:"error"`
		} `json:"nodes"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Total != 2 || len(body.Nodes) != 2 {
		t.Fatalf("got %+v", body)
	}
	// Healthy node sorts first, in echo mode, with the exit IP learned from the
	// configured echo URL.
	if !body.Nodes[0].OK || body.Nodes[0].Mode != proxyCheckEcho || body.Nodes[0].EgressIP != "198.51.100.9" {
		t.Fatalf("healthy node = %+v", body.Nodes[0])
	}
	if body.Nodes[1].OK || body.Nodes[1].Error != msgProxyCheckAuth {
		t.Fatalf("bad-password node = %+v", body.Nodes[1])
	}
	// The check actually went through the configured echo URL, not a fixed host.
	_, targets, paths := good.seen()
	if len(targets) != 1 || targets[0] != "example.com:443" || len(paths) != 1 || paths[0] != "/ip" {
		t.Fatalf("echo target = %q path = %q", targets, paths)
	}
}

func TestProxySubCheckReachabilityWhenNoEchoURL(t *testing.T) {
	socksOpen := newFakeSOCKS5(t, 0x00, "", "", nil, echoReply{})
	encoded := base64.StdEncoding.EncodeToString([]byte("socks5://" + socksOpen.addr))

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(encoded))
	}))
	t.Cleanup(subSrv.Close)
	s := subscriptionServer(t)
	if _, err := s.m.PG().Exec(`INSERT INTO settings (key,value) VALUES ('global_proxy_subscription',$1)`, subSrv.URL); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.proxySubCheck(rec, httptest.NewRequest(http.MethodGet, "/api/settings/proxy-subscription/check", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	var body struct {
		Nodes []struct {
			OK   bool   `json:"ok"`
			Mode string `json:"mode"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Nodes) != 1 || !body.Nodes[0].OK || body.Nodes[0].Mode != proxyCheckReachability {
		t.Fatalf("reachability check = %+v", body)
	}
}

func TestProxySubCheckRejectsInvalidEchoURL(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("socks5://127.0.0.1:1"))
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(encoded))
	}))
	t.Cleanup(subSrv.Close)
	s := subscriptionServer(t)
	if _, err := s.m.PG().Exec(`INSERT INTO settings (key,value) VALUES
		('global_proxy_subscription',$1),('proxy_check_url',$2)`,
		subSrv.URL, "ftp://not-allowed/"); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.proxySubCheck(rec, httptest.NewRequest(http.MethodGet, "/api/settings/proxy-subscription/check", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409: %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "http:// or https://") {
		t.Fatalf("body = %s", rec.Body)
	}
}
