package agent

// tools_webshell_test.go — argument binding for the webshell tools.
//
// webshell_plugin's arguments are "an embedded wsConn plus plugin fields": the embedded type is
// unexported, so encoding/json flattens the promoted fields to parse them. If that ever breaks
// (embedding something other than a struct, or adding json:"-"), every connection parameter turns
// into an empty string and the tool only reports "url and password are required", with nothing in
// the error pointing at the cause — hence this dedicated test.

import (
	"encoding/json"
	"testing"
)

func TestWSConnEmbeddedUnmarshal(t *testing.T) {
	var in struct {
		wsConn
		Op         string `json:"op"`
		Filter     string `json:"filter"`
		ScanPorts  string `json:"scan_ports"`
		FilterName string `json:"filter_name"`
	}
	raw := `{"url":"http://t/a.jsp","password":"k","script_type":"jsp","carrier":"java",
		"op":"proc_list","filter":"1234","scan_ports":"80,443","filter_name":"fs"}`
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		t.Fatal(err)
	}
	if in.URL != "http://t/a.jsp" || in.Password != "k" || in.Carrier != "java" || in.ScriptType != "jsp" {
		t.Fatalf("the embedded connection fields were not parsed: %+v", in.wsConn)
	}
	if in.Op != "proc_list" || in.Filter != "1234" || in.ScanPorts != "80,443" || in.FilterName != "fs" {
		t.Fatalf("the plugin fields were not parsed: op=%q filter=%q ports=%q name=%q", in.Op, in.Filter, in.ScanPorts, in.FilterName)
	}

	// Defaults: with encoder/script_type absent, fall back to raw/php (matching webshell_exec)
	var bare struct{ wsConn }
	if err := json.Unmarshal([]byte(`{"url":"u","password":"p"}`), &bare); err != nil {
		t.Fatal(err)
	}
	bare.normalize()
	if bare.Encoder != "raw" || bare.ScriptType != "php" {
		t.Fatalf("wrong defaults: encoder=%q script_type=%q", bare.Encoder, bare.ScriptType)
	}
}
