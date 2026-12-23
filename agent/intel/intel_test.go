package intel

import "testing"

func TestEmbeddedIntelDatasets(t *testing.T) {
	techs := LookupTech("nextjs")
	if len(techs) == 0 || techs[0].Name != "nextjs" {
		t.Fatalf("expected nextjs tech correlation, got %+v", techs)
	}
	pc, ok := LookupPort(445)
	if !ok || pc.Service != "smb" {
		t.Fatalf("expected port 445 smb, got %+v ok=%v", pc, ok)
	}
	chains := MatchAttackChains("SSRF to internal 169.254 metadata")
	if len(chains) == 0 || chains[0].ID != "ssrf_cloud_metadata" {
		t.Fatalf("expected ssrf_cloud_metadata chain, got %+v", chains)
	}
	wafs := DetectWAF(map[string]string{"cf-ray": "abc123", "Server": "cloudflare"}, "Attention Required! | Cloudflare")
	if len(wafs) == 0 || wafs[0].Name != "cloudflare" {
		t.Fatalf("expected cloudflare WAF match, got %+v", wafs)
	}
	rep := CheckFindingEvidence("Reflected XSS", "302 redirect", "302 redirect location: https://target/?test=<script>alert(1)</script>")
	if !rep.PotentialFalsePositive || len(rep.Warnings) == 0 {
		t.Fatalf("expected potential false positive warning, got %+v", rep)
	}
	repWAF := CheckFindingEvidence("SQLi", "blocked", "Cloudflare Ray ID: 12345")
	if !repWAF.WAFBlockDetected {
		t.Fatalf("expected WAFBlockDetected, got %+v", repWAF)
	}
	// Real Cloudflare 403 block pages (as returned on GET ?s=SLEEP(5)) must be
	// recognised, while a normal CDN header on a 200 response must not be.
	for _, page := range []string{
		"HTTP/1.1 403 Forbidden\nServer: cloudflare\nCf-Mitigated: challenge\n\n<title>Attention Required! | Cloudflare</title>",
		"Sorry, you have been blocked\nYou are unable to access fkom.uniku.ac.id",
		"error code: 1020",
		"<title>Access denied | sucuri website firewall</title>",
	} {
		if rep := CheckFindingEvidence("SQLi", "time-based blind", page); !rep.WAFBlockDetected {
			t.Fatalf("expected WAFBlockDetected for %q, got %+v", page, rep)
		}
	}
	if rep := CheckFindingEvidence("SQLi", "time-based blind", "HTTP/1.1 200 OK\nServer: cloudflare\ncf-ray: 8d1f2c3a-SIN\n\n5000ms delay on SLEEP(5)"); rep.WAFBlockDetected {
		t.Fatalf("a normal CDN header on a 200 response must not be a WAF block: %+v", rep)
	}
	// Valid control+bypass PoC (401 + 200 OK) should not trigger AuthFailureDetected.
	repBypass := CheckFindingEvidence("Auth Bypass", "bypassed", "Control: HTTP/1.1 401 Unauthorized\nBypass: HTTP/1.1 200 OK {\"admin\":true}")
	if repBypass.AuthFailureDetected {
		t.Fatalf("did not expect AuthFailureDetected when 200 OK is present, got %+v", repBypass)
	}
	// Pure 401 without 200 OK still triggers AuthFailureDetected.
	repOnly401 := CheckFindingEvidence("Auth Bypass", "failed", "HTTP/1.1 401 Unauthorized")
	if !repOnly401.AuthFailureDetected {
		t.Fatalf("expected AuthFailureDetected when only 401 is present, got %+v", repOnly401)
	}
	SetToolProbe(LookPathProbe())
	defer SetToolProbe(nil)
	cat := SearchToolCatalog("recon", "dns_tls", "", "")
	if len(cat) == 0 {
		t.Fatal("expected dns_tls recon tools in catalog")
	}
	foundNative := false
	for _, item := range cat {
		if item.Name == "dns_lookup" && item.Native && item.Available {
			foundNative = true
		}
	}
	if !foundNative {
		t.Fatalf("expected native dns_lookup available in catalog, got %+v", cat)
	}
}
