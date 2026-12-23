package server

import "testing"

func TestParsePublicGitRepoURL(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		wantURL  string
		wantSlug string
		wantOK   bool
	}{
		{
			name:     "github_git_url",
			raw:      "https://github.com/prabogo/prabogo.git",
			wantURL:  "https://github.com/prabogo/prabogo.git",
			wantSlug: "prabogo-prabogo",
			wantOK:   true,
		},
		{
			name:     "github_web_url_with_punctuation",
			raw:      "https://github.com/owner/repo,",
			wantURL:  "https://github.com/owner/repo.git",
			wantSlug: "owner-repo",
			wantOK:   true,
		},
		{
			name:     "github_tree_url",
			raw:      "https://github.com/owner/repo/tree/main/src",
			wantURL:  "https://github.com/owner/repo.git",
			wantSlug: "owner-repo",
			wantOK:   true,
		},
		{
			name:     "gitlab_url",
			raw:      "https://gitlab.com/org/project",
			wantURL:  "https://gitlab.com/org/project.git",
			wantSlug: "org-project",
			wantOK:   true,
		},
		{
			name:     "custom_host_dot_git",
			raw:      "https://git.example.org/team/app.git",
			wantURL:  "https://git.example.org/team/app.git",
			wantSlug: "team-app",
			wantOK:   true,
		},
		{name: "reject_non_git_web_url", raw: "https://docs.near-intents.org/mcp", wantOK: false},
		{name: "reject_file_scheme", raw: "file:///etc/passwd", wantOK: false},
		{name: "reject_http_scheme", raw: "http://github.com/owner/repo.git", wantOK: false},
		{name: "reject_creds", raw: "https://user:pass@github.com/owner/repo.git", wantOK: false},
		{name: "reject_localhost", raw: "https://localhost/owner/repo.git", wantOK: false},
		{name: "reject_private_ip", raw: "https://127.0.0.1/owner/repo.git", wantOK: false},
		{name: "reject_option_injection", raw: "--upload-pack=evil", wantOK: false},
		{name: "reject_missing_repo", raw: "https://github.com/owner", wantOK: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotURL, gotSlug, gotOK := parsePublicGitRepoURL(tc.raw)
			if gotOK != tc.wantOK {
				t.Fatalf("ok = %v, want %v (url=%q)", gotOK, tc.wantOK, gotURL)
			}
			if !tc.wantOK {
				return
			}
			if gotURL != tc.wantURL {
				t.Fatalf("url = %q, want %q", gotURL, tc.wantURL)
			}
			if gotSlug != tc.wantSlug {
				t.Fatalf("slug = %q, want %q", gotSlug, tc.wantSlug)
			}
		})
	}
}

func TestFindPublicGitRepoURL(t *testing.T) {
	got, slug, ok := findPublicGitRepoURL("Perform zero day research at make sure it valid finding https://github.com/prabogo/prabogo.git")
	if !ok {
		t.Fatal("expected to detect public git repo URL")
	}
	if got != "https://github.com/prabogo/prabogo.git" || slug != "prabogo-prabogo" {
		t.Fatalf("got (%q, %q)", got, slug)
	}
}
