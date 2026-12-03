package agent

// carrier_parse — parse carrier files inline: a wxapkg, decompiled-source zip, APK/IPA/HAR that
// the user sends straight into a conversation or task, with no need to create a target in the
// console first. path is relative to the current working directory (conversation attachments land
// under uploads/) but an absolute path works too. Storing into the carrier library still means
// uploading through the console.

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/carriers"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) carrierParse() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "carrier_parse",
		Description: "Parse a carrier file (a wxapkg mini-program package / decompiled-source zip / APK / IPA / HAR) and return the appid, page list, backend domains, API endpoints and hardcoded secrets. Call it after the user sends a client package in a conversation or task; path is relative to the current working directory (conversation attachments are usually under uploads/), and an absolute path is also accepted.",
		Schema: obj(map[string]any{
			"path": str("file path (relative to the current working directory, or absolute)"),
		}, "path"),
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Path string `json:"path"`
			}
			_ = json.Unmarshal(in, &a)
			p := strings.TrimSpace(a.Path)
			if p == "" {
				return actool.Errorf("path is required"), nil
			}
			full := p
			if !filepath.IsAbs(full) {
				wd := "."
				if tc != nil && tc.WorkingDir != "" {
					wd = tc.WorkingDir
				}
				full = filepath.Join(wd, full)
			}
			kind := carriers.DetectKind(full)
			if kind == "other" {
				return actool.Errorf("unrecognised carrier type (supported: wxapkg / unpacked-source zip / apk / ipa / har / json / js; for .zip make sure it is a decompiled-source package)"), nil
			}
			an, err := carriers.Analyze(full, kind)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("parsing failed: %v", err)), nil
			}
			b, _ := json.Marshal(an)
			return actool.Text(string(b)), nil
		},
	})
}
