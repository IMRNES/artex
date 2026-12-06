package server

// taskcontainer.go — one Kali container per task (semantics ported from sentinel's docker.ts, adapted to
// ARTEX running directly on a VM): once the switch is on, Bash calls inside a task (TaskID>0) run through
// `docker exec artex-task-<id>` — the mess and risk of tool installs/scans/brute forcing are confined to a
// disposable container and the VM host stays clean; chats (TaskID=0) are not containerized (they need the host's adb etc.).
// The image defaults to kalilinux/kali-rolling (image name/mirror prefix are configurable); mounting <workDir> at the same
// path keeps the SDK file tools (host side) and the in-container paths identical; host networking (configurable).
// Containers are created lazily (ensureRunning on the first Bash call), kept when the task is deleted (clean up manually),
// and orphaned containers are cleaned up automatically at startup.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/server/perm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	containerSettingEnabled = "task_container.enabled"
	containerSettingImage   = "task_container.image"
	containerSettingNetwork = "task_container.network" // host / bridge
	defaultContainerImage   = "forang-agent:latest"    // repo docker/forang-agent.Dockerfile (bundled tool set)
	agentDockerfileName     = "forang-agent.Dockerfile"
	agentImageBuildTimeout  = 20 * time.Minute
)

func (s *Server) containerConfig() (on bool, image, network string) {
	image, network = defaultContainerImage, "host"
	if s.m.pg == nil {
		return
	}
	if v, ok, _ := s.m.pg.GetSetting(containerSettingEnabled); ok {
		on = v == "true" || v == "1"
	}
	if v, ok, _ := s.m.pg.GetSetting(containerSettingImage); ok && strings.TrimSpace(v) != "" {
		image = strings.TrimSpace(v)
	}
	if v, ok, _ := s.m.pg.GetSetting(containerSettingNetwork); ok && (v == "host" || v == "bridge") {
		network = v
	}
	return
}

// Read the API configuration in one snapshot, distinguishing missing settings
// (defaults) from an unavailable database (an error, never a successful default).
func (s *Server) readContainerConfig() (map[string]any, error) {
	if s.m.pg == nil {
		return nil, fmt.Errorf("task container database is unavailable")
	}
	values, err := s.m.pg.GetSettings(containerSettingEnabled, containerSettingImage, containerSettingNetwork)
	if err != nil {
		return nil, err
	}
	image, network := defaultContainerImage, "host"
	if value := strings.TrimSpace(values[containerSettingImage]); value != "" {
		image = value
	}
	if value := values[containerSettingNetwork]; value == "host" || value == "bridge" {
		network = value
	}
	enabled := values[containerSettingEnabled]
	return map[string]any{"enabled": enabled == "true" || enabled == "1", "image": image, "network": network}, nil
}

func containerName(taskID int64) string { return fmt.Sprintf("artex-task-%d", taskID) }

func dockerCmd(ctx context.Context, args ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	var buf bytes.Buffer
	cmd := exec.CommandContext(c, "docker", args...)
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

// ensureAgentImage builds the image automatically from the bundled Dockerfile when it is missing (forang-agent bundles
// curl/python3/nmap/sqlmap and friends — a bare kali image does not even have curl, leaving the agent to fall back to
// repeater_send). Image names other than forang-agent are not auto-built (custom images are managed by their owner).
// Dockerfile lookup order: executable directory/docker/ → workRoot/docker/.
func ensureAgentImage(ctx context.Context, image string) error {
	out, err := dockerCmd(ctx, "image", "inspect", image)
	if err == nil {
		return nil // already present
	}
	_ = out
	if !strings.HasPrefix(image, "forang-agent") {
		return nil // custom image: do not auto-build
	}
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	candidates := []string{
		filepath.Join(filepath.Dir(exe), "docker", agentDockerfileName),
		filepath.Join(workRoot, "docker", agentDockerfileName),
	}
	var dir string
	for _, c := range candidates {
		if st, serr := os.Stat(c); serr == nil && !st.IsDir() {
			dir = filepath.Dir(c)
			break
		}
	}
	if dir == "" {
		return fmt.Errorf("could not find %s (image not built and no Dockerfile in the bundled directory); place docker/forang-agent.Dockerfile and restart, or run docker build manually", agentDockerfileName)
	}
	log.Printf("[container] image %s is missing, building it automatically (%s, up to %s)…", image, dir, agentImageBuildTimeout)
	if err := buildAgentImage(ctx, image, dir); err != nil {
		return fmt.Errorf("automatic build failed: %v (you can run it manually: docker build -t %s %s)", err, image, dir)
	}
	log.Printf("[container] image %s built", image)
	return nil
}

// buildAgentImage runs docker build (long timeout; behind a slow network, set the APT_MIRROR build-arg
// to a mirror first — by default the Dockerfile's built-in sources are used).
func buildAgentImage(ctx context.Context, image, dir string) error {
	c, cancel := context.WithTimeout(ctx, agentImageBuildTimeout)
	defer cancel()
	var buf bytes.Buffer
	cmd := exec.CommandContext(c, "docker", "build", "-t", image, "-f", filepath.Join(dir, agentDockerfileName), dir)
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Run(); err != nil {
		tail := buf.String()
		if len(tail) > 800 {
			tail = tail[len(tail)-800:]
		}
		return fmt.Errorf("%v: %s", err, tail)
	}
	return nil
}

// ensureTaskContainer: create+start if absent, start it if it exists but is not running.
func ensureTaskContainer(ctx context.Context, taskID int64, image, network string) error {
	name := containerName(taskID)
	out, err := dockerCmd(ctx, "inspect", "-f", "{{.State.Running}}", name)
	if err == nil {
		if strings.TrimSpace(out) == "true" {
			return nil
		}
		if _, serr := dockerCmd(ctx, "start", name); serr == nil {
			return nil
		}
		// exists but broken: remove and recreate.
		_, _ = dockerCmd(ctx, "rm", "-f", name)
	}
	if err := ensureAgentImage(ctx, image); err != nil {
		return fmt.Errorf("task image %s is unavailable: %v", image, err)
	}
	args := []string{"run", "-d", "--name", name}
	if network == "host" {
		args = append(args, "--network", "host")
	}
	// same-path mount (sentinel semantics): host <workDir> == in-container path, so the SDK file tools and
	// the container Bash see the same files. workDir = m.dir (the platform data root).
	args = append(args, "-v", fmt.Sprintf("%s:%s", workRoot, workRoot), image, "sleep", "infinity")
	out, err = dockerCmd(ctx, args...)
	if err != nil {
		return fmt.Errorf("failed to create the container: %v %s", err, strings.TrimSpace(out))
	}
	log.Printf("[container] container for task %d created (%s/%s)", taskID, image, network)
	return nil
}

// workRoot is the platform root mounted into the container (filled from m.dir in server New).
var workRoot = "/root/Desktop/artex"

// dockerBashTool builds a containerized version with the same name and schema as the SDK Bash: calls go through
// docker exec -w <cwd>. cwd is not available from the toolcontext — the SDK Bash takes cwd from the
// session working directory, so here we cd on demand under workRoot (the command can cd itself; -w sets the platform root).
func dockerBashTool(taskID int64, image, network string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "Bash",
		Description: "Run a command inside the task's dedicated Kali container (isolated environment; apt install tools first). Parameters are the same as standard Bash.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"command":    map[string]any{"type": "string", "description": "shell command to execute"},
				"timeout_ms": map[string]any{"type": "integer", "description": "timeout in milliseconds, default 120000"},
			},
			"required": []string{"command"},
		},
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Command   string `json:"command"`
				TimeoutMs int    `json:"timeout_ms"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.Command) == "" {
				return actool.Errorf("command is required"), nil
			}
			if err := ensureTaskContainer(ctx, taskID, image, network); err != nil {
				return actool.Errorf("container not ready: " + err.Error()), nil
			}
			timeout := time.Duration(a.TimeoutMs) * time.Millisecond
			if timeout <= 0 {
				timeout = 120 * time.Second
			}
			if timeout > 10*time.Minute {
				timeout = 10 * time.Minute
			}
			c, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			var buf bytes.Buffer
			cmd := exec.CommandContext(c, "docker", "exec", "-w", workRoot, containerName(taskID), "sh", "-c", a.Command)
			cmd.Stdout, cmd.Stderr = &buf, &buf
			err := cmd.Run()
			out := buf.String()
			const cap = 30000
			if len(out) > cap {
				out = out[:cap] + "\n…(output truncated)"
			}
			if err != nil && c.Err() == context.DeadlineExceeded {
				return actool.Text(out + "\n(timed out)"), nil
			}
			if err != nil {
				return actool.Text(fmt.Sprintf("%s\n(abnormal exit code: %v)", out, err)), nil
			}
			return actool.Text(out), nil
		},
	})
}

// swapBashForContainers hooks in after ToolResolve (called from server.assembly):
// container mode on && this is a task run && the tool is the SDK Bash → swap in the docker exec version.
func (s *Server) swapBashForContainers(ctx context.Context, tools []actool.CoreTool) []actool.CoreTool {
	if agent.SandboxRequired() || s.sandboxMode == sandbox.ModeRequired {
		return tools
	}
	on, image, network := s.containerConfig()
	if !on {
		return tools
	}
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID == 0 {
		return tools
	}
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		if t.Name() == "Bash" {
			out = append(out, dockerBashTool(ri.TaskID, image, network))
			continue
		}
		out = append(out, t)
	}
	return out
}

// cleanupOrphanContainers deletes artex-task-* containers whose task no longer exists at startup.
func (s *Server) cleanupOrphanContainers() {
	if agent.SandboxRequired() || s.sandboxMode == sandbox.ModeRequired {
		return
	}
	if s.m.pg == nil {
		return // never clean up when the DB is unavailable: taskExists is always false for nil, which would wipe every task container
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := dockerCmd(ctx, "ps", "-a", "--format", "{{.Names}}")
	if err != nil {
		return
	}
	for _, name := range strings.Split(out, "\n") {
		name = strings.TrimSpace(name)
		if !strings.HasPrefix(name, "artex-task-") {
			continue
		}
		var id int64
		if _, err := fmt.Sscanf(strings.TrimPrefix(name, "artex-task-"), "%d", &id); err != nil || !s.taskExists(id) {
			_, _ = dockerCmd(ctx, "rm", "-f", name)
			log.Printf("[container] cleaned up orphaned container %s", name)
		}
	}
}

func (s *Server) taskExists(id int64) bool {
	if id <= 0 || s.m.pg == nil {
		return false
	}
	var one int
	return s.m.pg.QueryRow(`SELECT 1 FROM tasks WHERE id=$1`, id).Scan(&one) == nil
}

// ---------- HTTP ----------

func (s *Server) registerContainerRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/task-container", perm.Authenticated, s.containerGet)
	s.handle(mux, "PUT /api/task-container", perm.Authenticated, s.containerSet)
}

func (s *Server) containerGet(w http.ResponseWriter, r *http.Request) {
	config, err := s.readContainerConfig()
	if err != nil {
		log.Printf("[task-container] failed to read configuration: %v", err)
		writeErr(w, http.StatusServiceUnavailable, "failed to load task container configuration")
		return
	}
	writeJSON(w, http.StatusOK, config)
}

func (s *Server) containerSet(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled *bool   `json:"enabled"`
		Image   *string `json:"image"`
		Network *string `json:"network"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, "invalid request body")
		return
	}
	values := make(map[string]string)
	if body.Enabled != nil {
		values[containerSettingEnabled] = boolStr(*body.Enabled)
	}
	if body.Image != nil && strings.TrimSpace(*body.Image) != "" {
		values[containerSettingImage] = strings.TrimSpace(*body.Image)
	}
	if body.Network != nil && (*body.Network == "host" || *body.Network == "bridge") {
		values[containerSettingNetwork] = *body.Network
	}
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "task container database is unavailable")
		return
	}
	if err := s.m.pg.SetSettings(values); err != nil {
		log.Printf("[task-container] failed to save configuration: %v", err)
		writeErr(w, http.StatusInternalServerError, "failed to save task container configuration")
		return
	}
	s.containerGet(w, r)
}
