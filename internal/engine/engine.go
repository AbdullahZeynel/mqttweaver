// SPDX-License-Identifier: AGPL-3.0-or-later

// Package engine runs the external tools: Podman for containers and the
// network, tcpdump for the capture, ip/tc/ethtool for the links. With Trace set
// it prints the commands it runs, so that they can be repeated by hand.
//
// Rootless Podman keeps its bridges in a separate network namespace, so commands
// that touch a bridge or a veth run through `podman unshare`.
package engine

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/platform"
)

type Engine struct {
	Trace io.Writer // nil: quiet
	Run   string    // label on everything this run creates
	Net   config.NetworkSpec

	mu   sync.Mutex        // guards veth and mac: links change while external machines come and go
	veth map[string]string // container -> host end of its veth pair
	mac  string            // MAC address of the bridge
}

func New(run string, net config.NetworkSpec, trace io.Writer) (*Engine, error) {
	if !platform.Records {
		return nil, errors.New("recording needs Linux. On Windows, install and run MQTTWeaver inside WSL 2; on macOS, inside a Linux virtual machine")
	}
	for _, tool := range []string{"podman", "tcpdump", "ip", "tc", "ethtool", "nsenter"} {
		if _, err := exec.LookPath(tool); err != nil {
			return nil, fmt.Errorf("%s is not installed", tool)
		}
	}
	e := &Engine{Trace: trace, Run: run, Net: net, veth: map[string]string{}}
	if out, err := e.podman("info", "--format", "{{.Host.Security.Rootless}}"); err != nil {
		return nil, err
	} else if out != "true" {
		return nil, errors.New("run Podman as a normal user (rootless); running as root is not tested")
	}
	return e, nil
}

// ownProcessGroup keeps Ctrl-C in the terminal from reaching a child process, so
// that shutdown happens in order.
var ownProcessGroup = platform.OwnGroup()

func (e *Engine) command(name string, args ...string) *exec.Cmd {
	if e.Trace != nil {
		fmt.Fprintf(e.Trace, "  $ %s\n", quote(append([]string{name}, args...)))
	}
	return exec.Command(name, args...)
}

func quote(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		if a == "" || strings.ContainsAny(a, " \t\n'\"$&|;<>()*?{}") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		out[i] = a
	}
	return strings.Join(out, " ")
}

func (e *Engine) podman(args ...string) (string, error) {
	c := e.command("podman", args...)
	c.SysProcAttr = ownProcessGroup
	var out, bad bytes.Buffer
	c.Stdout, c.Stderr = &out, &bad
	if err := c.Run(); err != nil {
		return "", fmt.Errorf("podman %s: %s", args[0], strings.TrimSpace(bad.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

func (e *Engine) Version() string {
	v, _ := e.podman("--version")
	return strings.Replace(v, " version", "", 1)
}

// Pull downloads an image if it is not on this computer. It calls before first,
// because a download can take a while.
func (e *Engine) Pull(image string, before func()) error {
	if _, err := e.podman("image", "exists", image); err == nil {
		return nil
	}
	before()
	_, err := e.podman("pull", "-q", image)
	return err
}

// Image builds the device image from a static binary, unless it already exists.
// It calls before if it has to build.
func (e *Engine) Image(dockerfile, binary string, before func()) (string, error) {
	raw, err := os.ReadFile(binary)
	if err != nil {
		return "", err
	}
	recipe, err := os.ReadFile(dockerfile)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append(raw, recipe...))
	tag := "localhost/mqttweaver-device:" + hex.EncodeToString(sum[:6])
	if _, err := e.podman("image", "exists", tag); err == nil {
		return tag, nil
	}
	before()
	dir, err := os.MkdirTemp("", "mqttweaver-image-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, "mqttweaver"), raw, 0o755); err != nil {
		return "", err
	}
	if _, err = e.podman("build", "-q", "--label", "mqttweaver.image=1", "-t", tag, "-f", dockerfile, dir); err == nil {
		// Remove unused older images. Images less than an hour old may belong to
		// another run that is starting.
		e.podman("image", "prune", "-a", "-f", "--filter", "label=mqttweaver.image=1", "--filter", "until=1h")
	}
	return tag, err
}

// Network creates an internal network without DNS. The MTU is set because
// rootless Podman would otherwise use up to 65,520 bytes.
func (e *Engine) Network() error {
	_, err := e.podman("network", "create", "--internal", "--disable-dns", "--opt", "mtu="+strconv.Itoa(e.Net.MTU),
		"--subnet", e.Net.Subnet, "--interface-name", e.Net.Bridge, "--label", "mqttweaver.run="+e.Run, e.Net.Name)
	if err != nil && strings.Contains(err.Error(), "subnet") {
		return fmt.Errorf("%s is already in use; change network.subnet in the project, or remove an old run with `mqttweaver down` (%w)", e.Net.Subnet, err)
	}
	return err
}

// Container describes a container to start on the network.
type Container struct {
	Name, Image, IP, MAC string
	Net                  config.Net
	Mounts               []string // host:container[:ro]
	Args                 []string
}

func (e *Engine) name(c string) string { return "mqttweaver-" + e.Run + "-" + c }

func (e *Engine) Start(c Container) error {
	args := []string{"run", "-d", "--name", e.name(c.Name), "--hostname", c.Name, "--label", "mqttweaver.run=" + e.Run,
		"--network", e.Net.Name, "--ip", c.IP, "--mac-address", c.MAC, "--log-driver", "none", "--tz", "local",
		"--sysctl", "net.ipv6.conf.all.disable_ipv6=1", "--sysctl", "net.ipv6.conf.default.disable_ipv6=1"}
	if c.Net.TTL > 0 {
		args = append(args, "--sysctl", "net.ipv4.ip_default_ttl="+strconv.Itoa(c.Net.TTL))
	}
	for key, on := range map[string]*bool{"tcp_timestamps": c.Net.Timestamps, "tcp_sack": c.Net.SACK, "tcp_window_scaling": c.Net.Scaling} {
		if on != nil {
			v := "0"
			if *on {
				v = "1"
			}
			args = append(args, "--sysctl", "net.ipv4."+key+"="+v)
		}
	}
	for _, m := range c.Mounts {
		args = append(args, "-v", m)
	}
	_, err := e.podman(append(append(args, c.Image), c.Args...)...)
	return err
}

// ConfigureLinks turns off offloading on the veth pairs and applies the link
// settings. With offloading on, the capture shows packets larger than the MTU.
func (e *Engine) ConfigureLinks(links map[string]config.LinkSpec) error {
	const offloadOff = "tx off tso off gso off gro off"
	var s strings.Builder
	// The bridge gets no address and sends no multicast traffic of its own.
	fmt.Fprintf(&s, `set -e
b=%s
sysctl -qw net.ipv6.conf.$b.disable_ipv6=1
ip link set $b type bridge mcast_snooping 0
ip addr flush dev $b
echo bridge $(ip -o link show $b | sed 's/.*ether \([0-9a-f:]*\).*/\1/')
`, e.Net.Bridge)
	names := make([]string, 0, len(links))
	for name, l := range links {
		pid, err := e.podman("inspect", "--format", "{{.State.Pid}}", e.name(name))
		if err != nil {
			return err
		}
		if pid == "0" {
			return fmt.Errorf("%s is not running", name)
		}
		in := "nsenter -t " + pid + " -n "
		fmt.Fprintf(&s, "%sethtool -K eth0 %s >/dev/null 2>&1\n", in, offloadOff)
		fmt.Fprintf(&s, "n=$(%sip -o link show eth0 | sed 's/.*eth0@if\\([0-9]*\\).*/\\1/')\n", in)
		fmt.Fprintf(&s, "v=$(ip -o link | sed -n \"s/^$n: \\([^@:]*\\).*/\\1/p\")\n")
		fmt.Fprintf(&s, "ethtool -K $v %s >/dev/null 2>&1\necho %s $v\n", offloadOff, name)
		if q := netem(l); q != "" { // half on each end, so that both directions are affected
			fmt.Fprintf(&s, "%stc qdisc add dev eth0 root netem %s\ntc qdisc add dev $v root netem %s\n", in, q, q)
		}
		names = append(names, name)
	}
	out, err := e.unshare(s.String())
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, line := range strings.Split(out, "\n") {
		if name, v, ok := strings.Cut(strings.TrimSpace(line), " "); ok && name == "bridge" {
			e.mac = v
		} else if ok {
			e.veth[name] = v
		}
	}
	if len(e.mac) != 17 {
		return fmt.Errorf("cannot read the address of the bridge: %q", e.mac)
	}
	for _, name := range names {
		if e.veth[name] == "" {
			return fmt.Errorf("%s: veth interface not found", name)
		}
	}
	return nil
}

func netem(l config.LinkSpec) string {
	var q []string
	if l.DelayUS > 0 {
		q = append(q, fmt.Sprintf("delay %dus", l.DelayUS/2))
		if l.JitterUS > 0 {
			q = append(q, fmt.Sprintf("%dus distribution normal", l.JitterUS/2))
		}
	}
	if l.Loss > 0 {
		q = append(q, fmt.Sprintf("loss %g%%", l.Loss/2))
	}
	if l.Rate != "" {
		q = append(q, "rate "+l.Rate)
	}
	return strings.Join(q, " ")
}

// unshare runs a shell script in the network namespace of the bridge.
func (e *Engine) unshare(script string) (string, error) {
	if e.Trace != nil {
		fmt.Fprintf(e.Trace, "  $ podman unshare --rootless-netns sh <<'EOF'\n%sEOF\n", script)
	}
	c := exec.Command("podman", "unshare", "--rootless-netns", "sh")
	c.SysProcAttr = ownProcessGroup
	c.Stdin = strings.NewReader(script)
	var out, bad bytes.Buffer
	c.Stdout, c.Stderr = &out, &bad
	if err := c.Run(); err != nil {
		return "", fmt.Errorf("network setup: %w: %s", err, strings.TrimSpace(bad.String()))
	}
	return out.String(), nil
}

// SetLink takes the link of a container down or up.
func (e *Engine) SetLink(name string, up bool) error {
	e.mu.Lock()
	v := e.veth[name]
	e.mu.Unlock()
	if v == "" {
		return fmt.Errorf("%s is not on the network", name)
	}
	state := "down"
	if up {
		state = "up"
	}
	_, err := e.unshare("ip link set " + v + " " + state + "\n")
	return err
}

// Capture is a running tcpdump on the bridge, which sees every packet once.
type Capture struct {
	Ended <-chan struct{} // closed when tcpdump exits for any reason
	cmd   *exec.Cmd
	log   *os.File
}

// PID is the process group of the capture.
func (c *Capture) PID() int { return c.cmd.Process.Pid }

// Capture starts tcpdump. Call it after ConfigureLinks, which reads the MAC
// address of the bridge.
func (e *Engine) Capture(file, log string) (*Capture, error) {
	f, err := os.Create(log)
	if err != nil {
		return nil, err
	}
	// Some distributions let tcpdump change to a user of its own (-Z), which would then
	// own the capture.
	c := e.command("podman", "unshare", "--rootless-netns", "tcpdump", "-Z", "root", "-i", e.Net.Bridge, "-n", "-s", "0", "-B", "16384", "-U", "-w", file,
		// The network is IPv4 only. This drops the IPv6 report a new interface sends
		// before IPv6 is disabled, and frames sent by the bridge itself.
		"not", "ip6", "and", "not", "ether", "src", e.mac)
	c.Stderr = f
	c.SysProcAttr = ownProcessGroup
	if err := c.Start(); err != nil {
		return nil, err
	}
	ended := make(chan struct{})
	go func() {
		c.Wait()
		close(ended)
	}()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if b, _ := os.ReadFile(log); bytes.Contains(b, []byte("listening on")) {
			return &Capture{ended, c, f}, nil
		}
	}
	platform.Kill(-c.Process.Pid, syscall.SIGKILL)
	b, _ := os.ReadFile(log)
	return nil, fmt.Errorf("the capture did not start: %s", strings.TrimSpace(string(b)))
}

func (c *Capture) Stop() error {
	defer c.log.Close()
	select {
	case <-c.Ended:
		return nil
	default:
	}
	// The kernel hands packets over in blocks and holds a partly filled one for up to
	// a second. A signal sent earlier would lose the last packets of the run.
	time.Sleep(1500 * time.Millisecond)
	platform.Kill(-c.PID(), syscall.SIGINT)
	select {
	case <-c.Ended:
		return nil
	case <-time.After(10 * time.Second):
		platform.Kill(-c.PID(), syscall.SIGKILL)
		return errors.New("tcpdump did not stop and was killed")
	}
}

// Stop removes one container and its anonymous volumes. The process has the given
// time to shut down.
func (e *Engine) Stop(name string, seconds int) error {
	e.mu.Lock()
	delete(e.veth, name)
	e.mu.Unlock()
	_, err := e.podman("rm", "-f", "-v", "-t", strconv.Itoa(seconds), e.name(name))
	return err
}

// Running reports whether a container is running.
func (e *Engine) Running(name string) bool {
	s, err := e.podman("inspect", "--format", "{{.State.Running}}", e.name(name))
	return err == nil && s == "true"
}

// Shell opens a shell inside a running device.
func (e *Engine) Shell(name string) error {
	c := exec.Command("podman", "exec", "-it", e.name(name), "sh")
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	return c.Run()
}

// Clean removes the containers, anonymous volumes and networks of this run.
func (e *Engine) Clean() error {
	ids, err := e.podman("ps", "-aq", "--filter", "label=mqttweaver.run="+e.Run)
	if err == nil && ids != "" {
		_, err = e.podman(append([]string{"rm", "-f", "-v", "-t", "0"}, strings.Fields(ids)...)...)
	}
	if nets, e2 := e.podman("network", "ls", "-q", "--filter", "label=mqttweaver.run="+e.Run); e2 == nil && nets != "" {
		_, e2 = e.podman(append([]string{"network", "rm", "-f"}, strings.Fields(nets)...)...)
		err = errors.Join(err, e2)
	}
	return err
}

// Leftovers lists runs that still have containers or networks.
func Leftovers() ([]string, error) {
	e := &Engine{}
	var out []string
	for _, args := range [][]string{{"ps", "-a"}, {"network", "ls"}} {
		s, err := e.podman(append(args, "--filter", "label=mqttweaver.run", "--format", "json")...)
		if err != nil {
			return nil, err
		}
		var found []struct{ Labels map[string]string }
		if err := json.Unmarshal([]byte(cmp.Or(s, "[]")), &found); err != nil {
			return nil, fmt.Errorf("podman %s: %w", args[0], err)
		}
		for _, x := range found {
			if r := x.Labels["mqttweaver.run"]; r != "" && !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out, nil
}
