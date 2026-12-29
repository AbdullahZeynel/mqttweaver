// SPDX-License-Identifier: AGPL-3.0-or-later

package run

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AbdullahZeynel/mqttweaver/internal/agent"
	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/engine"
	"github.com/AbdullahZeynel/mqttweaver/internal/export"
	"github.com/AbdullahZeynel/mqttweaver/internal/pcap"
	"github.com/AbdullahZeynel/mqttweaver/internal/platform"
)

type manager struct {
	Options
	spec      *config.Spec
	dir       string // run folder
	sock      string // short folder for the control sockets
	eng       *engine.Engine
	image     string
	passwords map[string]string

	mu       sync.Mutex
	event    int
	commands *os.File
	external map[string]bool      // external machines now on the network
	cutUntil map[string]time.Time // cut links and when they come back up
	running  bool
}

// Up records a project from start to end and returns the run folder.
func Up(ctx context.Context, o Options) (dir string, err error) {
	p, spec, streams, err := Prepare(o)
	if err != nil {
		return "", err
	}
	steps, err := scenario(o, p, spec)
	if err != nil {
		return "", err
	}
	count := 0
	for _, s := range streams {
		count += s.Len()
	}
	if changed := o.changedModules(o.Replay); o.Replay != "" && len(changed) > 0 {
		o.say("! modules changed since that run: %s. The old ones are in %s", strings.Join(changed, ", "), filepath.Join(o.Replay, "modules"))
	}
	o.say("✓ project read: %s, %s, %s, will take %s", plural(len(spec.Devices), "device"),
		plural(len(spec.Listeners), "listener"), plural(count, "reading"), Clock(o.length(spec)))

	if !survivesLogout() {
		o.say("! this run ends when you log out; to prevent that, run: loginctl enable-linger")
	}

	m := &manager{Options: o, spec: spec, external: map[string]bool{}, cutUntil: map[string]time.Time{}}
	lock, err := m.reserveName(spec.Project + "-" + time.Now().Format("20060102-150405"))
	if err != nil {
		return "", err
	}
	defer lock.Close()
	defer os.RemoveAll(m.sock)
	if err := m.writeLive(0); err != nil { // before the network exists, so that `mqttweaver down` can tell whose it is
		return "", err
	}
	spec.Tool = Version
	var trace = o.Out
	if !o.Trace {
		trace = nil
	}
	if m.eng, err = engine.New(spec.Run, spec.Network, trace); err != nil {
		return "", err
	}
	spec.Engine = m.eng.Version()
	if err := m.images(); err != nil {
		return "", err
	}
	if m.dir, err = writeRunFolder(o, p, spec, streams); err != nil {
		return "", err
	}
	if m.commands, err = os.OpenFile(filepath.Join(m.dir, "commands.jsonl"), os.O_WRONLY|os.O_APPEND, 0); err != nil {
		return "", err
	}
	defer m.commands.Close()
	defer m.keepAwake()()

	// Containers may exist from here on.
	defer func() {
		if e := m.eng.Clean(); e != nil && err == nil {
			err = e
		}
	}()
	err = m.play(ctx, steps)
	return m.dir, errors.Join(err, saveBrokerLogs(m.sock, m.dir))
}

// images downloads the image of the broker and builds the one of the devices. Runs that
// start at the same time do this one after another, because they share the files.
func (m *manager) images() error {
	defer exclusive("build", func() {})()
	binary, err := build(m.Home)
	if err != nil {
		return err
	}
	broker := m.spec.Broker.Image
	if err := m.eng.Pull(broker, func() { m.say("  downloading %s", broker) }); err != nil {
		return err
	}
	m.image, err = m.eng.Image(filepath.Join(m.Home, "Dockerfile"), binary, func() { m.say("  building the device image") })
	return err
}

// Evaluate exports a finished run, and decrypts it if the project asks for both kinds
// of capture.
func Evaluate(dir string, out io.Writer) error {
	spec, err := readSpec(dir)
	if err != nil {
		return err
	}
	if err := Export(dir, out); err != nil || spec.Record != "both" {
		return err
	}
	return Decrypt(dir, out)
}

// Turn waits until no other process exports, decrypts or checks a run. The returned
// function ends the turn. After a long run these steps need much memory, and several
// networks often end at the same time.
func Turn(out io.Writer) func() {
	return exclusive("evaluation", func() { fmt.Fprintln(out, "  waiting until another run is evaluated") })
}

// exclusive waits until no other process is in the same step, and returns a function that
// ends the step. If it has to wait, it calls waiting first.
func exclusive(step string, waiting func()) func() {
	for first := true; ; first = false {
		lock, err := lockDir(filepath.Join(runtimeRoot(), step))
		if lock != nil || err != nil {
			return func() { lock.Close() }
		}
		if first {
			waiting()
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// reserveName picks a run name that no running process uses, since two runs may
// start in the same second, and locks its socket folder.
func (m *manager) reserveName(want string) (*os.File, error) {
	s := m.spec
	for n := 1; n < 100; n++ {
		if s.Run = want; n > 1 {
			s.Run += "-" + strconv.Itoa(n)
		}
		id := shortID(s.Run)
		s.Network.Name, s.Network.Bridge, m.sock = "mqttweaver-"+s.Run, "mqw"+id, filepath.Join(runtimeRoot(), id)
		if lock, err := lockDir(m.sock); err != nil || lock != nil {
			return lock, err
		}
	}
	return nil, fmt.Errorf("too many runs are called %s", want)
}

// writeLive writes live.json for this run.
func (m *manager) writeLive(capture int) error {
	return writeJSON(filepath.Join(m.sock, "live.json"), Live{Run: m.spec.Run, Dir: m.dir, PID: os.Getpid(), Capture: capture})
}

// Decrypt writes capture-plain.pcap next to an encrypted capture.
func Decrypt(dir string, out io.Writer) error {
	spec, err := readSpec(dir)
	if err != nil {
		return err
	}
	if !spec.Broker.TLS {
		return errors.New("this recording is not encrypted")
	}
	defer Turn(out)()
	keys, err := pcap.LoadKeys(filepath.Join(dir, "keys.log"))
	if err != nil {
		return err
	}
	to := filepath.Join(dir, "capture-plain.pcap")
	rep, err := pcap.Plain(filepath.Join(dir, "capture.pcap"), to, export.Ports(spec), pcap.Ports{MQTT: 1883, WebSocket: 9001}, keys)
	if err != nil {
		return err
	}
	reportGaps(rep, out)
	fmt.Fprintf(out, "✓ decrypted copy: %s (port %d → 1883)\n", to, spec.Broker.Port)
	return nil
}

// reportGaps prints what is missing from the capture.
func reportGaps(r pcap.Report, out io.Writer) {
	if r.Holes > 0 {
		fmt.Fprintf(out, "! the capture lacks frames in %d places\n", r.Holes)
	}
	if r.Unread > 0 {
		fmt.Fprintf(out, "! %d encrypted connections could not be decrypted (no key, or an incomplete one)\n", r.Unread)
	}
}

func readSpec(dir string) (*config.Spec, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "run.json"))
	if err != nil {
		return nil, fmt.Errorf("not a run folder: %s", dir)
	}
	s := &config.Spec{}
	return s, json.Unmarshal(raw, s)
}

// Export turns the capture and the logs of a run into the labelled table.
func Export(dir string, out io.Writer) error {
	defer Turn(out)()
	s, err := export.Run(dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "✓ messages.csv: %d MQTT packets; %d published by devices and programs (attack %d, affected %d, fault %d)\n",
		s.Packets, s.Sent, s.Attack, s.Affected, s.Fault)
	reportGaps(s.Report, out)
	if s.Lost > 0 {
		fmt.Fprintf(out, "! %d messages are in the logs but not on the wire (usual when a connection broke)\n", s.Lost)
	}
	return nil
}

func (m *manager) play(ctx context.Context, steps []config.Step) error {
	s := m.spec
	var err error
	if m.passwords, err = brokerFiles(filepath.Join(m.dir, "broker"), s); err != nil {
		return err
	}
	if err := m.eng.Network(); err != nil {
		return err
	}
	if err := m.startBroker(); err != nil {
		return err
	}
	capture, err := m.eng.Capture(filepath.Join(m.dir, "capture.pcap"), filepath.Join(m.dir, "capture.log"))
	if err != nil {
		return err
	}
	defer func() {
		if capture != nil {
			capture.Stop()
		}
	}()
	if err := m.startAgents(ctx); err != nil {
		return err
	}
	m.say("✓ network up: %s, %s", plural(len(s.Devices), "device"), s.Network.Subnet)
	if err := m.connectAll(ctx); err != nil {
		return err
	}
	m.say("✓ %d/%d devices connected", len(s.Devices), len(s.Devices))

	length := m.length(s)
	s.StartUS = time.Now().Add(1500 * time.Millisecond).UnixMicro()
	s.EndUS = s.StartUS + length.Microseconds()
	if err := m.save(); err != nil {
		return err
	}
	for _, d := range s.Devices {
		if err := m.tell(d.Name, agent.Request{Command: agent.Command{Do: "start"}, StartUS: s.StartUS, EndUS: s.EndUS}); err != nil {
			return fmt.Errorf("%s: %w", d.Name, err)
		}
	}
	m.running = true
	control, err := m.listen(capture.PID())
	if err != nil {
		return err
	}
	defer control.Close()
	go m.scenario(ctx, steps)
	select {
	case <-ctx.Done():
	case <-time.After(time.Until(time.UnixMicro(s.StartUS).Add(-2 * stepLead))):
	}
	m.say("● recording (%s)", map[bool]string{true: "encrypted", false: "plain"}[s.Broker.TLS])

	s.Broken = m.watch(ctx, capture.Ended)
	m.mu.Lock()
	m.running = false
	m.mu.Unlock()
	if s.Broken != "" {
		s.EndUS = min(s.EndUS, time.Now().UnixMicro())
		m.say("■ %s, closing", s.Broken)
	}
	m.stopAll(s.Broken != "")
	if err := capture.Stop(); err != nil {
		m.say("! %v", err)
	}
	capture = nil
	m.eng.Stop("broker", 5)
	return m.save()
}

// survivesLogout reports whether a run that was started over SSH goes on after the
// user has logged out. Unless lingering is enabled, systemd then removes the runtime
// folder with the sockets and the TLS keys.
func survivesLogout() bool {
	if _, err := os.Stat("/run/systemd/system"); err != nil || os.Getenv("SSH_CONNECTION") == "" {
		return true
	}
	_, err := os.Stat("/var/lib/systemd/linger/" + os.Getenv("USER"))
	return err == nil
}

// keepAwake prevents the computer from going to sleep because nobody touches it during
// a long run. The screen can still turn off. The returned function allows sleep again,
// and so does the end of this process.
func (m *manager) keepAwake() func() {
	c := exec.Command("systemd-inhibit", "--what=sleep", "--who=MQTTWeaver", "--why=A network is being recorded",
		"tail", "--pid="+strconv.Itoa(os.Getpid()), "-f", "/dev/null")
	c.SysProcAttr = platform.OwnGroup() // Ctrl-C must not end it
	var why bytes.Buffer
	c.Stderr = &why
	err := c.Start()
	if err == nil {
		ended := make(chan error, 1)
		go func() { ended <- c.Wait() }()
		select {
		case err = <-ended:
		case <-time.After(300 * time.Millisecond):
			return func() {
				platform.Kill(-c.Process.Pid, syscall.SIGTERM)
				<-ended
			}
		}
	}
	m.say("! the computer may go to sleep during the run: %s", strings.TrimSpace(err.Error()+" "+why.String()))
	return func() {}
}

func (m *manager) save() error { return writeJSON(filepath.Join(m.dir, "run.json"), m.spec) }

// saveBrokerLogs copies the files that Mosquitto has written to the run folder.
//
// During the run they are in the socket folder, which is usually in memory: if a
// write to a busy disk blocks, Mosquitto stops serving all its clients.
func saveBrokerLogs(sock, dir string) error {
	var errs []error
	for _, name := range []string{"broker.log", "keys.log"} {
		if b, err := os.ReadFile(filepath.Join(sock, name)); err == nil {
			errs = append(errs, os.WriteFile(filepath.Join(dir, name), b, 0o600))
		} else if !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *manager) startBroker() error {
	s := m.spec
	args := []string{"mosquitto", "-c", "/mosquitto/config/mosquitto.conf"}
	logs := []string{"broker.log"}
	if s.Broker.TLS {
		logs = append(logs, "keys.log")
		args = append(args, "--tls-keylog", "/mosquitto/log/keys.log")
	}
	mounts := []string{filepath.Join(m.dir, "broker") + ":/mosquitto/config:ro"}
	for _, name := range logs {
		path := filepath.Join(m.sock, name)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			return err
		}
		mounts = append(mounts, path+":/mosquitto/log/"+name)
	}
	broker := engine.Container{Name: "broker", Image: s.Broker.Image, IP: s.Broker.IP, MAC: s.Broker.MAC, Mounts: mounts, Args: args}
	if err := m.eng.Start(broker); err != nil {
		return err
	}
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if b, _ := os.ReadFile(filepath.Join(m.sock, "broker.log")); bytes.Contains(b, []byte("running")) {
			return m.eng.ConfigureLinks(map[string]config.LinkSpec{"broker": {}})
		}
	}
	b, _ := os.ReadFile(filepath.Join(m.sock, "broker.log"))
	hint := ""
	if s.Broker.TLS && len(b) == 0 {
		hint = "an encrypted recording needs Mosquitto 2.1 or newer, which can log the TLS keys; check broker.image"
	}
	return fmt.Errorf("the MQTT broker did not start: %s%s", bytes.TrimSpace(b), hint)
}

// startAgent starts the container of a device, listener or external machine.
// kind is its folder in the run folder.
func (m *manager) startAgent(kind string, set agent.Settings, ip, mac string, n config.Net) error {
	at := filepath.Join(m.dir, kind, set.Name)
	if err := os.MkdirAll(at, 0o755); err != nil {
		return err
	}
	set.Speed = m.spec.Speed
	port := m.spec.Broker.Port
	if set.Device != nil && set.Device.MQTT.Transport == "websocket" {
		port = m.spec.Broker.WS
	}
	set.Access.Broker = net.JoinHostPort(m.spec.Broker.IP, fmt.Sprint(port))
	if pw := m.passwords[set.Name]; pw != "" {
		set.Access.Username, set.Access.Password = set.Name, pw
	}
	mounts := []string{at + ":" + agent.Dir}
	if m.spec.Broker.TLS {
		set.Access.CA = "/etc/network-ca.crt"
		mounts = append(mounts, filepath.Join(m.dir, "broker", "ca.crt")+":/etc/network-ca.crt:ro")
	}
	if err := writeJSON(filepath.Join(at, "settings.json"), set); err != nil {
		return err
	}
	role := "device"
	if kind == "listeners" {
		role = "listen"
	}
	if err := os.MkdirAll(filepath.Join(m.sock, set.Name), 0o700); err != nil {
		return err
	}
	mounts = append(mounts, filepath.Join(m.sock, set.Name)+":"+filepath.Dir(agent.Socket))
	return m.eng.Start(engine.Container{Name: set.Name, Image: m.image, IP: ip, MAC: mac, Net: n, Mounts: mounts, Args: []string{role}})
}

// startAgents starts listeners and devices. They connect only when told to, so
// that the links are configured before the first packet.
func (m *manager) startAgents(ctx context.Context) error {
	links := map[string]config.LinkSpec{}
	for i := range m.spec.Listeners {
		l := &m.spec.Listeners[i]
		if err := m.startAgent("listeners", agent.Settings{Name: l.Name, Listener: l}, l.IP, l.MAC, config.Net{}); err != nil {
			return err
		}
		links[l.Name] = config.LinkSpec{}
	}
	var wg sync.WaitGroup
	slots := make(chan bool, max(2, runtime.NumCPU()/4))
	errs := make([]error, len(m.spec.Devices))
	for i := range m.spec.Devices {
		d := &m.spec.Devices[i]
		links[d.Name] = d.Link
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- true
			defer func() { <-slots }()
			if ctx.Err() == nil {
				errs[i] = m.startAgent("devices", agent.Settings{Name: d.Name, Device: d}, d.IP, d.MAC, d.Net)
			}
		}()
	}
	wg.Wait()
	if err := errors.Join(append(errs, ctx.Err())...); err != nil {
		return err
	}
	if err := m.eng.ConfigureLinks(links); err != nil {
		return err
	}
	for _, l := range m.spec.Listeners {
		if err := waitFor(ctx, 10*time.Second, func() bool {
			return m.tell(l.Name, agent.Request{Command: agent.Command{Do: "connect"}}) == nil
		}); err != nil {
			return fmt.Errorf("listener %s does not answer: %w", l.Name, err)
		}
		if err := waitFor(ctx, 15*time.Second, func() bool {
			b, _ := os.ReadFile(filepath.Join(m.dir, "listeners", l.Name, "log.jsonl"))
			return bytes.Contains(b, []byte(`"subscribed"`))
		}); err != nil {
			return fmt.Errorf("listener %s could not connect: %w", l.Name, err)
		}
	}
	return nil
}

// connectAll has each device connect at its own offset within the start spread.
func (m *manager) connectAll(ctx context.Context) error {
	s := m.spec
	from := time.Now().Add(300 * time.Millisecond).UnixMicro()
	for i := range s.Devices {
		d := &s.Devices[i]
		if err := waitFor(ctx, 10*time.Second, func() bool {
			return m.tell(d.Name, agent.Request{Command: agent.Command{Do: "status"}}) == nil
		}); err != nil {
			return fmt.Errorf("%s does not answer: %w", d.Name, err)
		}
		d.ConnectAtUS = from + config.Offset(s.Seed, d.Name, s.SpreadUS)
		if err := m.tell(d.Name, agent.Request{Command: agent.Command{Do: "connect"}, AtUS: d.ConnectAtUS}); err != nil {
			return fmt.Errorf("%s: %w", d.Name, err)
		}
	}
	for _, d := range s.Devices {
		if err := waitFor(ctx, time.Duration(s.SpreadUS)*time.Microsecond+15*time.Second, func() bool {
			st, err := agent.Ask(m.socket(d.Name), agent.Request{Command: agent.Command{Do: "status"}})
			return err == nil && st.Phase == "connected"
		}); err != nil {
			return fmt.Errorf("%s could not connect to the broker: %w", d.Name, err)
		}
	}
	return nil
}

func waitFor(ctx context.Context, limit time.Duration, ok func() bool) error {
	for end := time.Now().Add(limit); time.Now().Before(end); {
		if ok() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return errors.New("timed out")
}

func (m *manager) socket(name string) string { return filepath.Join(m.sock, name, "ctl.sock") }

func (m *manager) tell(name string, r agent.Request) error {
	_, err := agent.Ask(m.socket(name), r)
	return err
}

// watch follows the run until the last device is done. It returns the reason if
// the run has to end early, and "" otherwise.
func (m *manager) watch(ctx context.Context, captureEnded <-chan struct{}) string {
	tty := isTerminal(m.Out)
	every := time.NewTicker(time.Second)
	defer every.Stop()
	report := time.Now()
	silent := map[string]int{} // seconds without an answer
	count := map[string]int{}  // messages sent; kept after a device has finished
	for beat := 1; ; beat++ {
		select {
		case <-ctx.Done():
			return "stopped"
		case <-captureEnded:
			return "the capture ended unexpectedly"
		case <-every.C:
		}
		if beat%5 == 0 && !m.eng.Running("broker") {
			return "the MQTT broker died"
		}
		up, sent := 0, 0
		now := time.Now().UnixMicro()
		for i, name := range m.deviceAndListenerNames() {
			st, err := agent.Ask(m.socket(name), agent.Request{Command: agent.Command{Do: "status"}})
			if err == nil {
				if silent[name] = 0; i < len(m.spec.Devices) {
					up, count[name] = up+1, st.Sent
				}
				continue
			}
			if now > m.spec.EndUS-int64(time.Second/time.Microsecond) {
				continue // probably finished
			}
			if silent[name]++; silent[name] >= 2 && !m.eng.Running(name) {
				return m.crashReason(name)
			}
			if silent[name] == 10 {
				m.say("! %s does not answer", name)
			}
		}
		for _, n := range count {
			sent += n
		}
		elapsed := time.Duration(max(0, min(now, m.spec.EndUS)-m.spec.StartUS)) * time.Microsecond
		line := fmt.Sprintf("  %s / %s   %d messages", Clock(elapsed), Clock(m.length(m.spec)), sent)
		if tty {
			fmt.Fprintf(m.Out, "\r%s ", line)
		} else if time.Since(report) >= time.Minute {
			report = time.Now()
			m.say("%s", line)
		}
		if up == 0 {
			if tty {
				fmt.Fprintln(m.Out)
			}
			return ""
		}
		if now > m.spec.EndUS+int64(20*time.Second/time.Microsecond) {
			m.say("! %d devices did not stop and are being killed", up)
			return ""
		}
	}
}

// deviceAndListenerNames lists the containers that run for the whole run, devices first.
func (m *manager) deviceAndListenerNames() (names []string) {
	for _, d := range m.spec.Devices {
		names = append(names, d.Name)
	}
	for _, l := range m.spec.Listeners {
		names = append(names, l.Name)
	}
	return names
}

// crashReason describes why a container stopped, using its crash.txt if present.
func (m *manager) crashReason(name string) string {
	last, _ := os.ReadFile(filepath.Join(m.dir, "devices", name, "crash.txt"))
	why, _, _ := strings.Cut(strings.TrimSpace(string(last)), "\n")
	if why != "" {
		why = fmt.Sprintf(" (%s; see devices/%s/crash.txt)", why, name)
	}
	return name + " died" + why
}

func (m *manager) stopAll(aborted bool) {
	if aborted {
		for _, d := range m.spec.Devices {
			m.tell(d.Name, agent.Request{Command: agent.Command{Do: "finish"}})
		}
		waitFor(context.Background(), 12*time.Second, func() bool {
			for _, d := range m.spec.Devices {
				if m.tell(d.Name, agent.Request{Command: agent.Command{Do: "status"}}) == nil {
					return false
				}
			}
			return true
		})
	}
	time.Sleep(500 * time.Millisecond) // let the last messages reach the listeners
	m.mu.Lock()
	defer m.mu.Unlock()
	for name := range m.external {
		m.eng.Stop(name, 3)
	}
	for _, l := range m.spec.Listeners {
		m.eng.Stop(l.Name, 5)
	}
}

// listen opens the control socket for commands from other processes.
func (m *manager) listen(capture int) (net.Listener, error) {
	l, err := net.Listen("unix", filepath.Join(m.sock, "manager.sock"))
	if err != nil {
		return nil, err
	}
	if err := m.writeLive(capture); err != nil {
		l.Close()
		return nil, err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var a ask
				if json.NewDecoder(c).Decode(&a) != nil {
					return
				}
				json.NewEncoder(c).Encode(m.answer(a))
			}()
		}
	}()
	return l, nil
}

func (m *manager) answer(a ask) answer {
	if a.Do == "ps" {
		return answer{Rows: m.rows(), Since: m.spec.StartUS, Until: m.spec.EndUS}
	}
	text, err := m.do(a.Text, "cli")
	if err != nil {
		return answer{Error: err.Error()}
	}
	return answer{Text: text}
}

func (m *manager) rows() []Row {
	var out []Row
	add := func(name, ip, role string) {
		st, err := agent.Ask(m.socket(name), agent.Request{Command: agent.Command{Do: "status"}})
		if err != nil {
			st = agent.State{Phase: "off"}
		}
		out = append(out, Row{Name: name, IP: ip, Role: role, State: st})
	}
	for _, d := range m.spec.Devices {
		add(d.Name, d.IP, "device")
	}
	for _, x := range m.spec.Machines {
		m.mu.Lock()
		on := m.external[x.Name]
		m.mu.Unlock()
		if on {
			add(x.Name, x.IP, "external")
		}
	}
	return out
}

// do numbers one command, sends it to its target and logs it in commands.jsonl.
func (m *manager) do(text, from string) (string, error) {
	name, c, err := parse(text)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running {
		return "", errors.New("the network is closing")
	}
	device, external := false, (*config.MachineSpec)(nil)
	for _, d := range m.spec.Devices {
		device = device || d.Name == name
	}
	for i, x := range m.spec.Machines {
		if x.Name == name {
			external = &m.spec.Machines[i]
		}
	}
	if !device && external == nil {
		return "", fmt.Errorf("there is no device called %q", name)
	}
	if external != nil && !m.external[name] {
		if c.Do != "run" {
			return "", fmt.Errorf("%s is not on the network", name)
		}
		if err := m.addExternal(external); err != nil {
			return "", err
		}
	}
	m.event++ // never reused, even if the command fails
	c.Event = m.event
	err = m.tell(name, agent.Request{Command: c})
	if errors.As(err, new(agent.Refused)) {
		return "", err
	}
	// Log it even without a reply: the device may have carried it out.
	line, _ := json.Marshal(map[string]any{
		"at_us": time.Now().UnixMicro(), "event": c.Event, "device": name, "text": c.Text, "as": c.As, "from": from,
	})
	m.commands.Write(append(line, '\n'))
	if err != nil {
		return "", fmt.Errorf("%s did not answer; the command may still have been carried out: %w", name, err)
	}
	if c.Do == "cut" {
		if err := m.eng.SetLink(name, false); err != nil {
			return "", err
		}
		long := time.Duration(c.ForUS) * time.Microsecond
		if end := time.Now().Add(long); end.After(m.cutUntil[name]) {
			m.cutUntil[name] = end
		}
		time.AfterFunc(long, func() { // a later, overlapping cut keeps the link down
			m.mu.Lock()
			defer m.mu.Unlock()
			if !time.Now().Before(m.cutUntil[name]) {
				m.eng.SetLink(name, true)
			}
		})
	}
	if external != nil && c.Do == "run" {
		go m.removeExternalWhenIdle(name)
	}
	return fmt.Sprintf("✓ %s (event %d, class %s)", c.Text, c.Event, c.As), nil
}

// addExternal puts an external machine on the network with its own address.
func (m *manager) addExternal(x *config.MachineSpec) (err error) {
	defer func() {
		if err != nil {
			m.eng.Stop(x.Name, 0)
		}
	}()
	if err := m.startAgent("machines", agent.Settings{Name: x.Name}, x.IP, x.MAC, config.Net{}); err != nil {
		return err
	}
	if err := m.eng.ConfigureLinks(map[string]config.LinkSpec{x.Name: {}}); err != nil {
		return err
	}
	start := agent.Request{Command: agent.Command{Do: "start"}, StartUS: m.spec.StartUS, EndUS: m.spec.EndUS}
	if err := waitFor(context.Background(), 10*time.Second, func() bool { return m.tell(x.Name, start) == nil }); err != nil {
		return fmt.Errorf("%s could not join the network: %w", x.Name, err)
	}
	m.external[x.Name] = true
	return nil
}

// removeExternalWhenIdle removes an external machine once its programs are done.
func (m *manager) removeExternalWhenIdle(name string) {
	for {
		time.Sleep(500 * time.Millisecond)
		m.mu.Lock()
		if !m.external[name] {
			m.mu.Unlock()
			return
		}
		st, err := agent.Ask(m.socket(name), agent.Request{Command: agent.Command{Do: "status"}})
		if err != nil || st.Doing == "" {
			m.eng.Stop(name, 3)
			delete(m.external, name)
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()
	}
}

// replaySteps turns the commands of an earlier run into a scenario.
func replaySteps(dir string) ([]config.Step, error) {
	old, err := readSpec(dir)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(dir, "commands.jsonl"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var steps []config.Step
	for d := json.NewDecoder(f); d.More(); {
		var c struct {
			AtUS     int64 `json:"at_us"`
			Text, As string
		}
		if err := d.Decode(&c); err != nil {
			return nil, err
		}
		if !strings.Contains(c.Text, " as=") {
			c.Text += " as=" + c.As
		}
		steps = append(steps, config.Step{At: config.Duration(time.Duration(c.AtUS-old.StartUS) * time.Microsecond), Do: c.Text})
	}
	return steps, nil
}

// stepLead is how far ahead of its time a scenario step is sent. Readings and
// steps often fall on whole seconds; without the lead, scheduling jitter would
// decide whether a step at 2m affects the reading at 2:00.
const stepLead = 20 * time.Millisecond

func scenario(o Options, p *config.Project, s *config.Spec) ([]config.Step, error) {
	if o.Replay != "" {
		return replaySteps(o.Replay)
	}
	path := o.Scenario
	if path == "" {
		path = filepath.Join(p.Dir, "scenario.yaml")
		if _, err := os.Stat(path); err != nil {
			return nil, nil
		}
	}
	steps, err := config.LoadScenario(path)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, d := range s.Devices {
		names[d.Name] = true
	}
	for _, x := range s.Machines {
		names[x.Name] = true
	}
	for i, st := range steps {
		name, _, err := parse(st.Do)
		if err == nil && !names[name] {
			err = fmt.Errorf("there is no device called %q", name)
		}
		if err != nil {
			return nil, fmt.Errorf("scenario, step %d: %w", i+1, err)
		}
		steps[i].At -= config.Duration(stepLead)
	}
	return steps, nil
}

func (m *manager) scenario(ctx context.Context, steps []config.Step) {
	for _, s := range steps {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(time.UnixMicro(m.spec.StartUS + s.At.Micro()))):
		}
		if text, err := m.do(s.Do, "scenario"); err != nil {
			m.say("\r! scenario %s: %v", s.Do, err)
		} else {
			m.say("\r%s", text)
		}
	}
}

// Modules builds the tool with the modules folder and lists the modules it contains.
func Modules(home string, out io.Writer) error {
	defer exclusive("build", func() {})()
	binary, err := build(home)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "folder:     %s\n", filepath.Join(home, "modules"))
	c := exec.Command(binary, "plugged-in")
	c.Stdout, c.Stderr = out, out
	return c.Run()
}

// build compiles the tool with the user's modules into a static binary for the containers.
func build(home string) (string, error) {
	// The compiler runs in home, so a relative output path would point elsewhere.
	home, err := filepath.Abs(home)
	if err != nil {
		return "", err
	}
	if exe, ok := self(home); ok {
		return exe, nil
	}
	if _, err := exec.LookPath("go"); err != nil {
		return "", errors.New("Go is not installed; it compiles your modules (https://go.dev/dl)")
	}
	out := filepath.Join(home, "bin", "mqttweaver-device")
	if runtime.GOOS == "windows" {
		out += ".exe"
	}
	c := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", out, "./cmd/mqttweaver")
	c.Dir = home
	c.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := c.CombinedOutput(); err != nil {
		return "", fmt.Errorf("the build failed (check your modules):\n%s", strings.TrimSpace(string(b)))
	}
	return out, nil
}

func isTerminal(w any) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
