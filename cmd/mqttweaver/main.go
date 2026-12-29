// SPDX-License-Identifier: AGPL-3.0-or-later

// Command mqttweaver replays recorded sensor data as a live MQTT network, with
// one container per device, and records the traffic.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"

	"golang.org/x/term"

	"github.com/AbdullahZeynel/mqttweaver/device"
	"github.com/AbdullahZeynel/mqttweaver/internal/agent"
	"github.com/AbdullahZeynel/mqttweaver/internal/check"
	"github.com/AbdullahZeynel/mqttweaver/internal/config"
	"github.com/AbdullahZeynel/mqttweaver/internal/learn"
	"github.com/AbdullahZeynel/mqttweaver/internal/run"
	_ "github.com/AbdullahZeynel/mqttweaver/modules"
)

const help = `mqttweaver: replay recorded sensor data as a live MQTT network

Run mqttweaver without a command to open the console, where the commands below
work without the program name. Tab completes, exit or Ctrl-D leaves.

Try it offline
  mqttweaver plan operating-room     five devices of an operating room, real data

Prepare and record
  mqttweaver init <data> <project>   draft a project from a dataset
  mqttweaver plan <project>          preview messages offline
      --summary                      counts without payloads (plan only)
  mqttweaver up <project>            record a network, then check the capture
      --for 10m                      limit duration (default: until data ends)
      --from 1h  --to 2h             use this part of the data
      --record plain                 plain, encrypted or both
      --speed 60                     replay the data 60 times as fast
      --scenario file.yaml           timed commands
      --runs folder                  where run folders are created
      --trace                        show Podman and network commands

During a recording (in a second terminal)
  mqttweaver ps                      state of the devices
  mqttweaver set pump-1 every=20ms for=10s
  mqttweaver run pump-1 <module> strength=5 for=6m [field=temp,hum]
  mqttweaver pause pump-1 for=1m     mqttweaver resume pump-1
  mqttweaver cut pump-1 for=30s      disconnect it from the network
  mqttweaver stop pump-1 [module]
  mqttweaver shell pump-1            open a shell in the device container
  (as=attack, as=fault or as=normal sets the class)

After a recording
  mqttweaver replay <run>            repeat a run with its saved commands
  mqttweaver check <run>             verify a recording and its labels
  mqttweaver decrypt <run>           write a plain copy of an encrypted capture
  mqttweaver export <run>            write messages.csv again

Utilities
  mqttweaver modules                 list the modules and the folder for your own
  mqttweaver down                    remove what an interrupted run left behind
  mqttweaver --version               print the version used in run.json
  mqttweaver help                    show this reference
`

func main() {
	if err := command(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "✗ "+err.Error())
		os.Exit(1)
	}
}

func command(args []string) error {
	if len(args) == 0 {
		if term.IsTerminal(int(os.Stdin.Fd())) && screenFor(os.Stdout).cols > 0 {
			return console()
		}
		fmt.Print(help)
		return nil
	}
	name, args := args[0], args[1:]
	switch name {
	case "device": // inside a container
		return agent.Device(agent.Dir, agent.Socket)
	case "listen":
		return agent.Listen(agent.Dir, agent.Socket)
	case "program":
		return agent.Program()

	case "init":
		if len(args) != 2 {
			return errors.New("example: mqttweaver init warehouse.csv projects/warehouse")
		}
		screenFor(os.Stdout).heading(os.Stdout, name)
		return learn.Init(args[0], args[1], func(f string, a ...any) { fmt.Printf(f+"\n", a...) })
	case "plan", "up", "replay":
		o, err := options(name, args)
		if err != nil {
			return err
		}
		screenFor(os.Stdout).heading(os.Stdout, name)
		if name == "plan" {
			return run.Plan(o)
		}
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
		defer cancel()
		dir, err := run.Up(ctx, o)
		cancel() // from here on, Ctrl-C ends the program
		if errors.Is(err, context.Canceled) {
			return errors.New("stopped before the recording began; the network was removed")
		}
		if err != nil {
			return err
		}
		fmt.Printf("✓ recording: %s\n", dir)
		if err := run.Evaluate(dir, os.Stdout); err != nil {
			return err
		}
		return checkRun(dir)
	case "set", "run", "pause", "resume", "cut", "stop":
		id, rest := pick(args)
		text, err := run.Tell(id, strings.Join(append([]string{name}, rest...), " "))
		if err == nil {
			fmt.Println(text)
		}
		return err
	case "ps":
		id, _ := pick(args)
		return ps(id)
	case "shell":
		id, rest := pick(args)
		if len(rest) != 1 {
			return errors.New("which device? Example: mqttweaver shell pump-1")
		}
		return run.Shell(id, rest[0])
	case "check":
		if len(args) != 1 {
			return errors.New("which run? Example: mqttweaver check runs/operating-room-20261227-141234")
		}
		return checkRun(args[0])
	case "decrypt":
		if len(args) != 1 {
			return errors.New("which run? Example: mqttweaver decrypt runs/operating-room-20261227-141234")
		}
		return run.Decrypt(args[0], os.Stdout)
	case "export":
		if len(args) != 1 {
			return errors.New("which run? Example: mqttweaver export runs/operating-room-20261227-141234")
		}
		return run.Export(args[0], os.Stdout)
	case "modules": // the folder can be newer than this program, so it is compiled first
		h, err := run.Home()
		if err != nil {
			return err
		}
		return run.Modules(h, os.Stdout)
	case "plugged-in":
		m, p, b := device.Names()
		fmt.Printf("modules:    %s\nprograms:   %s\nbehaviours: %s\n", list(m), list(p), list(b))
		return nil
	case "down":
		return run.Down(func(f string, a ...any) { fmt.Printf(f+"\n", a...) })
	case "version", "--version":
		fmt.Println("mqttweaver", run.Version)
		return nil
	case "help", "-h", "--help":
		screenFor(os.Stdout).heading(os.Stdout, "help")
		fmt.Print(help)
		return nil
	}
	return fmt.Errorf("unknown command: %q (try: mqttweaver help)", name)
}

// checkRun checks a run, prints the result and writes check.json.
func checkRun(dir string) error {
	defer run.Turn(os.Stdout)()
	r, err := check.Run(dir)
	if err != nil {
		return fmt.Errorf("the recording could not be checked: %w", err)
	}
	r.Print(os.Stdout)
	if err := r.Write(filepath.Join(dir, "check.json")); err != nil {
		return err
	}
	failed := slices.ContainsFunc(r.Checks, func(c *check.Check) bool { return c.Status == "fail" })
	switch {
	case failed:
		return errors.New("the recording failed the check; do not use it as a dataset")
	case !r.Passed:
		return errors.New("no check failed, but some were not possible (–)")
	}
	return nil
}

func list(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

func options(name string, args []string) (run.Options, error) {
	home, err := run.Home()
	o := run.Options{Home: home, Out: os.Stdout}
	if err != nil {
		return o, err
	}
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	if name == "plan" {
		f.BoolVar(&o.Summary, "summary", false, "")
	}
	f.Func("for", "duration", func(s string) (err error) { o.For, err = config.ParseDuration(s); return })
	f.StringVar(&o.From, "from", "", "")
	f.StringVar(&o.To, "to", "", "")
	f.StringVar(&o.Record, "record", "", "")
	f.StringVar(&o.Scenario, "scenario", "", "")
	f.StringVar(&o.Runs, "runs", "", "")
	f.Float64Var(&o.Speed, "speed", 0, "")
	f.BoolVar(&o.Trace, "trace", false, "")
	f.SetOutput(io.Discard)
	for len(args) > 0 { // options are allowed before and after the project
		if !strings.HasPrefix(args[0], "-") {
			if o.Project != "" {
				return o, fmt.Errorf("unexpected argument: %q", args[0])
			}
			o.Project, args = args[0], args[1:]
			continue
		}
		if err := f.Parse(args); err != nil {
			if unknown, ok := strings.CutPrefix(err.Error(), "flag provided but not defined: -"); ok {
				return o, fmt.Errorf("unknown option: --%s (try: mqttweaver help)", unknown)
			}
			return o, err
		}
		args = f.Args()
	}
	if name == "replay" { // the run folder contains a copy of the project and its templates
		o.Replay = o.Project
		if o.Runs == "" && o.Project != "" {
			o.Runs = filepath.Dir(filepath.Clean(o.Project))
		}
	}
	if o.Project == "" {
		return o, fmt.Errorf("which project? Example: mqttweaver %s operating-room", name)
	}
	if name != "replay" {
		o.Find()
	}
	return o, nil
}

// pick removes "--run name" from the arguments and returns the name.
func pick(args []string) (string, []string) {
	var rest []string
	id := ""
	for i := 0; i < len(args); i++ {
		if args[i] == "--run" && i+1 < len(args) {
			id = args[i+1]
			i++
			continue
		}
		rest = append(rest, args[i])
	}
	return id, rest
}

func ps(id string) error {
	rows, since, all, err := run.List(id)
	if err != nil {
		return err
	}
	fmt.Printf("%s / %s\n", run.Clock(max(0, since)), run.Clock(all))
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "DEVICE\tADDRESS\tSTATE\tMESSAGES\tLATE\tLAST MESSAGE")
	for _, r := range rows {
		s := r.State
		what := map[string]string{"running": "sending", "connected": "waiting", "waiting": "starting", "done": "finished"}[s.Phase]
		if what == "" {
			what = s.Phase
		}
		if r.Role == "external" {
			what = "external machine"
		} else if s.Phase == "running" && !s.Online {
			what = "offline"
		}
		if s.Doing != "" {
			what += " (" + s.Doing + ")"
		}
		last := []rune(s.Last)
		if len(last) > 60 {
			last = append(last[:57], []rune("...")...)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%.1f ms\t%s\n", r.Name, r.IP, what, s.Sent, s.LateMS, string(last))
	}
	return w.Flush()
}
