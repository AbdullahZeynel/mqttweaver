// SPDX-License-Identifier: AGPL-3.0-or-later

package run

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"

	"github.com/AbdullahZeynel/mqttweaver"
)

// The file that marks an unpacked source folder. It holds the checksum of the
// files that the program carries.
const stampFile = ".unpacked"

// Home returns the source folder, with the library, the modules and the examples.
// This is MQTTWEAVER_HOME, the checkout that the program was built in, or a folder
// of the user into which an installed program unpacks its files.
func Home() (string, error) {
	if h := os.Getenv("MQTTWEAVER_HOME"); h != "" {
		return h, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return "", err
	}
	for d := filepath.Dir(exe); d != filepath.Dir(d); d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "library", "devices")); err == nil {
			return d, nil
		}
	}
	data := os.Getenv("XDG_DATA_HOME")
	if data == "" {
		if runtime.GOOS == "linux" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			data = filepath.Join(home, ".local", "share")
		} else if data, err = os.UserConfigDir(); err != nil {
			return "", err
		}
	}
	dir := filepath.Join(data, "mqttweaver", Version)
	return dir, unpack(dir)
}

// unpack writes the files of the program into dir, unless they are already there.
// Files that the user added stay.
func unpack(dir string) error {
	sum := sha256.New()
	files := map[string][]byte{}
	err := fs.WalkDir(mqttweaver.Source, ".", func(name string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := mqttweaver.Source.ReadFile(name)
		files[name] = b
		sum.Write([]byte(name + "\x00"))
		sum.Write(b)
		return err
	})
	if err != nil {
		return err
	}
	stamp := []byte(hex.EncodeToString(sum.Sum(nil)))
	at := filepath.Join(dir, stampFile)
	if old, err := os.ReadFile(at); err == nil && bytes.Equal(old, stamp) {
		return nil
	}
	for name, b := range files {
		to := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(to, b, 0o644); err != nil {
			return err
		}
	}
	return os.WriteFile(at, stamp, 0o644) // last, so that an interrupted copy is repeated
}

// Examples lists the projects that come with the program.
func Examples() (names []string) {
	entries, _ := mqttweaver.Source.ReadDir("projects")
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// Find turns the name of an included example into its folder. Its recordings go
// into the current folder.
func (o *Options) Find() {
	if _, err := os.Stat(o.Project); !errors.Is(err, fs.ErrNotExist) {
		return
	}
	for _, name := range Examples() {
		if name == o.Project {
			o.Project = filepath.Join(o.Home, "projects", name)
			if o.Runs == "" {
				o.Runs = "runs"
			}
		}
	}
}

// self returns this program if it can run in the containers as it is: installed,
// static, and with the modules of the folder unchanged. Go is not needed then.
func self(home string) (string, bool) {
	if _, err := os.Stat(filepath.Join(home, stampFile)); err != nil || runtime.GOOS != "linux" {
		return "", false
	}
	code, _ := filepath.Glob(filepath.Join(home, "modules", "*.go"))
	carried, _ := fs.Glob(mqttweaver.Source, "modules/*.go")
	if len(code) != len(carried) {
		return "", false
	}
	for _, f := range code {
		now, err := os.ReadFile(f)
		then, missing := mqttweaver.Source.ReadFile(path.Join("modules", filepath.Base(f)))
		if err != nil || missing != nil || !bytes.Equal(now, then) {
			return "", false
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return "", false
	}
	f, err := elf.Open(exe)
	if err != nil {
		return "", false
	}
	defer f.Close()
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP { // needs the C library of this computer
			return "", false
		}
	}
	return exe, true
}
