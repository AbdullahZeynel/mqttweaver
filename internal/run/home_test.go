// SPDX-License-Identifier: AGPL-3.0-or-later

package run

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstalledProgramUnpacksItsFiles(t *testing.T) {
	dir := t.TempDir()
	if err := unpack(dir); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"go.mod", "embed.go", "Dockerfile", "cmd/mqttweaver/main.go", "library/devices/ge-solar-8000m.yaml", "projects/operating-room/project.yaml"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Error(err)
		}
	}
	// A module of the user survives, and a broken copy is repaired once the stamp is gone.
	own, lib := filepath.Join(dir, "modules", "mine.go"), filepath.Join(dir, "go.mod")
	os.WriteFile(own, []byte("package modules\n"), 0o644)
	os.WriteFile(lib, nil, 0o644)
	if err := unpack(dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(lib); len(b) != 0 {
		t.Error("an unpacked folder was written again")
	}
	os.Remove(filepath.Join(dir, stampFile))
	if err := unpack(dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(lib); len(b) == 0 {
		t.Error("the copy was not repaired")
	}
	if _, err := os.Stat(own); err != nil {
		t.Error("the module of the user is gone")
	}
	if _, ok := self(dir); ok {
		t.Error("a new module needs a build")
	}
}

func TestFindExample(t *testing.T) {
	t.Chdir(t.TempDir())
	o := Options{Home: "h", Project: "operating-room"}
	o.Find()
	if o.Project != filepath.Join("h", "projects", "operating-room") || o.Runs != "runs" {
		t.Errorf("not found: %+v", o)
	}
	os.Mkdir("operating-room", 0o755) // a folder here wins
	o = Options{Home: "h", Project: "operating-room"}
	o.Find()
	if o.Project != "operating-room" || o.Runs != "" {
		t.Errorf("a local folder was ignored: %+v", o)
	}
}
