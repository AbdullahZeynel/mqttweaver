// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/AbdullahZeynel/mqttweaver/internal/config"
)

// fakePodman puts a "podman" script on the PATH that returns canned output. It
// returns the path of a file with one line per call.
func fakePodman(t *testing.T) (calls string) {
	dir := t.TempDir()
	script := `#!/bin/sh
echo "$*" >>"$(dirname "$0")/calls"
case "$1" in
image) [ "$3" = present ] || exit 1;;
inspect) echo 1;;
unshare) cat >/dev/null; echo "bridge aa:bb:cc:dd:ee:ff"; echo "guest veth9"; echo "d1 veth1";;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "podman"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return filepath.Join(dir, "calls")
}

func TestPullOnlyMissingImages(t *testing.T) {
	calls := fakePodman(t)
	e := &Engine{Run: "x"}
	announced := 0
	for _, image := range []string{"present", "absent"} {
		if err := e.Pull(image, func() { announced++ }); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := os.ReadFile(calls)
	if want := "image exists present\nimage exists absent\npull -q absent\n"; string(got) != want || announced != 1 {
		t.Errorf("announced %d times, calls:\n%s", announced, got)
	}
}

// The timer that ends a cut reads the veth map while an external machine may be
// added (ConfigureLinks writes the map) or removed (Stop deletes from it).
// Meaningful with -race.
func TestVethMapConcurrentAccess(t *testing.T) {
	fakePodman(t)
	e := &Engine{Run: "x", veth: map[string]string{"d1": "veth1"}, Net: config.NetworkSpec{Bridge: "mqw0"}}
	var wg sync.WaitGroup
	for _, f := range []func(){
		func() { e.SetLink("d1", true) },
		func() { e.ConfigureLinks(map[string]config.LinkSpec{"guest": {}}) },
		func() { e.Stop("guest", 0) },
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				f()
			}
		}()
	}
	wg.Wait()
}
