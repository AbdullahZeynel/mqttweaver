// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// checkSettings is check 6: does every device behave on the wire as run.json
// says, and does run.json agree with the templates?
func (r *run) checkSettings(c *Check) {
	if c.blocked(r.packetsErr) {
		return
	}
	var connections, publications, compared int
	for _, d := range r.Devices {
		same := func(what string, got, want any) {
			compared++
			if got != want {
				c.failf("%s: %s should be %s, on the network it is %s", d.Name, what, display(want), display(got))
			}
		}
		established := 0
		for _, k := range r.conns {
			if k.role != "device" || k.name != d.Name {
				continue
			}
			connections++
			if k.accepted {
				established++
			}
			if n := k.measurements; d.MQTT.Connection == "per-message" && n > 1 {
				c.failf("%s: every message should have its own connection, one carries %d", d.Name, n)
			} else if d.MQTT.Connection != "per-message" && established > 1 && k.accepted &&
				len(k.cuts) == 0 && r.interference.at(k.opened) == nil {
				c.failf("%s: the connection should persist, but was renewed for no reason", d.Name)
			}
			h := k.connect
			if h == nil {
				continue // the identity check reports this
			}
			same("keepalive", h.keepalive, d.MQTT.Keepalive)
			same("clean session", h.clean, d.MQTT.Clean)
			same("last will", h.will, d.Status.Enabled)
			if h.will && d.Status.Enabled {
				same("last will topic", h.willTopic, d.Status.Topic)
				same("last will payload", h.willPayload, d.Status.Offline)
				same("last will QoS", h.willQoS, d.Status.QoS)
				same("last will retain", h.willRetain, d.Status.Retain)
			}
		}
		online := false
		for _, p := range d.published.all() {
			publications++
			if p.status {
				online = online || p.payload == d.Status.Online
				same("status message QoS", p.qos(), d.Status.QoS)
				same("status message retain", p.retain(), d.Status.Retain)
			} else {
				same("QoS", p.qos(), d.MQTT.QoS)
				same("retain", p.retain(), d.MQTT.Retain)
			}
		}
		if established > 0 {
			same("online status message", online, d.Status.Enabled)
		}
		compared += r.checkTemplates(c, d)
	}
	c.Numbers = map[string]any{
		"connections":  connections,
		"publications": publications,
		"compared":     compared,
		"wrong":        c.problems,
	}
	c.summaryf("connections %s, publications %s, comparisons %s: different %s",
		num(connections), num(publications), num(compared), num(c.problems))
}

// display writes a setting for the report.
func display(v any) string {
	switch v {
	case nil:
		return "none"
	case true:
		return "on"
	case false:
		return "off"
	case "":
		return "empty"
	}
	return fmt.Sprint(v)
}

// noDefault marks a setting that is only compared if the template has it.
const noDefault = "?"

// checkTemplates compares run.json with the device and gateway templates in the
// run folder and returns the number of settings compared. It skips what the
// project overrides and ignores keys that it does not know.
func (r *run) checkTemplates(c *Check, d *device) int {
	read := func(path ...string) *yaml.Node {
		var doc yaml.Node
		data, err := os.ReadFile(filepath.Join(append([]string{r.dir}, path...)...))
		if err == nil {
			err = yaml.Unmarshal(data, &doc)
		}
		if err != nil || len(doc.Content) == 0 {
			c.skipf("cannot read %s", filepath.Join(path...))
			return nil
		}
		return doc.Content[0]
	}
	kind := read("library", "devices", d.Kind+".yaml")
	gateway := kind // a device that speaks MQTT itself has both parts in one file
	if d.Via != "" {
		gateway = read("library", "gateways", d.Via+".yaml")
	}
	project := read("project.yaml")
	if kind == nil || gateway == nil || project == nil {
		return 0
	}
	entry := projectEntry(project, d)

	compared := 0
	same := func(from *yaml.Node, path []string, fallback, got any) {
		want := valueOf(find(from, path...))
		if want == nil {
			want = fallback
		}
		if want == noDefault || find(entry, append([]string{"override"}, path...)...) != nil {
			return
		}
		if _, ok := got.(time.Duration); ok {
			want = asDuration(want)
		}
		compared++
		if fmt.Sprint(want) != fmt.Sprint(got) {
			c.failf("%s: %s is %s in the template, %s in run.json", d.Name, strings.Join(path, "."), display(want), display(got))
		}
	}

	var missing any
	if d.Send.Missing != nil {
		missing = string(*d.Send.Missing)
	}
	type setting struct {
		path          string
		fallback, got any // fallback applies if the template does not have the setting
	}
	settings := []setting{
		{"send.min_change", 0, d.Send.MinChange},
		{"send.merge", false, d.Send.Merge},
		{"send.split", "", d.Send.Split},
		{"send.as", "json", d.Send.As},
		{"send.template", "", d.Send.Template},
		{"send.item", "", d.Send.Item},
		{"send.missing", nil, missing},
		{"topic_form.pattern", "{topic}", d.Send.TopicForm},
		{"mqtt.keepalive", "60s", time.Duration(d.MQTT.Keepalive) * time.Second},
		{"mqtt.retain", false, d.MQTT.Retain},
		{"mqtt.clean_session", noDefault, d.MQTT.Clean},
		{"mqtt.connection", "persistent", d.MQTT.Connection},
		{"qos.value", 0, d.MQTT.QoS},
		{"transport.value", noDefault, d.MQTT.Transport},
		{"status.enabled", false, d.Status.Enabled},
	}

	// An override may replace "when" by "every" or the other way round.
	if find(entry, "override", "send", "when") == nil && find(entry, "override", "send", "every") == nil {
		if find(gateway, "send", "every") != nil {
			settings = append(settings, setting{"send.every", noDefault, time.Duration(d.Send.Every) * time.Microsecond})
		} else {
			settings = append(settings, setting{"send.when", "every-reading", d.Send.When})
		}
	}
	if d.Status.Enabled {
		if n := find(gateway, "status", "topic"); n != nil {
			n.Value = strings.NewReplacer("{topic}", d.Topic, "{device}", d.Name).Replace(n.Value)
		}
		settings = append(settings,
			setting{"status.topic", d.Topic + "/LWT", d.Status.Topic},
			setting{"status.online", "online", d.Status.Online},
			setting{"status.offline", "offline", d.Status.Offline},
			setting{"status.qos", 0, d.Status.QoS},
			setting{"status.retain", true, d.Status.Retain})
	}
	for _, s := range settings {
		same(gateway, strings.Split(s.path, "."), s.fallback, s.got)
	}

	same(kind, []string{"no_value", "how"}, noDefault, d.NoValue.How)
	same(kind, []string{"no_value", "field"}, noDefault, d.NoValue.Field)
	same(kind, []string{"no_value", "codes"}, noDefault, d.NoValue.Codes)
	for _, g := range d.Messages {
		fields := []string{"sensors"} // short form for a single group
		if find(kind, "messages") != nil {
			fields = []string{"messages", g.Name, "fields"}
			if r.Data.Layout != "rows" { // with rows, nothing is merged
				same(kind, []string{"messages", g.Name, "within"}, noDefault, time.Duration(g.Within)*time.Microsecond)
			}
		}
		order := keysOf(find(kind, fields...))
		last := -1
		for _, f := range g.Fields {
			place := slices.Index(order, f.Name)
			if place < 0 {
				c.failf("%s: %s %s is not in the template", d.Name, g.Name, f.Name)
				continue
			}
			if place < last {
				c.failf("%s: the fields of %s are not in the order of the template", d.Name, g.Name)
			}
			last = place
			var decimals any
			if f.Decimals != nil {
				decimals = *f.Decimals
			}
			same(kind, append(slices.Clone(fields), f.Name, "decimals"), nil, decimals)
			same(kind, append(slices.Clone(fields), f.Name, "unit"), noDefault, f.Unit)
			// No other check would notice two swapped columns. With layout
			// files, the project may have a pattern here.
			if r.Data.Layout != "files" {
				same(entry, []string{"from", f.Name}, noDefault, f.Source)
			}
		}
	}
	return compared
}

// asDuration converts "60s" or a bare number of seconds. Other values are
// returned unchanged.
func asDuration(v any) any {
	if s, ok := v.(string); ok {
		if d, err := time.ParseDuration(s); err == nil {
			return d
		}
	}
	if n, ok := v.(int); ok {
		return time.Duration(n) * time.Second
	}
	return v
}

// projectEntry finds the entry of a device in project.yaml: by its name or, for
// an entry with "each", by its kind.
func projectEntry(project *yaml.Node, d *device) *yaml.Node {
	devices := find(project, "devices")
	if devices == nil {
		return nil
	}
	for _, entry := range devices.Content {
		if valueOf(find(entry, "name")) == d.Name {
			return entry
		}
	}
	for _, entry := range devices.Content {
		if find(entry, "each") != nil && valueOf(find(entry, "kind")) == d.Kind {
			return entry
		}
	}
	return nil
}

// find returns the node at a path of keys, or nil.
func find(n *yaml.Node, path ...string) *yaml.Node {
	for _, key := range path {
		if n != nil && n.Kind == yaml.AliasNode {
			n = n.Alias
		}
		i := slices.Index(keysOf(n), key)
		if i < 0 {
			return nil
		}
		n = n.Content[2*i+1]
	}
	return n
}

// keysOf returns the keys of a mapping in the order of the document.
func keysOf(n *yaml.Node) []string {
	var keys []string
	if n != nil && n.Kind == yaml.MappingNode {
		for i := 0; i < len(n.Content); i += 2 {
			keys = append(keys, n.Content[i].Value)
		}
	}
	return keys
}

func valueOf(n *yaml.Node) any {
	var v any
	if n == nil || n.Decode(&v) != nil {
		return nil
	}
	return v
}
