package buildinfo

import (
	"runtime/debug"
	"testing"
)

func TestInstalledVersion(t *testing.T) {
	vcs := []debug.BuildSetting{{Key: "-trimpath", Value: "true"}, {Key: "vcs.revision", Value: "abc"}}
	for _, c := range []struct {
		name, version string
		settings      []debug.BuildSetting
		want          string
	}{
		{"go install @v0.1.0", "v0.1.0", vcs[:1], "0.1.0"},
		{"go install @commit", "v0.1.0-rc.1.0.20261215141025-75006f8569a9", nil, "0.1.0-rc.1.0.20261215141025-75006f8569a9"},
		{"go build in a checkout", "v0.1.1-0.20261215141025-75006f8569a9+dirty", vcs, development},
		{"go build without vcs", "(devel)", nil, development},
		{"test binary", "", nil, development},
	} {
		if got := installedVersion(&debug.BuildInfo{Main: debug.Module{Version: c.version}, Settings: c.settings}); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
