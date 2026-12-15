// Package composer reads package names and versions from composer.lock at the
// scan root. It runs only when the user opted in, never executes Composer, and
// never reads composer.json, auth.json or vendor/.
package composer

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// Scan reads composer.lock and returns its runtime and development packages,
// sorted by name then group. Packages is nil when the check failed.
//
// Only "name" and "version" of each entry in "packages" and "packages-dev" are
// read; descriptions, source and dist URLs, scripts and everything else are
// decoded as opaque JSON and dropped. Entries with a missing, non-string or
// out-of-grammar name or version are dropped and make the check partial with
// reason malformed.
//
// A site without composer.lock is normal (most sites do not use Composer):
// the check is then skipped with reason not_found and does not make the
// scan partial. A lockfile that is there but refused (symlink, special
// file), unreadable, too large or malformed fails the check; a refused or
// unreadable lockfile is also counted in the check's skipped list.
func Scan(fs fsread.FS) ([]model.ComposerPackage, model.Check) {
	var t tally
	data, err := fs.ReadAll(policy.ComposerLock, policy.MaxComposerLockBytes)
	if err != nil {
		if errors.Is(err, fsread.ErrNotExist) {
			return nil, model.Check{ID: model.CheckComposer, Status: model.CheckSkipped, Reason: model.Str(model.ReasonNotFound), Skipped: []model.SkippedCount{}}
		}
		r := reasonFor(err)
		t.fail(r)
		if r == model.ReasonSymlinkSkipped || r == model.ReasonUnsafeEntry || r == model.ReasonSpecialFile || r == model.ReasonUnreadable {
			t.skipped = []model.SkippedCount{{Reason: r, Count: 1}}
		}
		return nil, t.check()
	}
	pkgs, ok := parse(data, &t)
	if !ok {
		t.fail(model.ReasonMalformed)
		return nil, t.check()
	}
	return pkgs, t.check()
}

// parse decodes a lockfile. It returns ok=false when the document as a whole
// is not a usable lockfile.
func parse(data []byte, t *tally) ([]model.ComposerPackage, bool) {
	// A map keeps key matching exact; struct decoding in encoding/json would
	// also accept "Packages" or "PACKAGES-DEV".
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil || top == nil {
		return nil, false
	}
	runtime, hasRuntime := top["packages"]
	dev, hasDev := top["packages-dev"]
	hasRuntime = hasRuntime && string(runtime) != "null"
	hasDev = hasDev && string(dev) != "null"
	if !hasRuntime && !hasDev {
		return nil, false
	}
	out := []model.ComposerPackage{}
	for _, g := range []struct {
		raw   json.RawMessage
		group string
	}{{runtime, model.ComposerRuntime}, {dev, model.ComposerDevelopment}} {
		if g.raw == nil || string(g.raw) == "null" {
			// "packages": null is treated like a missing key.
			continue
		}
		var list []json.RawMessage
		if err := json.Unmarshal(g.raw, &list); err != nil {
			return nil, false
		}
		for _, item := range list {
			if len(out) >= policy.MaxComponents {
				t.add(model.ReasonLimitReached)
				break
			}
			name, version, ok := entry(item)
			if !ok {
				t.add(model.ReasonMalformed)
				continue
			}
			out = append(out, model.ComposerPackage{Name: name, Version: version, Group: g.group})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Group < out[j].Group
	})
	return out, true
}

func entry(item json.RawMessage) (name, version string, ok bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(item, &fields); err != nil || fields == nil {
		return "", "", false
	}
	if json.Unmarshal(fields["name"], &name) != nil || json.Unmarshal(fields["version"], &version) != nil {
		return "", "", false
	}
	if !validName(name) || !validVersion(version) {
		return "", "", false
	}
	return name, version, true
}

func isAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// validName accepts "vendor/package": exactly one '/', each side 1+ bytes of
// [A-Za-z0-9._-] starting with a letter or digit, at most
// policy.MaxIdentifierLen bytes in total. Composer itself requires lowercase
// for new packages; old lockfiles can still contain uppercase, so it is
// accepted.
func validName(s string) bool {
	if len(s) > policy.MaxIdentifierLen {
		return false
	}
	vendor, pkg, ok := strings.Cut(s, "/")
	return ok && validSegment(vendor) && validSegment(pkg)
}

func validSegment(s string) bool {
	if s == "" || !isAlnum(s[0]) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isAlnum(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// validVersion is the contract's version grammar widened for Composer:
// 1 to policy.MaxVersionLen bytes of [A-Za-z0-9.+_~-] that contain a digit,
// as for WordPress versions ("1.2.3", "v1.2.3", "1.0.x-dev", "2.0.0-RC1"),
// or a branch version that starts with "dev-" ("dev-main", "dev-master"). Only
// branch versions may also contain '/' ("dev-feature/login"), because Composer
// names them after the Git branch.
func validVersion(s string) bool {
	if len(s) == 0 || len(s) > policy.MaxVersionLen {
		return false
	}
	branch := strings.HasPrefix(s, "dev-") && len(s) > len("dev-")
	digit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case isAlnum(c), c == '.', c == '+', c == '_', c == '~', c == '-':
		case c == '/' && branch:
		default:
			return false
		}
	}
	return digit || branch
}
