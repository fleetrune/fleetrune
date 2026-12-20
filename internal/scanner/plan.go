package scanner

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/fleetrune/fleetrune/internal/fsread"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/policy"
)

// PlanFile is a file the scan reads from outside the scan directory.
type PlanFile struct {
	Path string // as given
	// InsideRoot is a lexical (no I/O) warning that the path looks like it is
	// inside the scan directory; Run checks again by file identity (symlinks,
	// letter case and bind mounts included) and refuses.
	InsideRoot bool
}

// PlanInfo describes what a scan with the given options would do. Plan
// builds it from the options and the fixed policy alone: it opens nothing,
// and it is an explanation, not a promise that detection will succeed.
type PlanInfo struct {
	Root       string       // as given
	Detection  string       // how the layout is chosen, one sentence
	Candidates []LayoutPlan // layouts that may be used, in detection order
	Composer   *ReadRule    // nil when --include-composer is not given
	Advisories []PlanFile   // the datasets, as given
	// Accepted and AcceptedInsideRoot are the same for the accepted
	// vulnerabilities file.
	Accepted           string
	AcceptedInsideRoot bool
	WPCLI              *PlanFile
	CoreChecksums      *PlanFile
	Releases           *PlanFile
	Exploited          *PlanFile // the list of known exploited vulnerabilities; nil = none
	NeverRead          []string
	Limits             []string
}

// LayoutPlan is one layout candidate with the exact paths it reads.
type LayoutPlan struct {
	Layout     string // standard, bedrock or custom
	CoreDir    string // root-relative, "." for the root
	ContentDir string
	// Requires is the file whose presence (checked by type, not read)
	// selects this layout.
	Requires string
	Reads    []ReadRule
}

// ReadRule is one path pattern a scan may open.
type ReadRule struct {
	Pattern  string // root-relative, '/'-separated; '*' is one path element
	Action   string // "read" (first MaxBytes), "read whole" (refused above MaxBytes) or "list"
	MaxBytes int64  // 0 for "list"
	Check    string // check ID that uses it
	Purpose  string
}

// Plan returns the scan plan for opts. It performs no filesystem access.
func Plan(opts Options) PlanInfo {
	p := PlanInfo{
		Root:     opts.Root,
		Accepted: opts.AcceptedPath, AcceptedInsideRoot: looksInside(opts.AcceptedPath, opts.Root),
	}
	for _, d := range opts.AdvisoryPaths {
		p.Advisories = append(p.Advisories, PlanFile{Path: d, InsideRoot: looksInside(d, opts.Root)})
	}
	if path := opts.WPCLIPath; path != "" {
		p.WPCLI = &PlanFile{Path: path, InsideRoot: looksInside(path, opts.Root)}
	}
	if path := opts.CoreChecksumsPath; path != "" {
		p.CoreChecksums = &PlanFile{Path: path, InsideRoot: looksInside(path, opts.Root)}
	}
	if path := opts.ReleasesPath; path != "" {
		p.Releases = &PlanFile{Path: path, InsideRoot: looksInside(path, opts.Root)}
	}
	if opts.ExploitedPath != "" {
		p.Exploited = &PlanFile{Path: opts.ExploitedPath, InsideRoot: looksInside(opts.ExploitedPath, opts.Root)}
	}
	switch {
	case opts.Component:
		p.Detection = "Component: refuse core at wp-includes/version.php or web/wp/wp-includes/version.php (type checks only). Look for exactly one plugin or theme header."
		p.Candidates = []LayoutPlan{{Layout: "component", Reads: []ReadRule{
			{".", "list", 0, model.CheckPlugins, "top-level files only"},
			{policy.ThemeStylesheet, "read", policy.MaxHeaderBytes, model.CheckThemes, "theme header"},
			{"*.php", "read", policy.MaxHeaderBytes, model.CheckPlugins, "plugin headers except wp-config.php"},
		}}}
	case opts.CoreDir != "":
		content := opts.ContentDir
		if content == "" {
			content = defaultContent(opts.CoreDir)
		}
		p.Detection = "Layout: given with --core-dir. It must contain " + policy.CoreVersionFile + ", or the scan stops with exit code 3."
		p.Candidates = []LayoutPlan{layoutPlan(model.LayoutCustom, opts.CoreDir, content)}
	case opts.ContentDir != "":
		p.Detection = "Layout: the core directory is detected as below (exactly one must exist); the content directory is the one given with --content-dir."
		p.Candidates = []LayoutPlan{
			layoutPlan(model.LayoutCustom, ".", opts.ContentDir),
			layoutPlan(model.LayoutCustom, "web/wp", opts.ContentDir),
		}
	default:
		p.Detection = "Layout detection: exactly one of the two candidates below must contain " + policy.CoreVersionFile +
			" (its type is checked; it is read only once chosen). If both or neither do, the scan stops with exit code 3 and says which --core-dir to use."
		p.Detection += " If neither exists, check types only for hints (core: content):"
		for _, pair := range policy.LayoutHints() {
			p.Detection += " " + pair.Core + ": " + strings.Join(pair.Content, ", ") + "."
		}
		p.Candidates = []LayoutPlan{
			layoutPlan(model.LayoutStandard, ".", "wp-content"),
			layoutPlan(model.LayoutBedrock, "web/wp", "web/app"),
		}
	}
	if opts.IncludeComposer {
		p.Composer = &ReadRule{Pattern: policy.ComposerLock, Action: "read whole", MaxBytes: policy.MaxComposerLockBytes,
			Check: model.CheckComposer, Purpose: "package names, versions and groups from packages and packages-dev"}
	}
	p.NeverRead = neverRead(p.Releases != nil)
	p.Limits = Limits()
	return p
}

// looksInside compares the spelling of two paths, without any I/O.
func looksInside(path, root string) bool {
	if path == "" {
		return false
	}
	r, rerr := filepath.Abs(root)
	p, perr := filepath.Abs(path)
	return rerr == nil && perr == nil && (p == r || strings.HasPrefix(p, r+string(filepath.Separator)))
}

func defaultContent(core string) string {
	if core == "web/wp" {
		return "web/app"
	}
	return fsread.Join(core, "wp-content")
}

func layoutPlan(layout, core, content string) LayoutPlan {
	j := fsread.Join
	plugins := j(content, policy.PluginsDir)
	mu := j(content, policy.MUPluginsDir)
	themes := j(content, policy.ThemesDir)
	return LayoutPlan{
		Layout: layout, CoreDir: core, ContentDir: content,
		Requires: j(core, policy.CoreVersionFile),
		Reads: []ReadRule{
			{j(core, policy.CoreVersionFile), "read", policy.MaxCoreVersionBytes, model.CheckCore, "core version (literal $wp_version)"},
			{plugins, "list", 0, model.CheckPlugins, "plugin files and folders"},
			{j(plugins, "*.php"), "read", policy.MaxHeaderBytes, model.CheckPlugins, "single-file plugin headers"},
			{j(plugins, "*"), "list", 0, model.CheckPlugins, "files in each plugin folder"},
			{j(plugins, "*", "*.php"), "read", policy.MaxHeaderBytes, model.CheckPlugins, "plugin headers"},
			{mu, "list", 0, model.CheckPlugins, "must-use plugins"},
			{j(mu, "*.php"), "read", policy.MaxHeaderBytes, model.CheckPlugins, "must-use plugin headers"},
			{j(mu, "*"), "list", 0, model.CheckPlugins, "files in each must-use subfolder (Bedrock-style loaders)"},
			{j(mu, "*", "*.php"), "read", policy.MaxHeaderBytes, model.CheckPlugins, "must-use subfolder plugin headers"},
			{themes, "list", 0, model.CheckThemes, "theme folders"},
			{j(themes, "*", policy.ThemeStylesheet), "read", policy.MaxHeaderBytes, model.CheckThemes, "theme headers"},
			{j(themes, "*", "*", policy.ThemeStylesheet), "read", policy.MaxHeaderBytes, model.CheckThemes, "only where */style.css is missing"},
		},
	}
}

// neverRead lists what no check opens, in plain words.
func neverRead(releases bool) []string {
	extra := ""
	if releases {
		extra = "the --releases file, "
	}
	return []string{
		"the site's wp-config.php, .env, auth.json and other credentials files",
		"the database, uploads (wp-content/uploads), logs and caches",
		"composer.json, vendor/ and node_modules/; composer.lock only with --include-composer or --component",
		"other PHP files, except listed core files with --core-checksums",
		"anything outside the scan directory, except the --advisories dataset files, " + extra + "the --exploited list, the --accepted file, the --wp-cli list and the --core-checksums file",
		"anything reached through a symbolic link below the scan directory; FIFOs, sockets and devices are never opened",
	}
}

// Limits lists the fixed limits, which no flag or environment variable can raise.
func Limits() []string {
	return []string{
		"plugin and theme headers: first " + kib(policy.MaxHeaderBytes) + " of each file",
		"wp-includes/version.php: first " + kib(policy.MaxCoreVersionBytes),
		"composer.lock: " + mib(policy.MaxComposerLockBytes) + " (larger files are refused, not truncated)",
		"core checksums: " + mib(policy.MaxChecksumBytes) + ", " + itoa(policy.MaxChecksumEntries) + " entries. Core files: " + mib(policy.MaxChecksumFileBytes) + " each, " + mib(policy.MaxChecksumTotalBytes) + " in total",
		"directory entries listed per scan: " + itoa(policy.MaxDirEntries),
		"plugins, themes and Composer packages together: " + itoa(policy.MaxComponents),
		"advisory dataset: " + mib(policy.MaxAdvisoryBytes) + ", " + itoa(policy.MaxAdvisoryRecords) + " records; findings: " + itoa(policy.MaxFindings),
		"accepted vulnerabilities file: " + mib(policy.MaxAcceptedBytes) + ", " + itoa(policy.MaxAcceptedEntries) + " entries, expiry at most " + itoa(policy.MaxAcceptedMonths) + " months ahead",
		"WP-CLI list: " + mib(policy.MaxWPCLIBytes) + ", " + itoa(policy.MaxComponents) + " entries",
		"list of known exploited vulnerabilities: " + mib(policy.MaxExploitedBytes) + ", " + itoa(policy.MaxExploitedEntries) + " entries",
		"JSON output: " + mib(policy.MaxOutputBytes),
		"advisory matching: " + itoa(policy.MaxMatchComparisons) + " version comparisons, within the scan deadline",
		"scan deadline: " + policy.ScanDeadline.Round(time.Second).String(),
	}
}

func kib(n int64) string { return itoa(int(n>>10)) + " KiB" }
func mib(n int64) string { return itoa(int(n>>20)) + " MiB" }

func itoa(n int) string {
	s := ""
	neg := n < 0
	if neg {
		n = -n
	}
	for i := 0; ; i++ {
		if i > 0 && i%3 == 0 {
			s = "," + s
		}
		s = string(rune('0'+n%10)) + s
		n /= 10
		if n == 0 {
			break
		}
	}
	if neg {
		s = "-" + s
	}
	return s
}
