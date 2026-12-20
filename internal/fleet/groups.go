package fleet

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/fleetrune/fleetrune/internal/report"
	tf "github.com/fleetrune/fleetrune/internal/report/textfmt"
)

// Clients partitions loaded inventories by the exact client ID in the scan.
// The empty key holds all sites without a client ID, including older scans.
func Clients(sites []Site) map[string][]Site {
	groups := map[string][]Site{}
	for _, s := range sites {
		groups[s.Inv.Client] = append(groups[s.Inv.Client], s)
	}
	// Load numbers duplicate names across the whole input. A site with
	// the same name elsewhere must not change this group's --since match.
	for _, group := range groups {
		used := map[string]bool{}
		for i := range group {
			group[i].Name = uniqueName(group[i].key(), used)
		}
	}
	return groups
}

// ClientViews holds one ordinary fleet view per client.
type ClientViews struct {
	ByClient  []ClientView `json:"by_client"`
	withSites bool
}

type ClientView struct {
	NotScanned []string `json:"not_scanned,omitempty"`
	Client     string   `json:"client"`
	Sites      int      `json:"sites"`
	Open       *int     `json:"open,omitempty"`
	Accepted   *int     `json:"accepted,omitempty"`
	Updates    *int     `json:"updates,omitempty"`
	View       any      `json:"view"`
}

// ByClient builds each view from its own sites. No other client's data
// contributes to the totals, versions, attribution or coverage warnings.
func ByClient(sites []Site, missing map[string][]string, build func(string, []Site) any) ClientViews {
	groups := Clients(sites)
	for name := range missing {
		if _, ok := groups[name]; !ok {
			groups[name] = nil
		}
	}
	out := ClientViews{withSites: missing != nil}
	for _, name := range slices.Sorted(maps.Keys(groups)) {
		group := groups[name]
		c := ClientView{Client: name, NotScanned: missing[name], Sites: len(group), View: build(name, group)}
		switch v := c.View.(type) {
		case FleetSummary:
			if anyChecked(group) {
				c.Open = intp(rated(&v.Totals.Findings))
				c.Accepted = intp(rated(&v.Totals.AcceptedFindings))
			}
			if v.ReleaseCoverage != nil {
				n, _ := v.ReleaseCoverage.UpdateCounts()
				c.Updates = intp(n)
			}
		case FindingList:
			if anyChecked(group) {
				names := v.findingNames()
				_, open := ratedFindings(distinct(v.Findings, names))
				_, accepted := ratedFindings(distinct(v.Accepted, names))
				c.Open, c.Accepted = intp(open), intp(accepted)
			}
		case ReleaseList:
			if v.Coverage.Total > v.Coverage.NoData {
				n, _ := v.Coverage.UpdateCounts()
				c.Updates = intp(n)
			}
		}
		out.ByClient = append(out.ByClient, c)
	}
	// Leave the unnamed group last.
	if len(out.ByClient) > 1 && out.ByClient[0].Client == "" {
		out.ByClient = append(out.ByClient[1:], out.ByClient[0])
	}
	return out
}

func anyChecked(group []Site) bool {
	return slices.ContainsFunc(group, func(s Site) bool { return checked(s.Inv) })
}

func (c ClientView) heading() string {
	if c.Client == "" {
		return "No client ID"
	}
	return "Client ID: " + c.Client
}

// NotScanned lists missing results separately from counts of scanned sites.
func NotScanned(missing map[string][]string, f Format) []byte {
	var b bytes.Buffer
	for _, name := range slices.Sorted(maps.Keys(missing)) {
		for _, label := range missing[name] {
			line := label + ": not scanned"
			if name != "" {
				line += " (client ID " + name + ")"
			}
			if f == FormatMarkdown {
				line = "- " + md(line)
			}
			fmt.Fprintln(&b, line)
		}
	}
	if b.Len() > 0 {
		b.WriteByte('\n')
	}
	return b.Bytes()
}

func (v ClientViews) render(f Format, opts report.Options) ([]byte, error) {
	var b bytes.Buffer
	groups := slices.Clone(v.ByClient)
	slices.SortStableFunc(groups, func(a, b ClientView) int {
		if a.Client == "" || b.Client == "" {
			return len(b.Client) - len(a.Client)
		}
		return tf.NaturalCompare(a.Client, b.Client)
	})
	var credits []string
	for i, c := range groups {
		if i > 0 {
			b.WriteByte('\n')
		}
		title := c.heading()
		if f == FormatMarkdown {
			title = "# " + md(title)
		}
		count := plural(c.Sites, "site", "sites")
		if len(c.NotScanned) > 0 {
			count += " scanned"
		}
		fmt.Fprintf(&b, "%s (%s)\n\n", title, count)
		if len(c.NotScanned) > 0 {
			b.Write(NotScanned(map[string][]string{"": c.NotScanned}, f))
			if c.Sites == 0 {
				continue
			}
		}
		section, err := renderSection(c.View, f, opts, &credits)
		if err != nil {
			return nil, err
		}
		b.Write(section)
	}
	if f == FormatMarkdown {
		var tail strings.Builder
		mdAttribution(&tail, credits)
		b.WriteString(tail.String())
	} else {
		o := textOut{width: opts.EffectiveWidth(), color: opts.Color}
		o.attribution(credits)
		b.WriteString(o.b.String())
	}
	return b.Bytes(), nil
}

// csv prefixes every row with the client and the totals for that group.
// Keep a row for a client with no matches and write the header only once.
func (v ClientViews) csv(row func(...string), opts report.Options, placed map[string]bool) error {
	header := []string{"client", "client_sites", "client_open", "client_accepted", "client_updates"}
	if v.withSites {
		header = append(header, "not_scanned")
	}
	for i, c := range v.ByClient {
		prefix := []string{c.Client, strconv.Itoa(c.Sites), optInt(c.Open), optInt(c.Accepted), optInt(c.Updates)}
		if v.withSites {
			prefix = append(prefix, "")
		}
		columns, rows := 0, 0
		err := csvRows(c.View, opts, placed, func(cells ...string) {
			if columns == 0 {
				columns = len(cells)
				if i == 0 {
					row(append(header, cells...)...)
				}
				return
			}
			rows++
			row(append(prefix, cells...)...)
		})
		if err != nil {
			return err
		}
		for _, label := range c.NotScanned {
			prefix[5] = label
			row(append(prefix, make([]string, columns)...)...)
		}
		if rows == 0 && len(c.NotScanned) == 0 {
			row(append(prefix, make([]string, columns)...)...)
		}
	}
	return nil
}
