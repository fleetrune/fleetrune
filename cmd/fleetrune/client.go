package main

import (
	"flag"

	"github.com/fleetrune/fleetrune/internal/fleet"
	"github.com/fleetrune/fleetrune/internal/report"
)

type clientFlags struct {
	audience string
	header   fleet.ClientHeader
}

func (c *clientFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&c.audience, "audience", "", "")
	fs.StringVar(&c.header.Client, "client-name", "", "")
	fs.StringVar(&c.header.Agency, "agency-name", "", "")
}

func (c clientFlags) enabled() bool { return c.audience == "client" }

func (c clientFlags) check(fs *flag.FlagSet, format *string) string {
	if !flagSet(fs, "audience") {
		if flagSet(fs, "client-name") || flagSet(fs, "agency-name") {
			return "--client-name and --agency-name need --audience=client"
		}
		return ""
	}
	if !c.enabled() {
		return "--audience must be client"
	}
	if !flagSet(fs, "format") {
		*format = "markdown"
	}
	if *format != "markdown" && *format != "md" {
		return "--audience=client needs Markdown output"
	}
	for _, name := range []string{"client-name", "agency-name"} {
		if flagSet(fs, name) {
			s := fs.Lookup(name).Value.String()
			if !report.ValidLabel(s) || !report.ValidReason(s) {
				return "--" + name + " needs 1 to 100 printable characters on one line"
			}
		}
	}
	return ""
}
