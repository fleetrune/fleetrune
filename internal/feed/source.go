package feed

import (
	"io"

	"github.com/fleetrune/fleetrune/internal/advisory"
	"github.com/fleetrune/fleetrune/internal/exploited"
	"github.com/fleetrune/fleetrune/internal/model"
	"github.com/fleetrune/fleetrune/internal/releases"
)

// Document is a converted download, ready to be written.
type Document struct {
	Releases   *releases.File
	Advisories *model.AdvisoryDataset
	Exploited  *model.ExploitedList
}

// Write validates the document and writes it in its format.
func (d Document) Write(w io.Writer) error {
	if d.Releases != nil {
		return releases.Write(w, d.Releases)
	}
	if d.Exploited != nil {
		return exploited.Write(w, d.Exploited)
	}
	return advisory.Write(w, d.Advisories)
}

func advisories(convert func(io.Reader, ConvertOptions) (*model.AdvisoryDataset, Stats, error)) converter {
	return func(r io.Reader, o ConvertOptions) (Document, Stats, error) {
		ds, st, err := convert(r, o)
		return Document{Advisories: ds}, st, err
	}
}

type converter func(io.Reader, ConvertOptions) (Document, Stats, error)

// Source is one place vulnerability data comes from. Its name is what
// --source takes, what the dataset says under source, and the name of its
// file in --out-dir.
type Source struct {
	Name  string
	Title string // for messages: "Downloading <Title>..."
	// NeedsKey: the request carries the Wordfence API key. No other source
	// ever sees it.
	NeedsKey bool
	// URLs are tried in order: the second is a mirror of the first.
	URLs    []string
	accept  string
	convert converter
}

// Sources lists the vulnerability sources in --source=all, in the order they are fetched.
var Sources = []Source{
	{Name: SourceWordfence, Title: "the Wordfence Intelligence production feed", NeedsKey: true, URLs: []string{WordfenceProductionURL}, accept: "application/json", convert: advisories(ConvertWordfence)},
	{Name: SourceOSV, Title: "the OSV export for Composer packages", URLs: []string{OSVPackagistURL}, accept: "application/zip", convert: advisories(ConvertOSV)},
	{Name: SourceKEV, Title: "CISA's list of known exploited vulnerabilities", URLs: []string{KEVURL, KEVMirrorURL}, accept: "application/json",
		convert: func(r io.Reader, o ConvertOptions) (Document, Stats, error) {
			l, st, err := ConvertKEV(r, o)
			return Document{Exploited: l}, st, err
		}},
}

// SourceByName returns the source called name.
func SourceByName(name string) (Source, bool) {
	if name == SourceReleases {
		return Source{Name: name, Title: "the public WordPress.org release directories"}, true
	}
	for _, s := range Sources {
		if s.Name == name {
			return s, true
		}
	}
	return Source{}, false
}

// Convert reads the source's own format from r.
func (s Source) Convert(r io.Reader, opts ConvertOptions) (Document, Stats, error) {
	if s.convert == nil {
		return Document{}, Stats{}, ErrFeedInvalid
	}
	return s.convert(r, opts)
}
