package feed

import (
	"io"

	"github.com/fleetrune/fleetrune/internal/model"
)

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
	convert func(io.Reader, ConvertOptions) (*model.AdvisoryDataset, Stats, error)
}

// Sources lists every source, in the order they are fetched.
var Sources = []Source{
	{Name: SourceWordfence, Title: "the Wordfence Intelligence production feed", NeedsKey: true, URLs: []string{WordfenceProductionURL}, accept: "application/json", convert: ConvertWordfence},
	{Name: SourceOSV, Title: "the OSV export for Composer packages", URLs: []string{OSVPackagistURL}, accept: "application/zip", convert: ConvertOSV},
}

// SourceByName returns the source called name.
func SourceByName(name string) (Source, bool) {
	for _, s := range Sources {
		if s.Name == name {
			return s, true
		}
	}
	return Source{}, false
}

// Convert reads the source's own format from r.
func (s Source) Convert(r io.Reader, opts ConvertOptions) (*model.AdvisoryDataset, Stats, error) {
	return s.convert(r, opts)
}
