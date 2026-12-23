// internal/dataset/cvelist/record.go

package cvelist

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/papa0four/orkowatch/internal/dataset"
	"github.com/papa0four/orkowatch/internal/vulnrecord"
)

const (
	// The states of a record. A rejected record is of no vulnerability,
	// and nothing is kept of it.
	statePublished = "PUBLISHED"
	stateRejected  = "REJECTED"

	// english and englishLong are the language of a text owatch keeps, as
	// a record writes it by its two letters or its three, alone or before a
	// region.
	english     = "en"
	englishLong = "eng"
)

type (
	// record is a CVE record of the list, as much of it as owatch reads:
	// its identifier and state, and its containers, the one of the
	// authority that assigned the CVE and those others have added to it.
	record struct {
		Meta struct {
			ID    string `json:"cveId"`
			State string `json:"state"`
		} `json:"cveMetadata"`
		Containers struct {
			CNA container   `json:"cna"`
			ADP []container `json:"adp"`
		} `json:"containers"`
	}

	// container is what one party states of a CVE: for each product it
	// affects the files, modules, and routines it names, the weaknesses and
	// attack patterns it classes the CVE by, the configurations it is
	// vulnerable in, what is known of its exploits, and its workarounds and
	// solutions.
	container struct {
		Affected []struct {
			ProgramFiles    []string `json:"programFiles"`
			Modules         []string `json:"modules"`
			ProgramRoutines []struct {
				Name string `json:"name"`
			} `json:"programRoutines"`
		} `json:"affected"`
		ProblemTypes []struct {
			Descriptions []struct {
				CWE string `json:"cweId"`
			} `json:"descriptions"`
		} `json:"problemTypes"`
		Impacts []struct {
			CAPEC string `json:"capecId"`
		} `json:"impacts"`
		Configurations []stated `json:"configurations"`
		Exploits       []stated `json:"exploits"`
		Workarounds    []stated `json:"workarounds"`
		Solutions      []stated `json:"solutions"`
	}

	// stated is a text of a record and the language it is written in.
	stated struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	}
)

// lineOf reads raw, one record of the list, as the CVE owatch keeps of it,
// and whether it keeps one, which it names either way: a published record that states a file, a
// component, a routine, a weakness, an attack pattern, a configuration, an
// exploit, a workaround, or a solution that can be kept. What its containers state is kept together,
// the assigning authority's first, each entry and each text once, in the
// order stated, the texts those written in English. An entry or a text
// that cannot be kept is left out and counted, and never costs the CVE the
// rest; a workaround is kept past the sentence Red Hat opens one with where
// it gives no mitigation, and one that states nothing more is left out and
// counted. A record that cannot be read, that names no CVE, or whose state is
// neither published nor rejected is refused, since whether a CVE is kept
// rests on them.
func lineOf(raw []byte) (kept, bool, error) {
	var r record
	if err := json.Unmarshal(raw, &r); err != nil {
		return kept{}, false, fmt.Errorf("not a CVE record: %w", err)
	}
	switch {
	case !dataset.ValidCVE(r.Meta.ID):
		return kept{}, false, fmt.Errorf("a record names %q, which is not a CVE identifier", dataset.Printable(r.Meta.ID))
	case r.Meta.State == stateRejected:
		return kept{ID: r.Meta.ID}, false, nil
	case r.Meta.State != statePublished:
		return kept{}, false, fmt.Errorf("the record of %s is in the state %q, which is neither published nor rejected", r.Meta.ID, dataset.Printable(r.Meta.State))
	}
	k := kept{ID: r.Meta.ID}
	for _, c := range append([]container{r.Containers.CNA}, r.Containers.ADP...) {
		k.state(c)
	}
	return k, !k.Empty(), nil
}

// state adds what c states to k.
func (k *kept) state(c container) {
	for _, a := range c.Affected {
		for _, file := range a.ProgramFiles {
			k.entry(&k.Files, file, nil)
		}
		for _, module := range a.Modules {
			k.entry(&k.Components, module, nil)
		}
		for _, routine := range a.ProgramRoutines {
			k.entry(&k.Routines, routine.Name, nil)
		}
	}
	for _, p := range c.ProblemTypes {
		for _, d := range p.Descriptions {
			k.entry(&k.CWE, d.CWE, dataset.ValidCWE)
		}
	}
	for _, impact := range c.Impacts {
		k.entry(&k.CAPEC, impact.CAPEC, dataset.ValidCAPEC)
	}
	k.texts(&k.Configurations, englishOf(c.Configurations))
	k.texts(&k.Exploits, englishOf(c.Exploits))
	k.texts(&k.Workarounds, k.mitigating(englishOf(c.Workarounds)))
	k.texts(&k.Solutions, englishOf(c.Solutions))
}

// entry adds value to list, one of k's, where it is one the list keeps,
// which valid judges where the list has a form of its own, and does not
// hold. One that states nothing is passed over, and one that cannot be kept
// is counted.
func (k *kept) entry(list *[]string, value string, valid func(string) bool) {
	value = strings.TrimSpace(value)
	switch {
	case value == "" || slices.Contains(*list, value):
	case !dataset.KeepsEntry(value) || valid != nil && !valid(value):
		k.LeftEntries++
	default:
		*list = append(*list, value)
	}
}

// inEnglish reports whether lang names English, by its two letters or its
// three, alone or with a region.
func inEnglish(lang string) bool {
	lang = strings.ToLower(lang)
	for _, name := range []string{english, englishLong} {
		if lang == name || strings.HasPrefix(lang, name+"-") || strings.HasPrefix(lang, name+"_") {
			return true
		}
	}
	return false
}

// englishOf is each text of stated written in English, in the order stated.
func englishOf(stated []stated) []string {
	var out []string
	for _, s := range stated {
		if inEnglish(s.Lang) {
			out = append(out, s.Value)
		}
	}
	return out
}

// mitigating is each of workarounds past the sentence Red Hat opens one
// with where it gives no mitigation. One that states nothing more is left
// out and counted.
func (k *kept) mitigating(workarounds []string) []string {
	var out []string
	for _, w := range workarounds {
		rest, opens := dataset.NoMitigation(w)
		if opens && strings.TrimSpace(rest) == "" {
			k.NoMitigation++
			continue
		}
		out = append(out, rest)
	}
	return out
}

// texts adds each of stated to list, one of k's, as a dataset keeps prose,
// where the list does not hold it. One that cannot be kept is counted.
func (k *kept) texts(list *[]vulnrecord.Text, stated []string) {
	for _, s := range stated {
		var left dataset.Undescribed
		text, cut := left.Keep(s)
		k.LeftTexts += int(left)
		if kept := (vulnrecord.Text{Text: text, Cut: cut}); text != "" && !slices.Contains(*list, kept) {
			*list = append(*list, kept)
		}
	}
}
