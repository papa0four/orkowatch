// internal/security/registry/attack.go

package registry

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/papa0four/orkowatch/internal/security/finding"
)

type (
	// AttackLink ties a definition to an ATT&CK technique and says what in
	// MITRE's published data supports the tie: a NIST control or a CIS Controls
	// safeguard the finding cites that the Center for Threat-Informed Defense
	// maps to the technique, or the finding's weakness through a CAPEC pattern
	// that CAPEC maps to it. A link
	// with no basis does not load, so no association is shown without the
	// reason for it.
	AttackLink struct {
		ID    string   `yaml:"id"`
		Basis []string `yaml:"basis"`
	}

	// attackFile is the bundled ATT&CK dataset as authored. Version is the
	// ATT&CK release the entries were read against; Mitigations maps each
	// mitigation identifier to its name.
	attackFile struct {
		Version     string                     `yaml:"version"`
		Mitigations map[string]string          `yaml:"mitigations"`
		Techniques  map[string]attackTechnique `yaml:"techniques"`
	}

	// attackTechnique is one technique as the ATT&CK site lists it, with the
	// identifiers of the mitigations its page lists.
	attackTechnique struct {
		Name        string   `yaml:"name"`
		Tactics     []string `yaml:"tactics"`
		Mitigations []string `yaml:"mitigations"`
	}
)

var (
	//go:embed data/attack.yaml
	attackData []byte

	// techniqueID matches a technique or sub-technique identifier, and
	// mitigationID a mitigation identifier.
	techniqueID  = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	mitigationID = regexp.MustCompile(`^M\d{4}$`)

	// techniques is the bundled dataset keyed by identifier. Definitions are
	// validated against it as they load, so it is read first.
	techniques = mustLoadTechniques(attackData)
)

// mustLoadTechniques decodes the bundled dataset strictly and panics on a
// malformed entry, halting startup rather than letting a definition cite a
// technique with no name or tactic, or a technique name a mitigation the
// dataset does not hold.
func mustLoadTechniques(data []byte) map[string]finding.Technique {
	var file attackFile
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&file); err != nil {
		panic("registry: failed to parse embedded YAML attack.yaml: " + err.Error())
	}
	if file.Version == "" {
		panic("registry: attack.yaml names no ATT&CK version")
	}

	mitigations := make(map[string]finding.Mitigation, len(file.Mitigations))
	for id, name := range file.Mitigations {
		switch {
		case !mitigationID.MatchString(id):
			panic(fmt.Sprintf("registry: attack.yaml: %q is not a mitigation identifier", id))
		case strings.TrimSpace(name) == "":
			panic(fmt.Sprintf("registry: attack.yaml: %s has no name", id))
		}
		mitigations[id] = finding.Mitigation{ID: id, Name: name, URL: "https://attack.mitre.org/mitigations/" + id + "/"}
	}

	used := make(map[string]bool, len(mitigations))
	out := make(map[string]finding.Technique, len(file.Techniques))
	for id, t := range file.Techniques {
		switch {
		case !techniqueID.MatchString(id):
			panic(fmt.Sprintf("registry: attack.yaml: %q is not a technique identifier", id))
		case strings.TrimSpace(t.Name) == "":
			panic(fmt.Sprintf("registry: attack.yaml: %s has no name", id))
		case len(t.Tactics) == 0:
			panic(fmt.Sprintf("registry: attack.yaml: %s lists no tactic", id))
		}

		technique := finding.Technique{ID: id, Name: t.Name, Tactics: t.Tactics, URL: techniqueURL(id)}
		listed := make(map[string]bool, len(t.Mitigations))
		for _, mid := range t.Mitigations {
			m, ok := mitigations[mid]
			switch {
			case !ok:
				panic(fmt.Sprintf("registry: attack.yaml: %s lists mitigation %s, which the dataset does not hold", id, mid))
			case listed[mid]:
				panic(fmt.Sprintf("registry: attack.yaml: %s lists mitigation %s twice", id, mid))
			}
			listed[mid] = true
			used[mid] = true
			technique.Mitigations = append(technique.Mitigations, m)
		}
		out[id] = technique
	}

	for id := range mitigations {
		if !used[id] {
			panic("registry: attack.yaml: mitigation " + id + " is listed by no technique")
		}
	}
	return out
}

// techniqueURL is the technique's page on the ATT&CK site, which spells a
// sub-technique's identifier as a path.
func techniqueURL(id string) string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(id, ".", "/") + "/"
}

// validateTechniques checks how d states its techniques. A definition that
// can fail carries techniques or says in no_technique why none applies, so a
// finding with no technique is a decision recorded in the data and not an
// omission. One that cannot fail needs neither. Stating both is refused, as
// is an identifier the bundled dataset does not hold, a repeated one, and a
// link with no basis.
func (d FindingDefinition) validateTechniques() error {
	reason := strings.TrimSpace(d.NoTechnique)
	switch {
	case len(d.AttackTechniques) > 0 && reason != "":
		return errors.New("carries attack techniques and also says none applies")
	case len(d.AttackTechniques) == 0 && reason == "" && d.Result == finding.ResultFail:
		return errors.New("carries no attack technique and does not say why none applies (attack_techniques or no_technique)")
	}
	seen := make(map[string]bool, len(d.AttackTechniques))
	for _, link := range d.AttackTechniques {
		if _, ok := techniques[link.ID]; !ok {
			return fmt.Errorf("attack technique %q is not in the bundled dataset", link.ID)
		}
		if seen[link.ID] {
			return fmt.Errorf("attack technique %q is listed twice", link.ID)
		}
		seen[link.ID] = true
		if len(link.Basis) == 0 {
			return fmt.Errorf("attack technique %s states no basis: a link to a technique must say what supports it", link.ID)
		}
		for _, b := range link.Basis {
			if strings.TrimSpace(b) == "" {
				return fmt.Errorf("attack technique %s has an empty basis", link.ID)
			}
		}
	}
	return nil
}

// checkTechniqueUse panics when the bundled dataset and the definitions
// disagree about which techniques are cited, as techniqueUse reports.
func checkTechniqueUse(sets ...map[FindingKey]FindingDefinition) {
	if err := techniqueUse(techniques, sets...); err != nil {
		panic("registry: attack.yaml " + err.Error())
	}
}

// techniqueUse reports a technique no definition cites, since an entry
// nothing reads is data with no reader.
func techniqueUse(known map[string]finding.Technique, sets ...map[FindingKey]FindingDefinition) error {
	used := make(map[string]bool, len(known))
	for _, defs := range sets {
		for _, def := range defs {
			for _, link := range def.AttackTechniques {
				used[link.ID] = true
			}
		}
	}
	var unused []string
	for id := range known {
		if !used[id] {
			unused = append(unused, id)
		}
	}
	sort.Strings(unused)
	if len(unused) > 0 {
		return fmt.Errorf("holds techniques no definition references: %s", strings.Join(unused, ", "))
	}
	return nil
}
