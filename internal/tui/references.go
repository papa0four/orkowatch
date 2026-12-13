// internal/tui/references.go

package tui

import "fmt"

// check refuses a report whose references cannot all be followed: one in
// which two records of a tab have the same key, or a reference names a tab
// the report does not hold or a key no record of that tab has. It is asked
// before a report is shown, so a reference on screen always leads somewhere.
func (r Report) check() error {
	held := make(map[string]map[string]bool, len(r.Tabs))
	for _, t := range r.Tabs {
		keys := make(map[string]bool)
		for _, record := range t.Records {
			switch {
			case record.Key == "":
			case keys[record.Key]:
				return fmt.Errorf("the %s tab holds two records with the key %q", t.Name, record.Key)
			default:
				keys[record.Key] = true
			}
		}
		held[t.ID] = keys
	}
	for _, t := range r.Tabs {
		for _, record := range t.Records {
			if err := record.leads(held); err != nil {
				return fmt.Errorf("%q of the %s tab: %w", record.Title, t.Name, err)
			}
		}
	}
	return nil
}

// leads reports the first of the record's references that names a tab held
// does not have, or a key that tab does not hold.
func (r Record) leads(held map[string]map[string]bool) error {
	for _, g := range r.References {
		for _, ref := range g.References {
			keys, ok := held[ref.Tab]
			switch {
			case !ok:
				return fmt.Errorf("the reference %q leads to the tab %q, which the report does not hold", ref.Text, ref.Tab)
			case !keys[ref.Key]:
				return fmt.Errorf("the reference %q leads to the record %q of the tab %q, which holds none with that key", ref.Text, ref.Key, ref.Tab)
			}
		}
	}
	return nil
}
