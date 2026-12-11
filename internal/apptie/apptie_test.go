// internal/apptie/apptie_test.go

package apptie

import (
	"slices"
	"testing"

	"github.com/papa0four/orkowatch/internal/softwarelist"
)

func TestTied(t *testing.T) {
	type pair struct {
		vendor, product string
		by              Evidence
		tied            bool
	}
	tests := []struct {
		name  string
		entry softwarelist.SoftwareEntry
		pairs []pair
	}{
		{
			name:  "the vendor's name is taken off the front and parenthesized text left out",
			entry: softwarelist.SoftwareEntry{Name: "Kite Atlas Studio (User)", Publisher: "Kite Corporation"},
			pairs: []pair{
				{"kite", "atlas_studio", Publisher, true},
				{"kite", "kite_atlas_studio", Publisher, true},
				{"kite", "atlas-studio", Publisher, true},
				{"Kite Corporation", "Kite Atlas Studio", Publisher, true},
				{"kite", "atlas", "", false},
				{"kite", "studio", "", false},
				{"kestrel", "atlas_studio", "", false},
				{"kite", "", "", false},
				{"", "atlas_studio", "", false},
			},
		},
		{
			name:  "a version and what it was built for are no part of the name",
			entry: softwarelist.SoftwareEntry{Name: "Sled 3.12.3 (64-bit)", Publisher: "Sled Software Foundation"},
			pairs: []pair{
				{"sled", "sled", Publisher, true},
				{"sled_software_foundation", "sled", Publisher, true},
				{"sled_software", "sled", "", false},
				{"sled_foundation", "sled", "", false},
				{"sled", "sled_3.12.3", Publisher, true},
				{"sled", "sled_64-bit", "", false},
			},
		},
		{
			name:  "a number at the end is left out and kept",
			entry: softwarelist.SoftwareEntry{Name: "Rocket Toolkit 12", Publisher: "Rocket Labs, Inc."},
			pairs: []pair{
				{"rocket", "toolkit", Publisher, true},
				{"rocket", "toolkit_12", Publisher, true},
				{"rocket", "rocket", "", false},
			},
		},
		{
			name:  "a version leaves parenthesized text a part of the name",
			entry: softwarelist.SoftwareEntry{Name: "Sled v2.1 (Preview)", Publisher: "Sled"},
			pairs: []pair{
				{"sled", "sled_preview", Publisher, true},
				{"sled", "sled", Publisher, true},
				{"sled", "sled_v2.1", "", false},
			},
		},
		{
			name:  "a number inside a name is part of it",
			entry: softwarelist.SoftwareEntry{Name: "Kite 365 Sheets", Publisher: "Kite"},
			pairs: []pair{
				{"kite", "365_sheets", Publisher, true},
				{"kite", "sheets", "", false},
			},
		},
		{
			name:  "only a vendor's name is taken off the front",
			entry: softwarelist.SoftwareEntry{Name: "Blue Kite Atlas", Publisher: "Kite"},
			pairs: []pair{
				{"kite", "blue_kite_atlas", Publisher, true},
				{"kite", "kite_atlas", "", false},
				{"kite", "atlas", "", false},
			},
		},
		{
			name:  "a hyphen holds a publisher's word together",
			entry: softwarelist.SoftwareEntry{Name: "Tool", Publisher: "Hew-Pack Works"},
			pairs: []pair{
				{"hew-pack", "tool", Publisher, true},
				{"hewpack_works", "tool", Publisher, true},
				{"hew", "tool", "", false},
			},
		},
		{
			name:  "a word with a dot is no version",
			entry: softwarelist.SoftwareEntry{Name: "Sled Atlas.net", Publisher: "Sled"},
			pairs: []pair{
				{"sled", "atlas.net", Publisher, true},
				{"sled", "sled", "", false},
			},
		},
		{
			name:  "a number alone is the name",
			entry: softwarelist.SoftwareEntry{Name: "1984", Publisher: "Rocket"},
			pairs: []pair{{"rocket", "1984", Publisher, true}},
		},
		{
			name:  "words are compared however they are joined",
			entry: softwarelist.SoftwareEntry{Name: "9-Pack 23.01 (x64)", Publisher: "Ida Pike"},
			pairs: []pair{
				{"ida_pike", "9-pack", Publisher, true},
				{"idapike", "9pack", Publisher, true},
				{"ida", "9_pack", Publisher, true},
				{"pike", "9-pack", "", false},
			},
		},
		{
			name:  "marks and symbols are no part of a name",
			entry: softwarelist.SoftwareEntry{Name: "Kite(R) Driver & Support Helper", Publisher: "Kite"},
			pairs: []pair{
				{"kite", `driver_\&_support_helper`, Publisher, true},
				{"kite", "driver", "", false},
			},
		},
		{
			name:  "signs that tell names apart are kept",
			entry: softwarelist.SoftwareEntry{Name: "Notes++", Publisher: "Finch"},
			pairs: []pair{
				{"finch", "notes++", Publisher, true},
				{"finch", "notes", "", false},
			},
		},
		{
			name:  "the words of a company's form are left out, the first of them too",
			entry: softwarelist.SoftwareEntry{Name: "Sled", Publisher: "The Sled Developers"},
			pairs: []pair{
				{"sled", "sled", Publisher, true},
				{"the", "sled", Publisher, true},
				{"developers", "sled", "", false},
			},
		},
		{
			name: "a web address states the name its host is registered under",
			entry: softwarelist.SoftwareEntry{Name: "Finch", Publisher: "The Finch Development Community",
				Addresses: []string{"https://www.finch-for-windows.co.uk/download", "support.finch.org"}},
			pairs: []pair{
				{"finchforwindows", "finch", Address, true},
				{"finch-for-windows", "finch", Address, true},
				{"finch", "finch", Publisher, true},
				{"www", "finch", "", false},
				{"support", "finch", "", false},
				{"co", "finch", "", false},
			},
		},
		{
			name:  "an address alone states a vendor",
			entry: softwarelist.SoftwareEntry{Name: "Finch", Addresses: []string{"https://finch.org"}},
			pairs: []pair{{"finch", "finch", Address, true}},
		},
		{
			name:  "a publisher written as a path names no vendor",
			entry: softwarelist.SoftwareEntry{Name: "Mail", Publisher: `Finch\Browser`},
			pairs: []pair{
				{"finch", "mail", "", false},
				{"finchbrowser", "mail", "", false},
			},
		},
		{
			name:  "a publisher written as a web address is read as one",
			entry: softwarelist.SoftwareEntry{Name: "Sled", Publisher: "https://sled.dev"},
			pairs: []pair{
				{"sled", "sled", Address, true},
				{"https", "sled", "", false},
			},
		},
		{
			name:  "a publisher's words may hold a stroke",
			entry: softwarelist.SoftwareEntry{Name: "Rocket Box", Publisher: "Rocket and/or its affiliates"},
			pairs: []pair{{"rocket", "box", Publisher, true}},
		},
		{
			name:  "a developer's signature states the vendor",
			entry: softwarelist.SoftwareEntry{Name: "Kite Sheets", Publisher: "Kite Corporation", PublisherID: "ABCDE12345"},
			pairs: []pair{{"kite", "sheets", Signer, true}},
		},
		{
			name:  "an entry that states no vendor is tied to nothing",
			entry: softwarelist.SoftwareEntry{Name: "Sled"},
			pairs: []pair{{"sled", "sled", "", false}},
		},
		{
			name:  "an address with a number for its host states no vendor",
			entry: softwarelist.SoftwareEntry{Name: "Sled", Addresses: []string{"http://127.0.0.1/", "localhost", "http://[::1]/", "%"}},
			pairs: []pair{
				{"0", "sled", "", false},
				{"localhost", "sled", "", false},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			names := Of(tt.entry)
			if names.System {
				t.Error("System = true")
			}
			for _, p := range tt.pairs {
				by, tied := names.Tied(p.vendor, p.product)
				if by != p.by || tied != p.tied {
					t.Errorf("Tied(%q, %q) = %q, %v, want %q, %v", p.vendor, p.product, by, tied, p.by, p.tied)
				}
			}
		})
	}
}

func TestOfTheSystemsOwn(t *testing.T) {
	names := Of(softwarelist.SoftwareEntry{Name: "Photos", Origin: "apple", Publisher: "Kite",
		Addresses: []string{"https://kite.org"}})
	if !names.System {
		t.Error("System = false")
	}
	if by, tied := names.Tied("kite", "photos"); tied || by != "" {
		t.Errorf("Tied = %q, %v, want nothing", by, tied)
	}
	if Of(softwarelist.SoftwareEntry{Name: "Photos", Origin: "identified_developer"}).System {
		t.Error("System = true for an entry not from the system")
	}
}

// The version a name states is its one run of numbers joined by dots, a v
// before it or parentheses around it left out or kept as written, and none
// where it states no such run or more than one.
func TestOfTheVersionANameStates(t *testing.T) {
	for name, want := range map[string]string{
		"Sled 3.12.3 (64-bit)":          "3.12.3",
		"Sled":                          "",
		"Rocket Toolkit 12":             "",
		"Sled v2.1 (Preview)":           "v2.1",
		"Kite Runtime - 6.0.33 (x64)":   "6.0.33",
		"Kite Atlas (1.4.0)":            "1.4.0",
		"Kite 2015.1 Kit - 14.38.33135": "",
		"Kite 14.38 Kit 14.38":          "14.38",
		"Sled 4.ever":                   "",
		"Sled 1.2beta":                  "",
		"Sled 1..2":                     "",
		"Sled Atlas.net":                "",
		"Kite 365 Sheets":               "",
		"Sled 3.12.3, the fast":         "",
	} {
		if got := Of(softwarelist.SoftwareEntry{Name: name}).Version; got != want {
			t.Errorf("the version %q states is %q, want %q", name, got, want)
		}
	}
	if got := Of(softwarelist.SoftwareEntry{Name: "Photos 10.0", Origin: "apple"}).Version; got != "" {
		t.Errorf("the system's own states %q", got)
	}
}

// The product names an entry answers to are those Tied compares, as Fold
// leaves them.
func TestProducts(t *testing.T) {
	names := Of(softwarelist.SoftwareEntry{Name: "Kite Atlas-Studio 2.1", Publisher: "Kite"})
	got := names.Products()
	slices.Sort(got)
	want := []string{"atlasstudio", "atlasstudio21", "kiteatlasstudio", "kiteatlasstudio21"}
	if !slices.Equal(got, want) {
		t.Errorf("Products() = %q, want %q", got, want)
	}
	for _, product := range []string{"Atlas_Studio", "atlas-studio", "ATLAS STUDIO"} {
		if !slices.Contains(got, Fold(product)) {
			t.Errorf("Fold(%q) = %q, which is none of %q", product, Fold(product), got)
		}
	}
	if got := Of(softwarelist.SoftwareEntry{Name: "Photos", Origin: "apple"}).Products(); len(got) != 0 {
		t.Errorf("the system's own answers to %q", got)
	}
}
