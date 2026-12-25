// internal/winfilter/winfilter_test.go

package winfilter

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/papa0four/orkowatch/internal/arrival"
)

var public = &arrival.Device{Name: "Public", Address: map[arrival.Family]netip.Addr{
	arrival.IPv4: netip.MustParseAddr("192.0.2.1"), arrival.IPv6: netip.MustParseAddr("2001:db8::1")}}

const in = "v2.33|Action=Allow|Active=TRUE|Dir=In|"

// said is what is open, TCP and UDP over IPv4 and then over IPv6.
func said(arrivals []arrival.Arrival) string {
	listed := make([]string, len(arrivals))
	for i, a := range arrivals {
		listed[i] = a.At(arrival.Accepted)
		if unclear := a.At(arrival.Unclear); unclear != "" {
			listed[i] += "?" + unclear
		}
	}
	return strings.Join(listed, " / ")
}

// The rules are of the forms Windows 10 and 11 hold and MS-GPFAS states. What is
// open to any program is apart from what is open to one, and from the host's own
// network from what is open to others.
func TestOpen(t *testing.T) {
	const all, none = "1-65535", " /  /  / "
	for name, tc := range map[string]struct {
		rules  []string
		allows bool
		afar   string
		near   string
	}{
		"no rules":                          {nil, false, none, none},
		"allowing by default":               {nil, true, all + " / " + all + " / " + all + " / " + all, ""},
		"a port":                            {[]string{in + "Protocol=6|LPort=22|Name=a|"}, false, "22 /  / 22 / ", ""},
		"ports and a range":                 {[]string{in + "Protocol=17|LPort=53|LPort=67|LPort2_10=5000-5010|Name=a|"}, false, " / 53, 67, 5000-5010 /  / 53, 67, 5000-5010", ""},
		"every protocol":                    {[]string{in + "Name=a|"}, false, all + " / " + all + " / " + all + " / " + all, ""},
		"a block over an allow":             {[]string{in + "Protocol=6|LPort2_10=20-30|Name=a|", "v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=22|Name=b|"}, false, "20-21, 23-30 /  / 20-21, 23-30 / ", ""},
		"a block over the default":          {[]string{"v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=22|Name=b|"}, true, "1-21, 23-65535 / " + all + " / 1-21, 23-65535 / " + all, ""},
		"a rule that is off":                {[]string{"v2.33|Action=Allow|Active=FALSE|Dir=In|Name=a|"}, false, none, none},
		"a rule that does not say it is on": {[]string{"v2.33|Action=Allow|Dir=In|Name=a|"}, false, none, none},
		"a rule for what goes out":          {[]string{"v2.33|Action=Allow|Active=TRUE|Dir=Out|Name=a|"}, false, none, none},
		"another protocol":                  {[]string{in + "Protocol=1|ICMP4=8:*|Name=a|"}, false, none, none},
		"another profile":                   {[]string{in + "Profile=Private|Profile=Domain|Name=a|"}, false, none, none},
		"its profile":                       {[]string{in + "Profile=Private|Profile=Public|Protocol=6|LPort=22|Name=a|"}, false, "22 /  / 22 / ", ""},
		"in small letters":                  {[]string{"V2.0|action=allow|active=true|dir=in|protocol=6|lport=22|name=a|"}, false, "22 /  / 22 / ", ""},
		"a program":                         {[]string{in + `Protocol=6|LPort=22|App=C:\x\sshd.exe|Name=a|`}, false, none, none},
		"its own network":                   {[]string{in + "Protocol=6|LPort=22|RA4=LocalSubnet|RA6=LocalSubnet|Name=a|"}, false, none, "22 /  / 22 / "},
		"one address":                       {[]string{in + "Protocol=6|LPort=22|RA4=198.51.100.7|Name=a|"}, false, none, none},
		"a network with its mask":           {[]string{in + "Protocol=6|LPort=22|RA4=203.0.0.0/255.0.0.0|Name=a|"}, false, none, none},
		"every address of a family":         {[]string{in + "Protocol=6|LPort=22|RA4=0.0.0.0-255.255.255.255|Name=a|"}, false, "22 /  /  / ", ""},
		"addresses that are not heeded":     {[]string{in + "Protocol=6|LPort=22|RA4=198.51.100.7|LOM=TRUE|Name=a|"}, false, "22 /  / 22 / ", ""},
		"a port by a word":                  {[]string{in + "Protocol=6|LPort=RPC|Name=a|"}, false, none, none},
		"one an account is asked for":       {[]string{in + "Protocol=6|LPort=22|LUAuth=O:LSD:(A;;CC;;;S-1-5-84-0-0-0-0-0)|Name=a|"}, false, "?22 /  / ?22 / ", ""},
		"one Windows has authenticated":     {[]string{in + "Protocol=6|Security=Authenticate|Name=a|"}, false, none, none},
		"an interface":                      {[]string{in + "IF={2B7E1516-28AE-D2A6-ABF7-158809CF4F3C}|Name=a|"}, false, none, none},
		"a field not known":                 {[]string{in + "Protocol=6|LPort=22|SomethingNew=1|Name=a|"}, false, "?22 /  / ?22 / ", ""},
	} {
		rules, unread := Read(tc.rules, "Public", tc.allows)
		if got := said(rules.Open(public, Afar)); got != tc.afar {
			t.Errorf("%s: %q, want %q", name, got, tc.afar)
		}
		if tc.near == "" {
			tc.near = tc.afar
		}
		if got := said(rules.Open(public, Near)); got != tc.near {
			t.Errorf("%s: from its own network %q, want %q", name, got, tc.near)
		}
		if (len(unread) > 0) != (name == "a field not known") {
			t.Errorf("%s: not read %q", name, unread)
		}
	}
}

// What is open to one program is what any has not, and a program with every port
// has every port whatever any has.
func TestPrograms(t *testing.T) {
	rules, _ := Read([]string{
		in + "Protocol=6|LPort=80|Name=any|",
		in + `Protocol=6|LPort=22|LPort=80|App=%ProgramFiles%\OpenSSH\sshd.exe|Name=a|`,
		in + `Protocol=6|App=C:\b\Browser.exe|Name=b|`,
		in + `Protocol=6|LPort=RPC|App=%SystemRoot%\system32\svchost.exe|Svc=rpcss|Name=c|`,
		in + "AppPkgId=S-1-15-2-1|Name=@{Vendor.App_1.0_x64__id?ms-resource://Vendor.App/Name}|",
		in + "AppPkgId=S-1-15-2-2|PFN=Vendor.Other_id|Name=d|",
		in + "Protocol=17|LPort=53|IF={2B7E1516-28AE-D2A6-ABF7-158809CF4F3C}|Name=e|",
		`v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=443|App=C:\b\Browser.exe|Name=f|`,
		in + "Protocol=6|LPort=443|RA4=198.51.100.0/255.255.255.0|RA4=192.0.2.9|Name=g|",
		in + `Protocol=6|LPort=3389|RA4=198.51.100.1-198.51.100.9|App=C:\c.exe|Name=h|`,
		"v2.33|Action=Block|Active=TRUE|Dir=In|RA4=203.0.113.77|Name=i|",
	}, "Public", false)
	var got []string
	for _, p := range rules.Programs(public, Afar) {
		got = append(got, p.Name+": "+said(p.Open[:2])+strings.Join(p.Words, " "))
	}
	want := []string{
		"any program from 198.51.100.0/255.255.255.0 or 192.0.2.9: 443 / ",
		"any program from 203.0.113.77:  / ",
		"any program on the interface {2B7E1516-28AE-D2A6-ABF7-158809CF4F3C}:  / 53",
		"app Vendor.App: 1-65535 / 1-65535",
		"app Vendor.Other_id: 1-65535 / 1-65535",
		"Browser.exe: 1-79, 81-442, 444-65535 / ",
		"c.exe from 198.51.100.1-198.51.100.9: 3389 / ",
		"sshd.exe: 22 / ",
		"svchost.exe (service rpcss):  / RPC",
	}
	if !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
	shut, _ := Read([]string{in + "Protocol=6|LPort=22|LPort=80|Name=a|", `v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=22|App=C:\x.exe|Name=b|`, in + "App=y.exe|Name=c|"}, "Public", false)
	for _, p := range shut.Programs(public, Afar) {
		if got, want := said(p.Shut[:2]), map[string]string{"x.exe": "22 / ", "y.exe": " / "}[p.Name]; got != want {
			t.Errorf("shut to %s: %q, want %q", p.Name, got, want)
		}
	}
	if wide, _ := Read([]string{in + "Name=everything|", in + "Protocol=6|LPort2_10=1-40000|Name=most|", in + "Protocol=6|LPort=22|Name=a|", in + "App=x.exe|Name=b|"}, "Public", false); !slices.Equal(wide.Widest(), []string{"everything", "most"}) {
		t.Errorf("the widest are %q", wide.Widest())
	}
}

// A rule damaged anywhere is read to some answer.
func TestDamagedRules(t *testing.T) {
	random := rand.New(rand.NewPCG(7, 8)) // #nosec G404 -- damage to test with, not a secret
	whole := in + `Protocol=6|Profile=Public|LPort2_10=20-30|RPort=1024|RA4=198.51.100.0/255.255.255.0|RA6=fd00::/8|App=C:\a.exe|Svc=x|Name=n|`
	for range 5000 {
		data := []byte(whole)
		for range 1 + random.IntN(5) {
			data[random.IntN(len(data))] = "|=-/.:0F\\"[random.IntN(9)]
		}
		rules, _ := Read([]string{string(data)}, "Public", false)
		rules.Open(public, Near)
		rules.Programs(public, Afar)
	}
}
