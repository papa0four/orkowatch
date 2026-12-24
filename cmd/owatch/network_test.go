// cmd/owatch/network_test.go

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// moduleRoot is the module's directory, from this package's.
const moduleRoot = "../.."

// connectingImports are the packages that exist to open network connections,
// matched as a path or as the start of one.
var connectingImports = []string{"net/http", "crypto/tls", "net/rpc", "net/smtp", "golang.org/x/net", fetchPackage}

// offlineImports are the packages under a connecting path that owatch may
// import because what it calls of them opens no connection, each matched
// whole, with the connecting packages each may be built by way of. The HTML
// tokenizer and its table of element names read the text they are given and
// are built from none. The public suffix list is a table read in place; it
// imports the cookie jar to declare that its list is one a jar can use, so
// it is built from that and what that is built from, and from nothing else
// that connects. What each is built from is checked in the version owatch
// builds with, so a later version that came to connect another way fails.
var offlineImports = map[string][]string{
	"golang.org/x/net/publicsuffix": {"net/http/cookiejar"},
	"golang.org/x/net/html":         nil,
	"golang.org/x/net/html/atom":    nil,
}

// The standard library's package of network connections, which exists to
// open them as the connecting imports do, and the directory it keeps its own
// copies of other modules' packages under, each judged as the package it is
// a copy of.
const (
	connectingPackage = "net"
	vendored          = "vendor/"
)

// connectingNames are what opens a connection, accepts one, or asks a resolver
// across the network, named by the package that provides them.
var connectingNames = map[string][]string{
	"net": {
		"Dial", "DialIP", "DialTCP", "DialTimeout", "DialUDP", "DialUnix", "Dialer",
		"Listen", "ListenConfig", "ListenIP", "ListenMulticastUDP", "ListenPacket", "ListenTCP", "ListenUDP", "ListenUnix", "ListenUnixgram",
		"LookupAddr", "LookupCNAME", "LookupHost", "LookupIP", "LookupMX", "LookupNS", "LookupPort", "LookupSRV", "LookupTXT",
		"ResolveIPAddr", "ResolveTCPAddr", "ResolveUDPAddr", "ResolveUnixAddr", "Resolver", "DefaultResolver",
	},
	"syscall":                  {"Connect"},
	"golang.org/x/sys/unix":    {"Connect"},
	"golang.org/x/sys/windows": {"Connect", "WSAConnect"},
}

// fetchPackage is the one package of owatch that opens network connections.
const fetchPackage = "github.com/papa0four/orkowatch/internal/dataset/fetch"

// allowedToConnect lists the files that may open a network connection: those
// of the package that fetches datasets, and no other.
var allowedToConnect = []string{"internal/dataset/fetch/fetch.go"}

// allowedToFetch lists the files that may import the package that connects:
// the refresh's, whose steps owatch data refresh and r in the results browser
// run, and no other, so nothing else can reach a connection through it.
var allowedToFetch = []string{"cmd/commands/refresh/refresh.go"}

// The stand-in for the datasets' origins that the tests of a refresh give it
// in place of a fetcher: its file, which imports the package that connects
// for the types a fetcher is given and returns, its package, which test
// files alone may import, and those types, which are all it may name of the
// package that connects, so it can reach no connection and nothing a command
// is built from can reach it.
const (
	standInFile    = "cmd/commands/refresh/refreshtest/refreshtest.go"
	standInPackage = "github.com/papa0four/orkowatch/cmd/commands/refresh/refreshtest"
)

var standInNames = []string{"Source", "Page"}

// The half of the firewall readers' tests that sends packets and listens for
// them, in networks those tests make: its file, which may open connections,
// and its package, which test files alone may import, so nothing a command is
// built from can reach it.
const (
	probeFile    = "internal/arrival/arrivaltest/arrivaltest.go"
	probePackage = "github.com/papa0four/orkowatch/internal/arrival/arrivaltest"
)

// No file of owatch outside the first list above, and the one that sends the
// firewall tests' packets, imports a package that
// exists to open network connections, or names a function or type that
// dials, listens, or resolves across the network, and none outside the second
// imports the package that does. This holds for every path through every
// command, since it is a property of the source and not of the runs a test
// happened to make. The modules owatch depends on are not read here.
func TestNoCommandOpensANetworkConnection(t *testing.T) {
	files := 0
	err := filepath.WalkDir(moduleRoot, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if name == "testdata" || (strings.HasPrefix(name, ".") && path != moduleRoot) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		files++
		rel, err := filepath.Rel(moduleRoot, path)
		if err != nil {
			return err
		}
		judge(t, path, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		t.Fatal("no Go file was read")
	}
}

// No package excepted as offline is built from a package that exists to open
// network connections, or from the standard library's own, but by way of
// those its exception names: the exception is by name, and this holds it to
// what the package is in the version owatch builds with.
func TestOfflineImportsOpenNoConnection(t *testing.T) {
	for offline, by := range offlineImports {
		for _, wrong := range unexcepted(t, offline, by) {
			t.Error(wrong)
		}
	}
	for name, c := range map[string]struct {
		offline string
		by      []string
		want    string
	}{
		"built from what connects, by way of nothing": {"golang.org/x/net/publicsuffix", nil, "golang.org/x/net/publicsuffix, excepted as opening no connection, is built from net/http/cookiejar"},
		"the standard library's own package":          {"golang.org/x/net/publicsuffix", nil, "golang.org/x/net/publicsuffix, excepted as opening no connection, is built from net"},
		"its copy of another module's":                {"golang.org/x/net/publicsuffix", nil, "is built from vendor/golang.org/x/net/http2/hpack"},
		"a way it is not built by":                    {"golang.org/x/net/html", []string{"net/http/cookiejar"}, "golang.org/x/net/html is excepted as built by way of net/http/cookiejar, which it is not built from"},
		"another way than the one named":              {"net/http/cookiejar", []string{"crypto/tls"}, "net/http/cookiejar, excepted as opening no connection, is built from net/http"},
	} {
		if wrong := unexcepted(t, c.offline, c.by); !slices.ContainsFunc(wrong, func(w string) bool { return strings.Contains(w, c.want) }) {
			t.Errorf("%s: %q, want %q among them", name, wrong, c.want)
		}
	}
}

// unexcepted lists what is wrong with excepting offline as opening no
// connection but by way of by: each way it is not built from, and each
// connecting package it is built from that no way is.
func unexcepted(t *testing.T, offline string, by []string) []string {
	t.Helper()
	var wrong []string
	built := builtFrom(t, offline)
	allowed := map[string]bool{}
	for _, way := range by {
		if !slices.Contains(built, way) {
			wrong = append(wrong, offline+" is excepted as built by way of "+way+", which it is not built from")
		}
		for _, dep := range builtFrom(t, way) {
			allowed[dep] = true
		}
	}
	for _, dep := range built {
		if dep != offline && connects(dep) && !allowed[dep] {
			wrong = append(wrong, offline+", excepted as opening no connection, is built from "+dep)
		}
	}
	return wrong
}

// builtFrom lists every package importPath is built from, itself among them,
// as the go command lists them.
func builtFrom(t *testing.T, importPath string) []string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", importPath).Output()
	if err != nil {
		t.Fatalf("listing what %s is built from: %v", importPath, err)
	}
	built := strings.Fields(string(out))
	if !slices.Contains(built, importPath) {
		t.Fatalf("what %s is built from does not name it: %q", importPath, built)
	}
	return built
}

// connects reports whether importPath, or the package it is the standard
// library's copy of, is one that exists to open network connections and is
// not excepted as offline.
func connects(importPath string) bool {
	importPath = strings.TrimPrefix(importPath, vendored)
	if _, offline := offlineImports[importPath]; offline {
		return false
	}
	if importPath == connectingPackage {
		return true
	}
	for _, banned := range connectingImports {
		if importPath == banned || strings.HasPrefix(importPath, banned+"/") {
			return true
		}
	}
	return false
}

// A package connects when it is the standard library's package of network
// connections, a connecting import or one under it, or the standard
// library's copy of one, and not when it only shares the start of a name
// with one, parses addresses, or is excepted as offline.
func TestConnects(t *testing.T) {
	for importPath, want := range map[string]bool{
		"net": true, "net/http": true, "net/http/cookiejar": true, "net/http/internal/http2": true, "crypto/tls": true, "crypto/tls/internal/fips140tls": true,
		"net/rpc": true, "net/smtp": true, "golang.org/x/net/http2": true, "golang.org/x/net": true, "vendor/golang.org/x/net/http2/hpack": true,
		"vendor/golang.org/x/net/dns/dnsmessage": true, fetchPackage: true,
		"net/url": false, "net/netip": false, "net/textproto": false, "network": false, "net/httpx": false, "crypto/tlsx": false, "strings": false, "crypto/sha256": false,
		"golang.org/x/net/html": false, "golang.org/x/net/html/atom": false, "golang.org/x/net/publicsuffix": false, "golang.org/x/network": false,
		"golang.org/x/net/html/charset": true, "golang.org/x/sys/windows": false,
	} {
		if got := connects(importPath); got != want {
			t.Errorf("connects(%q) is %t", importPath, got)
		}
	}
}

// judge fails the test for each way the file at path, named rel within the
// module, could open a connection it is not allowed.
func judge(t *testing.T, path, rel string) {
	t.Helper()
	if slices.Contains(allowedToConnect, rel) || rel == probeFile {
		return
	}
	for _, found := range connections(t, path) {
		if found == "imports "+fetchPackage && (slices.Contains(allowedToFetch, rel) || rel == standInFile) {
			continue
		}
		t.Errorf("%s: %s", rel, found)
	}
	for _, found := range standInMisuse(t, path, rel == standInFile) {
		t.Errorf("%s: %s", rel, found)
	}
}

// standInMisuse lists how the file at path, which is no test file, breaks
// what the stand-in is held to: it imports a package for tests alone, or, when
// it is the stand-in, names something of the package that connects other
// than the types it is allowed.
func standInMisuse(t *testing.T, path string, standIn bool) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	fetch := ""
	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		switch importPath {
		case standInPackage, probePackage:
			found = append(found, "imports "+importPath+", which is for tests alone")
		case fetchPackage:
			fetch = importPath[strings.LastIndex(importPath, "/")+1:]
			if spec.Name != nil {
				fetch = spec.Name.Name
			}
		}
	}
	if !standIn || fetch == "" {
		return found
	}
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == fetch && !slices.Contains(standInNames, sel.Sel.Name) {
			found = append(found, "names "+fetchPackage+"."+sel.Sel.Name+", which the stand-in for the origins may not")
		}
		return true
	})
	return found
}

// connections lists what in the file at path could open a network connection.
func connections(t *testing.T, path string) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}

	found, local := importedConnections(t, file)
	return append(found, namedConnections(file, local)...)
}

// importedConnections lists the file's imports of packages that exist to open
// connections, and returns the name each import is known by in the file.
func importedConnections(t *testing.T, file *ast.File) ([]string, map[string]string) {
	t.Helper()
	var found []string
	local := make(map[string]string)
	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range connectingImports {
			if _, offline := offlineImports[importPath]; offline {
				continue
			}
			if importPath == banned || strings.HasPrefix(importPath, banned+"/") {
				found = append(found, "imports "+importPath)
			}
		}
		name := importPath[strings.LastIndex(importPath, "/")+1:]
		if spec.Name != nil {
			name = spec.Name.Name
		}
		local[name] = importPath
	}
	return found, local
}

// namedConnections lists where the file names what connects, through the
// imports local names. A port lookup reads the services database, which Go's
// resolver says "is not a DNS operation", so a resolver used for that alone
// is passed; the outer selector is visited before the resolver inside it.
func namedConnections(file *ast.File, local map[string]string) []string {
	var found []string
	portLookups := make(map[*ast.SelectorExpr]bool)
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if inner, ok := sel.X.(*ast.SelectorExpr); ok && sel.Sel.Name == portLookup {
			portLookups[inner] = true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || portLookups[sel] {
			return true
		}
		if importPath, imported := local[pkg.Name]; imported && slices.Contains(connectingNames[importPath], sel.Sel.Name) {
			found = append(found, "names "+importPath+"."+sel.Sel.Name)
		}
		return true
	})
	return found
}

// portLookup is the one resolver method that asks nothing of the network.
const portLookup = "LookupPort"
