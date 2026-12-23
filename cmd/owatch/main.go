// cmd/owatch/main.go

// Command owatch is a cross-platform host security auditing CLI. It gathers
// the OS fingerprint, the installed software, and the sockets of a host,
// matches the system and its software against the vulnerability datasets it
// holds, runs configuration audit checks, and reports what it finds in a
// results browser, or as text, JSON, or YAML.
package main

import (
	cmd "github.com/papa0four/orkowatch/cmd/commands"
)

func main() {
	cmd.Execute()
}
