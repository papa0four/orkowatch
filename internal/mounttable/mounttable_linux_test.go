// internal/mounttable/mounttable_linux_test.go

package mounttable

import "testing"

func TestParse(t *testing.T) {
	for line, want := range map[string]Entry{
		`605 85 7:1 /sub\040dir /mnt/my\040disk rw,relatime shared:1 master:2 - ext4 /dev/loop0 rw,errors=remount-ro`: {
			ID: 605, Parent: 85, Device: 7<<deviceBits | 1, Root: "/sub dir", Point: "/mnt/my disk", Type: "ext4", Source: "/dev/loop0", Options: "rw,errors=remount-ro",
		},
		// No optional field at all, and a source the kernel wrote an escaped
		// backslash into.
		`134 85 0:69 / /mnt/c rw,noatime - 9p C:\134 rw`: {
			ID: 134, Parent: 85, Device: 69, Root: "/", Point: "/mnt/c", Type: "9p", Source: `C:\`, Options: "rw",
		},
		// White space the kernel leaves as it is belongs to the path.
		"611 85 0:88 / /mnt/a\rb\u00a0c\vd rw - tmpfs none rw": {
			ID: 611, Parent: 85, Device: 88, Root: "/", Point: "/mnt/a\rb\u00a0c\vd", Type: "tmpfs", Source: "none", Options: "rw",
		},
		// A path in an option stays as it was written.
		`61 30 0:50 / /m rw - overlay overlay rw,lowerdir=/a\040b`: {
			ID: 61, Parent: 30, Device: 50, Root: "/", Point: "/m", Type: "overlay", Source: "overlay", Options: `rw,lowerdir=/a\040b`,
		},
	} {
		if got, err := Parse(line + "\n"); err != nil || len(got) != 1 || got[0] != want {
			t.Errorf("read %+v, %v; want %+v", got, err, want)
		}
	}
}

func TestParseRefusesALineThatIsNoMount(t *testing.T) {
	const mount = "36 35 98:0 / / rw - ext4 /dev/root rw\n"
	for _, line := range []string{
		"not a mount",
		`134 85 0:69 / /mnt/c rw,noatime`,
		`134 85 0:69 / /mnt/c rw,noatime -`,
		`x 85 0:69 / /mnt/c rw - 9p none rw`,
		`134 y 0:69 / /mnt/c rw - 9p none rw`,
		`134 85 069 / /mnt/c rw - 9p none rw`,
		`134 85 a:b / /mnt/c rw - 9p none rw`,
	} {
		if got, err := Parse(mount + line + "\n"); err == nil {
			t.Errorf("%q was read: %+v", line, got)
		}
	}
}

func TestUnescape(t *testing.T) {
	for field, want := range map[string]string{
		`/plain`:        "/plain",
		`/a\040b`:       "/a b",
		`/tab\011here`:  "/tab\there",
		`/back\134`:     `/back\`,
		`/trailing\`:    `/trailing\`,
		`/short\04`:     `/short\04`,
		`/not\9octal`:   `/not\9octal`,
		`/two\040\040x`: "/two  x",
	} {
		if got := Unescape(field); got != want {
			t.Errorf("Unescape(%q) = %q, want %q", field, got, want)
		}
	}
}
