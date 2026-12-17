package ipsearch

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckIPv4(t *testing.T) {
	ipt := NewIPTree(false)
	if err := ipt.ingest("10.0.0.0/8"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.ingest("192.168.1.42"); err != nil { // bare IPv4 -> /32
		t.Fatal(err)
	}
	ipt.build()

	for _, ip := range []string{"10.1.2.3", "192.168.1.42"} {
		if in, err := ipt.CheckIP(ip); err != nil || !in {
			t.Errorf("expected %s to be in list (in=%v err=%v)", ip, in, err)
		}
	}
	for _, ip := range []string{"11.1.2.3", "192.168.1.43", "172.16.0.1"} {
		if in, _ := ipt.CheckIP(ip); in {
			t.Errorf("expected %s NOT to be in list", ip)
		}
	}
}

func TestCheckIPv6(t *testing.T) {
	ipt := NewIPTree(false)
	if err := ipt.ingest("2001:db8::/32"); err != nil {
		t.Fatal(err)
	}
	if err := ipt.ingest("::1"); err != nil { // bare IPv6 -> /128
		t.Fatal(err)
	}
	ipt.build()

	for _, ip := range []string{"2001:db8::1", "2001:db8:ffff::1", "::1"} {
		if in, err := ipt.CheckIP(ip); err != nil || !in {
			t.Errorf("expected %s to be in list (in=%v err=%v)", ip, in, err)
		}
	}
	for _, ip := range []string{"2001:db9::1", "::2", "::ffff:1.2.3.4"} {
		if in, _ := ipt.CheckIP(ip); in {
			t.Errorf("expected %s NOT to be in list", ip)
		}
	}
}

func TestMixedList(t *testing.T) {
	ipt := NewIPTree(false)
	for _, r := range []string{"10.0.0.0/8", "2001:db8::/32"} {
		if err := ipt.ingest(r); err != nil {
			t.Fatal(err)
		}
	}
	ipt.build()

	if in, _ := ipt.CheckIP("10.2.3.4"); !in {
		t.Error("IPv4 in mixed list should match")
	}
	if in, _ := ipt.CheckIP("2001:db8::1234"); !in {
		t.Error("IPv6 in mixed list should match")
	}
	if in, _ := ipt.CheckIP("2001:db9::1"); in {
		t.Error("IPv6 outside range should not match")
	}
	if in, _ := ipt.CheckIP("192.168.0.1"); in {
		t.Error("IPv4 outside range should not match")
	}
}

func TestIPv4MappedIPv6(t *testing.T) {
	// ::ffff:1.2.3.4 must normalise to 1.2.3.4 and match the IPv4 range.
	ipt := NewIPTree(false)
	if err := ipt.ingest("1.2.3.0/24"); err != nil {
		t.Fatal(err)
	}
	ipt.build()

	if in, _ := ipt.CheckIP("::ffff:1.2.3.4"); !in {
		t.Error("IPv4-mapped IPv6 should match the equivalent IPv4 range")
	}
	if in, _ := ipt.CheckIP("1.2.3.4"); !in {
		t.Error("plain IPv4 should match")
	}
}

func TestAdjacentMerge(t *testing.T) {
	ipt := NewIPTree(false)
	for _, r := range []string{"10.0.0.0/24", "10.0.1.0/24"} {
		if err := ipt.ingest(r); err != nil {
			t.Fatal(err)
		}
	}
	ipt.build()
	if n := ipt.NodesNumber(); n != 1 {
		t.Errorf("expected adjacent ranges to merge into 1 node, got %d", n)
	}
}

func TestNewFromFileMixed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "list.txt")
	content := "# mixed list\n" +
		"10.0.0.0/8\n" +
		"2001:db8::/32\n" +
		"1.2.3.4\n" +
		"::1 ; loopback\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	ipt, err := NewFromFile(path, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"10.1.2.3", "2001:db8::5", "1.2.3.4", "::1"} {
		if in, err := ipt.CheckIP(ip); err != nil || !in {
			t.Errorf("expected %s to be in list (in=%v err=%v)", ip, in, err)
		}
	}
	for _, ip := range []string{"11.0.0.1", "2001:db9::5", "::2"} {
		if in, _ := ipt.CheckIP(ip); in {
			t.Errorf("expected %s NOT to be in list", ip)
		}
	}
}
