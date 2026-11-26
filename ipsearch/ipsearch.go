package ipsearch

import (
	"errors"
	"math/big"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Using sorted intervals + binary search.
//
// Intervals are stored in a canonical 16-byte form: IPv4 addresses are mapped
// to their IPv4-mapped IPv6 representation (::ffff:a.b.c.d), so a single
// totally-ordered address space covers both IPv4 and IPv6. A lookup therefore
// works for either family with one binary search over a flat array.

type interval struct {
	lo, hi netip.Addr
}

type IPSearch struct {
	pending    []interval
	ranges     []interval
	iptotal    int
	built      bool
	threadSafe bool
	mutex      *sync.RWMutex
}

func NewIPTree(threadSafe bool) *IPSearch {
	ret := &IPSearch{}
	ret.threadSafe = threadSafe
	if threadSafe {
		ret.mutex = &sync.RWMutex{}
	}
	return ret
}

// canonical normalises an address to its 16-byte form so IPv4 and IPv6 share
// one ordered space. IPv4 becomes its IPv4-mapped IPv6 equivalent.
func canonical(a netip.Addr) netip.Addr {
	a = a.WithZone("")
	if a.Is4() {
		return netip.AddrFrom16(a.As16())
	}
	return a
}

// addTo returns a + delta, operating on the 16-byte big-endian form.
func addTo(a netip.Addr, delta *big.Int) netip.Addr {
	a16 := a.As16()
	b := new(big.Int).SetBytes(a16[:])
	b.Add(b, delta)
	buf := b.Bytes()
	if len(buf) > 16 {
		buf = buf[len(buf)-16:]
	}
	var b16 [16]byte
	copy(b16[16-len(buf):], buf)
	return netip.AddrFrom16(b16)
}

// next returns the smallest address strictly greater than a.
func next(a netip.Addr) netip.Addr {
	return addTo(a, big.NewInt(1))
}

// parseCIDR returns the inclusive [lo, hi] range covered by a CIDR (or a bare
// IP, treated as /32 for IPv4 and /128 for IPv6). Returned addresses are in
// canonical 16-byte form.
func parseCIDR(rangip string) (netip.Addr, netip.Addr, error) {
	rangip = strings.TrimSpace(rangip)
	p, err := netip.ParsePrefix(rangip)
	if err != nil {
		a, aerr := netip.ParseAddr(rangip)
		if aerr != nil {
			return netip.Addr{}, netip.Addr{}, errors.New("invalid IP or CIDR: " + rangip)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	p = p.Masked()
	a := p.Addr()

	hostBits := 0
	if a.Is4() {
		hostBits = 32 - p.Bits()
	} else {
		hostBits = 128 - p.Bits()
	}

	lo := canonical(a)
	hi := lo
	if hostBits > 0 {
		delta := new(big.Int).Lsh(big.NewInt(1), uint(hostBits))
		delta.Sub(delta, big.NewInt(1))
		hi = addTo(lo, delta)
	}
	return lo, hi, nil
}

// parseIP normalises a client IP string to its canonical 16-byte form.
func parseIP(ip string) (netip.Addr, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Addr{}, err
	}
	return canonical(a), nil
}

// merged reports whether r overlaps, or is adjacent to, last.
func merged(last, r interval) bool {
	if r.lo.Compare(last.hi) <= 0 {
		return true
	}
	nxt := next(last.hi)
	return nxt.Compare(last.hi) > 0 && r.lo.Compare(nxt) <= 0
}

func (ipt *IPSearch) build() {
	sort.Slice(ipt.pending, func(i, j int) bool {
		return ipt.pending[i].lo.Compare(ipt.pending[j].lo) < 0
	})
	ipt.ranges = ipt.ranges[:0]
	for _, r := range ipt.pending {
		if len(ipt.ranges) > 0 {
			last := &ipt.ranges[len(ipt.ranges)-1]
			if merged(*last, r) {
				if r.hi.Compare(last.hi) > 0 {
					last.hi = r.hi
				}
				continue
			}
		}
		ipt.ranges = append(ipt.ranges, r)
	}
	ipt.built = true
}

func (ipt *IPSearch) ingest(rangip string) error {
	lo, hi, err := parseCIDR(rangip)
	if err != nil {
		return err
	}
	ipt.pending = append(ipt.pending, interval{lo, hi})
	ipt.iptotal++
	ipt.built = false
	return nil
}

func (ipt *IPSearch) AddIPRange(rangip string) error {
	if ipt.threadSafe {
		ipt.mutex.Lock()
		defer ipt.mutex.Unlock()
	}
	return ipt.ingest(rangip)
}

func (ipt *IPSearch) CheckIP(ip string) (bool, error) {
	if ipt.threadSafe {
		ipt.mutex.RLock()
		if !ipt.built {
			ipt.mutex.RUnlock()
			ipt.mutex.Lock()
			if !ipt.built {
				ipt.build()
			}
			ipt.mutex.Unlock()
			ipt.mutex.RLock()
		}
		defer ipt.mutex.RUnlock()
	} else if !ipt.built {
		ipt.build()
	}

	ipVal, err := parseIP(ip)
	if err != nil {
		return false, err
	}

	i := sort.Search(len(ipt.ranges), func(i int) bool {
		return ipt.ranges[i].hi.Compare(ipVal) >= 0
	})
	if i < len(ipt.ranges) && ipt.ranges[i].lo.Compare(ipVal) <= 0 {
		return true, nil
	}
	return false, nil
}

// NodesNumber returns the number of merged intervals.
func (ipt *IPSearch) NodesNumber() int {
	if ipt.threadSafe {
		ipt.mutex.RLock()
		defer ipt.mutex.RUnlock()
	}
	if !ipt.built {
		return len(ipt.pending)
	}
	return len(ipt.ranges)
}

func (ipt *IPSearch) IPRangesIngested() int {
	if ipt.threadSafe {
		ipt.mutex.RLock()
		defer ipt.mutex.RUnlock()
	}
	return ipt.iptotal
}

var v4cidrRegex = regexp.MustCompile(`\b(\d{1,3}(\.\d{1,3}){3}/\d{1,2})\b`)
var v4ipRegex = regexp.MustCompile(`\b(\d{1,3}(\.\d{1,3}){3})\b`)
var v6cidrRegex = regexp.MustCompile(`[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){2,}/\d{1,3}`)
var v6ipRegex = regexp.MustCompile(`[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){2,}`)

func line2IPRange(line string) string {
	if m := v4cidrRegex.FindString(line); m != "" {
		return m
	}
	if m := v6cidrRegex.FindString(line); m != "" {
		return m
	}
	if m := v4ipRegex.FindString(line); m != "" {
		return m + "/32"
	}
	if m := v6ipRegex.FindString(line); m != "" {
		return m + "/128"
	}
	return ""
}

func NewFromFile(path string, threadSafe bool) (*IPSearch, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	ipt := NewIPTree(threadSafe)
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cidr := line2IPRange(line)
		if cidr != "" {
			_ = ipt.ingest(cidr)
		}
	}
	ipt.build()

	return ipt, nil
}
