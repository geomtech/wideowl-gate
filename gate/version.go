package gate

import (
	"strconv"
	"strings"
	"unicode"
)

// CompareVersions orders two version strings the way most package ecosystems do: a leading "v" is
// ignored, numeric segments compare as numbers, and a pre-release ("1.0.0-rc.1", "1.0.0rc1",
// "1.0.0.beta") sorts before the release it precedes. Build metadata after "+" is ignored. It is a
// pragmatic order for choosing a fixed version, not a full implementation of any one ecosystem's
// rules; when two versions cannot be told apart it returns 0.
func CompareVersions(a, b string) int {
	ta, tb := versionTokens(a), versionTokens(b)
	// The release part is the leading run of numbers, compared with zero padding (1.0 == 1.0.0).
	ra, rb := releaseLen(ta), releaseLen(tb)
	for i := 0; i < ra || i < rb; i++ {
		var x, y int64
		if i < ra {
			x = ta[i].num
		}
		if i < rb {
			y = tb[i].num
		}
		if x != y {
			return sign64(x - y)
		}
	}
	// Then the qualifiers: nothing beats a pre-release word, a post-release word beats nothing.
	qa, qb := ta[ra:], tb[rb:]
	for i := 0; i < len(qa) || i < len(qb); i++ {
		x, y := vtoken{end: true}, vtoken{end: true}
		if i < len(qa) {
			x = qa[i]
		}
		if i < len(qb) {
			y = qb[i]
		}
		if c := x.compare(y); c != 0 {
			return c
		}
	}
	return 0
}

func releaseLen(ts []vtoken) int {
	n := 0
	for n < len(ts) && ts[n].isNum {
		n++
	}
	return n
}

// vtoken is one segment: a number, a word, or the end of the version.
type vtoken struct {
	num   int64
	word  string
	isNum bool
	end   bool
}

// rank orders the kinds: a pre-release word < end of version < a post-release word ("post",
// "sp", "final", "ga" count as release) < a number.
func (t vtoken) rank() int {
	switch {
	case t.isNum:
		return 3
	case t.end:
		return 1
	case t.word == "post" || t.word == "rev" || t.word == "r" || t.word == "p" || t.word == "pl" || t.word == "sp" || t.word == "patch":
		return 2
	case t.word == "final" || t.word == "ga" || t.word == "release":
		return 1
	}
	return 0 // alpha, beta, rc, dev, snapshot, ...
}

func (t vtoken) compare(o vtoken) int {
	if r1, r2 := t.rank(), o.rank(); r1 != r2 {
		return sign(r1 - r2)
	}
	switch {
	case t.isNum:
		return sign64(t.num - o.num)
	case t.end, t.rank() == 1:
		return 0
	}
	if wa, wb := preRank(t.word), preRank(o.word); wa != wb {
		return sign(wa - wb)
	}
	return strings.Compare(t.word, o.word)
}

// preRank orders common pre-release words.
func preRank(w string) int {
	switch w {
	case "dev", "snapshot":
		return 0
	case "a", "alpha":
		return 1
	case "b", "beta":
		return 2
	case "c", "rc", "cr", "pre", "preview":
		return 3
	}
	return 4
}

func versionTokens(v string) []vtoken {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	// Epochs ("1:2.0") are rare outside OS packages; drop them rather than misorder.
	if i := strings.IndexByte(v, ':'); i >= 0 {
		v = v[i+1:]
	}
	var out []vtoken
	i := 0
	for i < len(v) {
		r := rune(v[i])
		switch {
		case unicode.IsDigit(r):
			j := i
			for j < len(v) && unicode.IsDigit(rune(v[j])) {
				j++
			}
			digits := strings.TrimLeft(v[i:j], "0")
			if digits == "" {
				digits = "0"
			}
			n, err := strconv.ParseInt(digits, 10, 64)
			if err != nil {
				n = 1<<63 - 1 // longer than int64: a date-like or hash-like segment, sorts last
			}
			out = append(out, vtoken{num: n, isNum: true})
			i = j
		case unicode.IsLetter(r):
			j := i
			for j < len(v) && unicode.IsLetter(rune(v[j])) {
				j++
			}
			out = append(out, vtoken{word: v[i:j]})
			i = j
		default:
			i++
		}
	}
	return out
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func sign64(n int64) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// MinimumFixedVersion returns the lowest of the advisory's fixed versions that is newer than the
// installed one, or "" when none is. Advisories list one fixed version per affected range, so a
// component on the 2.x line gets the 2.x fix, not the 3.x one.
func MinimumFixedVersion(current string, fixed []string) string {
	best := ""
	for _, f := range fixed {
		f = strings.TrimSpace(f)
		if f == "" || (current != "" && CompareVersions(f, current) <= 0) {
			continue
		}
		if best == "" || CompareVersions(f, best) < 0 {
			best = f
		}
	}
	return best
}
