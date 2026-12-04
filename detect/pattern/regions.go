package pattern

// Regions appends to dst the byte ranges of text that hold a digit, grown to
// whole tokens and joined across single separators, and returns dst.
//
// A token is a run of letters, digits and "+()". Tokens separated by one of
// " -./" belong to the same region when each holds a digit or is a short
// upper-case code (a country prefix like "DE", a letter like "A"), so
// "DE89 3704 0044 0532 0130 00", "JG 10 37 59 A" and "(021) 5550-1234" each
// form one region while the words around them do not.
//
// Detectors for numeric shapes (card numbers, IDs, IBANs) run their regexes
// on these regions only, which is most of what keeps a scan of ordinary prose
// fast.
func Regions(dst [][2]int, text []byte) [][2]int {
	n := len(text)
	i := 0
	for i < n {
		// Find the next token.
		for i < n && !isTokenByte(text[i]) {
			i++
		}
		if i >= n {
			break
		}
		ts := i
		for i < n && isTokenByte(text[i]) {
			i++
		}
		if !qualifies(text[ts:i]) {
			continue
		}
		rs, re := ts, i
		// Join following tokens across single separators.
		for re < n && isSep(text[re]) && re+1 < n && isTokenByte(text[re+1]) {
			j := re + 1
			k := j
			for k < n && isTokenByte(text[k]) {
				k++
			}
			if !qualifies(text[j:k]) {
				break
			}
			re = k
		}
		// Keep a leading short code before the first digit token, like the
		// "JG" of a National Insurance number, when it was skipped above
		// because no digit token preceded it.
		if rs >= 2 && isSep(text[rs-1]) {
			j := rs - 1
			k := j
			for k > 0 && isTokenByte(text[k-1]) {
				k--
			}
			if k < j && shortCode(text[k:j]) {
				rs = k
			}
		}
		if hasDigit(text[rs:re]) {
			if m := len(dst); m > 0 && dst[m-1][1] >= rs {
				dst[m-1][1] = re
			} else {
				dst = append(dst, [2]int{rs, re})
			}
		}
		i = re
	}
	return dst
}

func isTokenByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '+' || c == '(' || c == ')'
}

func isSep(c byte) bool { return c == ' ' || c == '-' || c == '.' || c == '/' }

func qualifies(tok []byte) bool { return hasDigit(tok) || shortCode(tok) }

func shortCode(tok []byte) bool {
	if len(tok) == 0 || len(tok) > 4 {
		return false
	}
	for _, c := range tok {
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	return true
}

func hasDigit(b []byte) bool {
	for _, c := range b {
		if c >= '0' && c <= '9' {
			return true
		}
	}
	return false
}
