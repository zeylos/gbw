// Package wordlist holds the EFF long word list for passphrases.
//
// The list has 7776 words. It comes from src/wordlist.rs of rbw 1.15.0
// (https://github.com/doy/rbw, commit 77464d4), in the same order. rbw copies
// the list "eff_large_wordlist.txt" of the Electronic Frontier Foundation
// (https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases).
// Licence of the list: Creative Commons Attribution 3.0 United States
// (CC BY 3.0 US), https://creativecommons.org/licenses/by/3.0/us/. See the
// LICENSE file of the repository.
package wordlist

import (
	_ "embed"
	"strings"
)

//go:embed eff_large_wordlist.txt
var effLongText string

// EFFLong is the EFF long word list. The caller must not change it.
var EFFLong = strings.Split(strings.TrimSuffix(effLongText, "\n"), "\n")
