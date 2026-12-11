package agent

import (
	"fmt"
	"strings"
	"unicode"
)

const (
	maxDescEntries = 3
	maxNameRunes   = 80
	maxCmdRunes    = 120
)

// blankLook lists the code points that print as blank or nothing but that unicode.IsGraphic accepts.
func blankLook(r rune) bool {
	switch {
	case r == 0x034f, r == 0x115f, r == 0x1160, r == 0x17b4, r == 0x17b5, r == 0x3164, r == 0xffa0, r == 0x2800:
	case r >= 0x180b && r <= 0x180f, r >= 0xfe00 && r <= 0xfe0f, r >= 0xe0000 && r <= 0xe0fff:
	case r == 0x00ad, r == 0x061c, r >= 0x200b && r <= 0x200f, r >= 0x2028 && r <= 0x202f, r >= 0x2060 && r <= 0x206f, r == 0xfeff:
	default:
		return false
	}
	return true
}

// cleanField makes a value safe for a dialogue text: one line of visible characters, one ASCII space for each run
// of blank, invisible or unassigned characters, and a rune limit.
func cleanField(s string, limit int) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || !unicode.IsGraphic(r) || blankLook(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > limit {
		s = string(r[:limit-3]) + "..."
	}
	return s
}

// requesterText describes the peer process of a connection from the pid and the command line that the server read
// at accept time. It is empty when the pid is unknown.
func requesterText(pid int, cmdline string) string {
	if pid <= 0 {
		return ""
	}
	if cmd := cleanField(cmdline, maxCmdRunes); cmd != "" {
		return fmt.Sprintf("%s (pid %d)", cmd, pid)
	}
	return fmt.Sprintf("pid %d", pid)
}
