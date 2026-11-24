package config

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// mountedWithin reports whether the mount table in file, in the format of
// /proc/self/mountinfo, has a mount at dir or within it, other than one in
// a home's .ssh directory, where login keys are mounted. A file that does
// not exist lists no mounts.
func mountedWithin(file, dir string) (bool, error) {
	f, err := os.Open(file)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("config: %w", err)
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	for line := 1; lines.Scan(); line++ {
		// The mount point is the fifth field.
		fields := strings.Fields(lines.Text())
		if len(fields) < 5 {
			return false, fmt.Errorf("config: %s:%d: not a line of a mount table", file, line)
		}
		rel, err := filepath.Rel(dir, unescapeMountPath(fields[4]))
		if err != nil || !filepath.IsLocal(rel) {
			continue
		}
		if parts := strings.Split(rel, string(filepath.Separator)); len(parts) > 1 && parts[1] == ".ssh" {
			continue
		}
		return true, nil
	}
	if err := lines.Err(); err != nil {
		return false, fmt.Errorf("config: %w", err)
	}
	return false, nil
}

// unescapeMountPath undoes the escaping of a path in a mount table, which
// writes a space, tab, newline or backslash as a backslash and three octal
// digits.
func unescapeMountPath(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
