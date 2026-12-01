package main

import (
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
)

var windowsAppsRoot = func() string {
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return ""
	}
	return normalizePath(filepath.Join(programFiles, "WindowsApps")) + `\`
}()

// Keep a restrictive rule across an MSIX version update in the protected
// package store. Publisher, architecture, resource ID and inner path stay exact.
func packageRuleKey(path string) string {
	if windowsAppsRoot == "" {
		return ""
	}
	relative, ok := strings.CutPrefix(path, windowsAppsRoot)
	if !ok {
		return ""
	}
	folder, inner, ok := strings.Cut(relative, `\`)
	fields := strings.Split(folder, "_")
	if !ok || inner == "" || len(fields) != 5 || fields[0] == "" || fields[2] == "" || fields[4] == "" {
		return ""
	}
	version := strings.Split(fields[1], ".")
	if len(version) != 4 {
		return ""
	}
	for _, part := range version {
		if _, err := strconv.ParseUint(part, 10, 16); err != nil {
			return ""
		}
	}
	fields[1] = "*"
	return windowsAppsRoot + strings.Join(fields, "_") + `\` + inner
}
