// Copyright (C) 2026, DrDonk. SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// openBrowser opens url in the default browser.
func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	return cmd.Start()
}

// defaultVMFolder is where VMware keeps new VMs, used as the picker's start
// folder when it exists.
func defaultVMFolder() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	var dir string
	switch runtime.GOOS {
	case "darwin":
		dir = filepath.Join(home, "Virtual Machines.localized")
	case "windows":
		dir = filepath.Join(home, "Documents", "Virtual Machines")
	default:
		dir = filepath.Join(home, "vmware")
	}
	if info, err := os.Stat(dir); err == nil && info.IsDir() {
		return dir
	}
	return home
}

// pickStart works out where the dialog opens: the folder of the last .vmx
// (and that file, if it still exists), else VMware's default VM folder.
func pickStart(last string) (dir, file string) {
	if last != "" {
		d := filepath.Dir(last)
		if info, err := os.Stat(d); err == nil && info.IsDir() {
			if info, err := os.Stat(last); err == nil && info.Mode().IsRegular() {
				return d, last
			}
			return d, ""
		}
	}
	return defaultVMFolder(), ""
}

// zenityStart is the --filename value. zenity 4 (GTK 4) opens the parent of
// a folder given as "dir/" and leaves the type filter at "(None)", but given
// a file path it opens that file's folder, selects the file if it exists and
// selects the first filter. So it always gets a file path; a name that doesn't
// exist just selects nothing.
func zenityStart(dir, file string) string {
	if file != "" {
		return file
	}
	return filepath.Join(dir, ".oc4vm-start")
}

// pickVMX shows the system's file dialog and returns the chosen path, or ""
// if the user cancelled. last is the previously opened .vmx ("" if none).
// Go has no portable file dialog without cgo, so this asks a tool every
// desktop already has: AppleScript on macOS, PowerShell on Windows, zenity or
// kdialog on Linux.
func pickVMX(last string) (string, error) {
	start, startFile := pickStart(last)
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		script := []string{
			"-e", "activate",
			"-e", fmt.Sprintf(`set f to choose file with prompt "Choose a VMware .vmx file" of type {"vmx", "com.vmware.vm-config"} default location (POSIX file %q)`, start),
			"-e", "POSIX path of f",
		}
		cmd = exec.Command("osascript", script...)
	case "windows":
		ps := `Add-Type -AssemblyName System.Windows.Forms
$owner = New-Object System.Windows.Forms.Form -Property @{TopMost = $true}
$d = New-Object System.Windows.Forms.OpenFileDialog
$d.Title = 'Choose a VMware .vmx file'
$d.Filter = 'VMware VM configuration (*.vmx)|*.vmx|All files (*.*)|*.*'
$d.FilterIndex = 1
$d.InitialDirectory = $env:OC4VM_START
$d.FileName = $env:OC4VM_FILE
if ($d.ShowDialog($owner) -eq 'OK') { [Console]::OutputEncoding = [Text.Encoding]::UTF8; $d.FileName }`
		cmd = exec.Command("powershell", "-NoProfile", "-STA", "-NonInteractive", "-Command", ps)
		name := ""
		if startFile != "" {
			name = filepath.Base(startFile)
		}
		cmd.Env = append(os.Environ(), "OC4VM_START="+start, "OC4VM_FILE="+name)
	default:
		if _, err := exec.LookPath("zenity"); err == nil {
			cmd = exec.Command("zenity", "--file-selection", "--title=Choose a VMware .vmx file",
				"--filename="+zenityStart(start, startFile), "--file-filter=VMware VM configuration | *.vmx", "--file-filter=All files | *")
		} else if _, err := exec.LookPath("kdialog"); err == nil {
			from := start
			if startFile != "" {
				from = startFile
			}
			// first filter is the default; one per line, "pattern|label"
			cmd = exec.Command("kdialog", "--title", "Choose a VMware .vmx file", "--getopenfilename", from,
				"*.vmx|VMware VM configuration\n*|All files")
		} else {
			return "", errors.New("no file dialog available: install zenity or kdialog, or pass the .vmx path on the command line")
		}
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	path := strings.TrimRight(stdout.String(), "\r\n")

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		// All three tools exit 1 on Cancel (AppleScript error -128).
		if exitErr.ExitCode() == 1 && (runtime.GOOS != "darwin" || strings.Contains(stderr.String(), "-128")) {
			return "", nil
		}
		return "", fmt.Errorf("file dialog failed: %v %s", err, strings.TrimSpace(stderr.String()))
	}
	if err != nil {
		return "", fmt.Errorf("file dialog failed: %v", err)
	}
	return path, nil
}
