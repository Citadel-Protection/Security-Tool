package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"
)

const (
	appName    = "Citadel Protection"
	appVersion = "2.5.0"
)

func main() {
	preview := flag.String("preview", "", "write an HTML animation preview to this path and exit")
	diagnose := flag.Bool("diagnose", false, "collect one live telemetry snapshot, print a report, and exit")
	netdiag := flag.Bool("netdiag", false, "scan the local LAN and Wi-Fi read-only, print a report, and exit")
	guardDaemon := flag.Bool("guard-daemon", false, "internal: run the persistent background protection guard")
	guardPaused := flag.Bool("guard-paused", false, "internal: start the persistent guard paused")
	guardStop := flag.Bool("guard-stop", false, "stop the persistent background guard and exit")
	avScan := flag.String("av-scan", "", "scan quick, full, or a path with Citadel Antivirus and exit")
	avStatus := flag.Bool("av-status", false, "print Citadel Antivirus status and exit")
	avUpdate := flag.String("av-update", "", "install a signature JSON file and exit")
	avQuarantine := flag.String("av-quarantine", "", "quarantine one file, then exit")
	avListQuarantine := flag.Bool("av-list-quarantine", false, "list quarantined files and exit")
	avRestore := flag.String("av-restore", "", "restore a quarantined file by id")
	avDelete := flag.String("av-delete", "", "delete a quarantined entry by id")
	version := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	provided := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { provided[f.Name] = true })
	for _, name := range []string{"av-scan", "av-update", "av-quarantine", "av-restore", "av-delete"} {
		if provided[name] && strings.TrimSpace(flag.Lookup(name).Value.String()) == "" {
			fmt.Fprintf(os.Stderr, "--%s requires a non-empty value\n", name)
			os.Exit(2)
		}
	}
	avActions := 0
	for _, name := range []string{"av-status", "av-scan", "av-update", "av-quarantine", "av-list-quarantine", "av-restore", "av-delete"} {
		if provided[name] {
			avActions++
		}
	}
	if avActions > 1 {
		fmt.Fprintln(os.Stderr, "choose exactly one antivirus action")
		os.Exit(2)
	}

	if *version {
		fmt.Printf("%s %s\n", appName, appVersion)
		return
	}
	if *guardStop {
		if stopGuardDaemon() {
			fmt.Println("Background guard stopped.")
		} else {
			fmt.Println("No background guard is running.")
		}
		return
	}
	if *guardDaemon {
		if err := runGuardDaemon(*guardPaused); err != nil {
			fmt.Fprintln(os.Stderr, "guard daemon failed:", err)
			os.Exit(1)
		}
		return
	}
	if *avStatus {
		if err := runAVStatus(); err != nil {
			fmt.Fprintln(os.Stderr, "antivirus status failed:", err)
			os.Exit(1)
		}
		return
	}
	if *avScan != "" {
		if err := runAVScan(*avScan); err != nil {
			fmt.Fprintln(os.Stderr, "antivirus scan failed:", err)
			os.Exit(1)
		}
		return
	}
	if *avUpdate != "" {
		if err := runAVUpdate(*avUpdate); err != nil {
			fmt.Fprintln(os.Stderr, "antivirus update failed:", err)
			os.Exit(1)
		}
		return
	}
	if *avQuarantine != "" {
		if err := runAVQuarantine(*avQuarantine); err != nil {
			fmt.Fprintln(os.Stderr, "antivirus quarantine failed:", err)
			os.Exit(1)
		}
		return
	}
	if *avListQuarantine {
		if err := runAVListQuarantine(); err != nil {
			fmt.Fprintln(os.Stderr, "antivirus quarantine list failed:", err)
			os.Exit(1)
		}
		return
	}
	if *avRestore != "" {
		if err := runAVRestore(*avRestore); err != nil {
			fmt.Fprintln(os.Stderr, "antivirus restore failed:", err)
			os.Exit(1)
		}
		return
	}
	if *avDelete != "" {
		if err := runAVDelete(*avDelete); err != nil {
			fmt.Fprintln(os.Stderr, "antivirus delete failed:", err)
			os.Exit(1)
		}
		return
	}
	if *preview != "" {
		if err := writePreview(*preview); err != nil {
			fmt.Fprintln(os.Stderr, "preview failed:", err)
			os.Exit(1)
		}
		fmt.Println("preview written to", *preview)
		return
	}
	if *diagnose {
		if err := runDiagnose(); err != nil {
			fmt.Fprintln(os.Stderr, "diagnose failed:", err)
			os.Exit(1)
		}
		return
	}
	if *netdiag {
		if err := runNetDiag(); err != nil {
			fmt.Fprintln(os.Stderr, "netdiag failed:", err)
			os.Exit(1)
		}
		return
	}

	if runtime.GOOS != "windows" {
		fmt.Fprintln(os.Stderr, appName+" requires Windows 10 or newer.")
		os.Exit(1)
	}

	app := NewApp()
	if err := app.Run(); err != nil {
		fmt.Fprintln(os.Stderr, appName+" could not start the animated console:")
		fmt.Fprintln(os.Stderr, err)
		fmt.Fprintln(os.Stderr, "Try Windows Terminal or a console window at least 80x26 cells in size.")
		os.Exit(1)
	}
	fmt.Println()
	fmt.Println("  Citadel Protection closed. Systems watched. Stay safe.")
}
