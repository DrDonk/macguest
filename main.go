// Copyright (C) 2026, DrDonk. SPDX-License-Identifier: BSD-3-Clause

// macguest serves the OC4VM VMX editor page on this computer and does the
// file reading and writing for it, so it can save .vmx files in place from any
// browser.
//
//	macguest [flags] [file.vmx]
package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"time"
)

//go:embed web/macguest.html
var pageHTML []byte

var version = "dev"

func main() {
	port := flag.Int("port", 0, "port to listen on (0 = any free port)")
	noBrowser := flag.Bool("no-browser", false, "don't open a browser, just print the address")
	idle := flag.Duration("idle", 3*time.Minute, "quit after the page has been closed this long (0 = never)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: %s [flags] [file.vmx]\n\nOpens the OC4VM VMX editor in your browser and saves .vmx files in place.\n\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	if *showVersion {
		fmt.Println("macguest", version)
		return
	}
	if flag.NArg() > 1 {
		flag.Usage()
		os.Exit(2)
	}
	initial := flag.Arg(0)
	if initial != "" {
		if _, err := os.Stat(initial); err != nil {
			fmt.Fprintln(os.Stderr, "macguest:", err)
			os.Exit(1)
		}
	}

	if err := run(*port, !*noBrowser, *idle, initial); err != nil {
		fmt.Fprintln(os.Stderr, "macguest:", err)
		os.Exit(1)
	}
}

func run(port int, browser bool, idle time.Duration, initial string) error {
	// Loopback only: nothing on the network can reach the helper.
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	addr := ln.Addr().String()

	token, err := newToken()
	if err != nil {
		return err
	}
	srv, err := newServer(pageHTML, token, addr, pickVMX, initial, defaultStateFile())
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Handler:           srv.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	url := "http://" + addr + "/"
	fmt.Printf("OC4VM editor running at %s\n", url)
	fmt.Println("Press Ctrl+C (or close this window) to quit.")
	if idle > 0 {
		fmt.Printf("It also quits by itself %v after the page is closed.\n", idle)
	}
	if browser {
		if err := openBrowser(url); err != nil {
			fmt.Fprintln(os.Stderr, "Couldn't open a browser:", err, "- open the address above by hand.")
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	errc := make(chan error, 1)
	go func() { errc <- httpSrv.Serve(ln) }()

	// The page pings every 15 s while it's open. Browsers slow timers in
	// background tabs to about once a minute, so the default idle time leaves
	// plenty of margin.
	var idleC <-chan time.Time
	if idle > 0 {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		idleC = t.C
	}

	for {
		select {
		case err := <-errc:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-ctx.Done():
			fmt.Println("\nStopping.")
			return shutdown(httpSrv)
		case <-idleC:
			if srv.sinceLastPing() > idle {
				fmt.Println("Page closed; stopping.")
				return shutdown(httpSrv)
			}
		}
	}
}

func shutdown(s *http.Server) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.Shutdown(ctx)
}

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
