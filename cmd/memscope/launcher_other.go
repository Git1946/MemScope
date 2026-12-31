//go:build !windows

package main

import "log"

func launchAppWindow(url string) {
	log.Printf("Open MemScope UI at: %s", url)
}
