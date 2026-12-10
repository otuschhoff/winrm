//go:build !unix

package main

import "os"

func shutdownSignals() []os.Signal {
	return []os.Signal{os.Interrupt}
}

func isTerminateSignal(os.Signal) bool {
	return false
}
