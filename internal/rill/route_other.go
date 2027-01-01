//go:build !darwin && !linux && !windows

package rill

func discoverDefaultPhysicalInterfaceOS(_ bool) string { return "" }
