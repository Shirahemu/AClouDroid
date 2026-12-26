package icloudcore

// Free-form authentication logs may contain account identifiers and URLs.
// Keep the call sites for upstream merges, but never emit the arguments.
func privateLogf(format string, args ...interface{}) {}
