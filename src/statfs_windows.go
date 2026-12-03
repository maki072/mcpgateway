package main

// The gateway runs on Linux; this keeps it buildable on Windows for development and tests.
func diskSpace(string) (int64, int64, bool) { return 0, 0, false }
