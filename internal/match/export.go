package match

// Lower is Rust str::to_lowercase, for the code that must compare text as rbw does.
func Lower(s string) string { return rustLower(s) }
