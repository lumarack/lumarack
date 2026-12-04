package redfish

// SetRand replaces crypto/rand in c, for the end-to-end test in package
// redfish_test. It must be called before Run.
func SetRand(c *Collector, rnd func(n int64) int64) { c.rnd = rnd }
