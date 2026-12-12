// Package picr is a Go port of the PICR v0.2 reference core.
//
// The package is pure logic: no cryptography, no network I/O, and no
// clock of its own. A host transport carries offers inside its
// authenticated handshake, runs Verify before the first application
// byte, and feeds what actually ran to a PinStore. The suite registry,
// offer encoding, negotiation predicate, and pin store semantics mirror
// the Rust reference implementation in impl/picr-core.
package picr
