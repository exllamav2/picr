// Package picr is a Go port of the PICR v0.2 reference core.
//
// The protocol state machines are pure logic: no cryptography, no network
// I/O, and no clock of their own. A host transport carries offers inside
// its authenticated handshake, runs Verify before the first application
// byte, and feeds what actually ran to a PinStore. The suite registry,
// offer encoding, negotiation predicate, and pin store semantics mirror
// the Rust reference implementation in impl/picr-core. Standard-library
// file helpers can persist a string-keyed pin store atomically.
package picr
