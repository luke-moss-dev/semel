//go:build semel_dev_apple_cert

package notaryipc

// Local workstation development certificate chain OIDs (Apple WWDR CA + Apple Development).
// Excluded from default production builds; Team ID, Hardened Runtime, Library Validation,
// and real Secure Enclave hardware checks remain strictly enforced.
const peerCertOIDClause = `certificate 1[field.1.2.840.113635.100.6.2.1] and certificate leaf[field.1.2.840.113635.100.6.1.12]`
