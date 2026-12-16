//go:build !semel_dev_apple_cert

package notaryipc

// Production Apple Developer ID certificate chain OIDs.
const peerCertOIDClause = `certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.13]`
