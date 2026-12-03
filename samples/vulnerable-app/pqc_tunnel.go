// Sample of code that is already post-quantum ready (counts as progress).
package tunnel

import "crypto/tls"

// Go 1.24+ negotiates the hybrid X25519MLKEM768 group by default.
var Config = &tls.Config{
	MinVersion:       tls.VersionTLS13,
	CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
}

// Firmware updates are signed with ML-DSA-65 (FIPS 204).
const FirmwareSignatureAlg = "ML-DSA-65"
