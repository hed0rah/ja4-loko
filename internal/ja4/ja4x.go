package ja4

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"strings"
)

// JA4X fingerprints how an X.509 certificate is generated: truncated SHA-256 hashes
// of the issuer RDN OIDs, the subject RDN OIDs, and the extension OIDs, each in the
// order they appear.
//
//	<issuer_hash>_<subject_hash>_<extension_hash>
//
// It captures cert-generation tooling that randomises values but not structure. An
// empty OID list renders as 12 zeros (e.g. a certificate with an empty issuer DN).
func JA4X(cert *x509.Certificate) string {
	return hashOIDs(rdnOIDs(cert.RawIssuer)) + "_" +
		hashOIDs(rdnOIDs(cert.RawSubject)) + "_" +
		hashOIDs(extensionOIDs(cert))
}

func rdnOIDs(raw []byte) []asn1.ObjectIdentifier {
	var rdn pkix.RDNSequence
	if _, err := asn1.Unmarshal(raw, &rdn); err != nil {
		return nil
	}
	var oids []asn1.ObjectIdentifier
	for _, set := range rdn {
		for _, atv := range set {
			oids = append(oids, atv.Type)
		}
	}
	return oids
}

func extensionOIDs(cert *x509.Certificate) []asn1.ObjectIdentifier {
	oids := make([]asn1.ObjectIdentifier, 0, len(cert.Extensions))
	for _, e := range cert.Extensions {
		oids = append(oids, e.Id)
	}
	return oids
}

func hashOIDs(oids []asn1.ObjectIdentifier) string {
	if len(oids) == 0 {
		return "000000000000"
	}
	parts := make([]string, len(oids))
	for i, o := range oids {
		parts[i] = oidToHex(o)
	}
	return hash12(strings.Join(parts, ","))
}

// oidToHex renders an OID as the hex of its DER content bytes (dropping the 0x06 tag
// and length), matching FoxIO's JA4X OID encoding.
func oidToHex(oid asn1.ObjectIdentifier) string {
	der, err := asn1.Marshal(oid)
	if err != nil || len(der) < 2 {
		return ""
	}
	return hex.EncodeToString(der[2:])
}
