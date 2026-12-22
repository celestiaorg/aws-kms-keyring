package awskeyring

import (
	"bytes"
	"crypto/sha3"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"

	cmtmldsa65 "github.com/cometbft/cometbft/crypto/mldsa65"
	"github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65"
)

// kmsMaxRawMessageSize is the largest message AWS KMS accepts with
// MessageType RAW; larger messages are signed as an external mu.
const kmsMaxRawMessageSize = 4096

// mlDSAMuSize is the size of the FIPS 204 message representative mu.
const mlDSAMuSize = 64

// oidMLDSA65 is the ML-DSA-65 algorithm identifier (RFC 9881) used in the
// SubjectPublicKeyInfo that KMS GetPublicKey returns.
var oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}

type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// mldsa65PubKeyFromDER parses the DER SubjectPublicKeyInfo returned by KMS
// GetPublicKey for an ML_DSA_65 key into the Cosmos SDK ML-DSA-65 key type.
func mldsa65PubKeyFromDER(der []byte) (*mldsa65.PubKey, error) {
	var spki subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil {
		return nil, fmt.Errorf("parse ml-dsa-65 public key: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("parse ml-dsa-65 public key: trailing data")
	}
	if !spki.Algorithm.Algorithm.Equal(oidMLDSA65) {
		return nil, fmt.Errorf("parse ml-dsa-65 public key: unexpected algorithm %s", spki.Algorithm.Algorithm)
	}
	// Validates the length and that the key decodes.
	if _, err := cmtmldsa65.NewPubKeyFromBytes(spki.PublicKey.Bytes); err != nil {
		return nil, fmt.Errorf("parse ml-dsa-65 public key: %w", err)
	}
	return &mldsa65.PubKey{Key: bytes.Clone(spki.PublicKey.Bytes)}, nil
}

// mlDSAExternalMu computes the FIPS 204 message representative for pure
// ML-DSA with an empty context: mu = SHAKE256(SHAKE256(pk, 64) || 0 || 0 || msg, 64).
func mlDSAExternalMu(pubKey, msg []byte) []byte {
	tr := sha3.SumSHAKE256(pubKey, 64)
	h := sha3.NewSHAKE256()
	h.Write(tr)
	h.Write([]byte{0, 0}) // pure ML-DSA domain separator, empty context
	h.Write(msg)
	mu := make([]byte, mlDSAMuSize)
	h.Read(mu)
	return mu
}
