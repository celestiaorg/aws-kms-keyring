//go:build integration

// Integration tests against real AWS KMS. They need AWS credentials and the
// key IDs or aliases of existing keys:
//
//	KMS_REGION=us-east-1 \
//	KMS_SECP256K1_KEY=alias/... \
//	KMS_MLDSA65_KEY=alias/... \
//	go test -tags integration -run Integration -v ./...
package awskeyring

import (
	"context"
	"crypto/rand"
	"os"
	"testing"

	"github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/types/tx/signing"
	"github.com/stretchr/testify/require"
)

func integrationKeyring(t *testing.T, keyEnv string) (*kmsKeyring, string) {
	keyName := os.Getenv(keyEnv)
	if keyName == "" {
		t.Skipf("%s not set", keyEnv)
	}
	region := os.Getenv("KMS_REGION")
	if region == "" {
		region = "us-east-1"
	}
	kr, err := NewKMSKeyring(context.Background(), Config{Region: region, KeyName: keyName})
	require.NoError(t, err)
	return kr.(*kmsKeyring), keyName
}

func TestIntegrationSecp256k1(t *testing.T) {
	kr, keyName := integrationKeyring(t, "KMS_SECP256K1_KEY")
	_, ok := kr.pubKey.(*secp256k1.PubKey)
	require.True(t, ok, "got %T", kr.pubKey)
	t.Logf("address %s", kr.addr)

	msg := []byte("celestia aws-kms-keyring integration test")
	sig, pub, err := kr.Sign(keyName, msg, signing.SignMode_SIGN_MODE_DIRECT)
	require.NoError(t, err)
	require.Len(t, sig, 64)
	require.True(t, pub.VerifySignature(msg, sig))
}

func TestIntegrationMLDSA65(t *testing.T) {
	kr, keyName := integrationKeyring(t, "KMS_MLDSA65_KEY")
	pk, ok := kr.pubKey.(*mldsa65.PubKey)
	require.True(t, ok, "got %T", kr.pubKey)
	require.Equal(t, "/cosmos.crypto.mldsa65.PubKey", kr.record.PubKey.TypeUrl)
	t.Logf("address %s", kr.addr)

	long := make([]byte, kmsMaxRawMessageSize+1000)
	_, err := rand.Read(long)
	require.NoError(t, err)

	for name, msg := range map[string][]byte{
		"raw":         []byte("celestia aws-kms-keyring integration test"),
		"external mu": long,
	} {
		t.Run(name, func(t *testing.T) {
			sig, pub, err := kr.Sign(keyName, msg, signing.SignMode_SIGN_MODE_DIRECT)
			require.NoError(t, err)
			require.Len(t, sig, 3309)
			// Sign already checks the signature; check again with the SDK key.
			require.True(t, pk.VerifySignature(msg, sig))
			require.True(t, pub.Equals(pk))
		})
	}

	_, _, err = kr.SignByAddress(sdk.AccAddress(pk.Address()), []byte("by address"), signing.SignMode_SIGN_MODE_DIRECT)
	require.NoError(t, err)
}
