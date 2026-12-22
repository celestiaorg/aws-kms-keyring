package awskeyring

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha3"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	circlmldsa65 "github.com/cloudflare/circl/sign/mldsa/mldsa65"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	cryptocodec "github.com/cosmos/cosmos-sdk/crypto/codec"
	"github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65"
	cryptotypes "github.com/cosmos/cosmos-sdk/crypto/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/types/tx/signing"
	"github.com/stretchr/testify/require"
)

// mockMLDSAKMS behaves like KMS for an ML_DSA_65 key. For EXTERNAL_MU it can
// only sign messages it was told about, since circl cannot sign a bare mu.
type mockMLDSAKMS struct {
	spec    kmstypes.KeySpec
	pub     []byte
	priv    *circlmldsa65.PrivateKey
	known   [][]byte
	lastReq *kms.SignInput
}

func newMockMLDSAKMS(t *testing.T) *mockMLDSAKMS {
	pk, sk, err := circlmldsa65.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return &mockMLDSAKMS{spec: kmstypes.KeySpecMlDsa65, pub: pk.Bytes(), priv: sk}
}

func spkiDER(oid asn1.ObjectIdentifier, key []byte) []byte {
	der, err := asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid},
		PublicKey: asn1.BitString{Bytes: key, BitLength: len(key) * 8},
	})
	if err != nil {
		panic(err)
	}
	return der
}

func (m *mockMLDSAKMS) GetPublicKey(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	return &kms.GetPublicKeyOutput{
		KeyId:     aws.String("mock-mldsa-key"),
		KeySpec:   m.spec,
		PublicKey: spkiDER(oidMLDSA65, m.pub),
	}, nil
}

func (m *mockMLDSAKMS) Sign(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	m.lastReq = in
	if in.SigningAlgorithm != kmstypes.SigningAlgorithmSpecMlDsaShake256 {
		return nil, fmt.Errorf("unexpected algorithm %s", in.SigningAlgorithm)
	}
	msg := in.Message
	switch in.MessageType {
	case kmstypes.MessageTypeRaw:
		if len(msg) > kmsMaxRawMessageSize {
			return nil, fmt.Errorf("raw message too long: %d", len(msg))
		}
	case kmstypes.MessageTypeExternalMu:
		msg = m.messageForMu(in.Message)
		if msg == nil {
			return nil, fmt.Errorf("unknown mu")
		}
	default:
		return nil, fmt.Errorf("unexpected message type %s", in.MessageType)
	}
	sig := make([]byte, circlmldsa65.SignatureSize)
	if err := circlmldsa65.SignTo(m.priv, msg, nil, true, sig); err != nil {
		return nil, err
	}
	return &kms.SignOutput{Signature: sig, SigningAlgorithm: in.SigningAlgorithm}, nil
}

// messageForMu finds the known message whose mu, computed here straight
// from FIPS 204, equals mu.
func (m *mockMLDSAKMS) messageForMu(mu []byte) []byte {
	tr := make([]byte, 64)
	h := sha3.NewSHAKE256()
	h.Write(m.pub)
	h.Read(tr)
	for _, msg := range m.known {
		h := sha3.NewSHAKE256()
		h.Write(tr)
		h.Write([]byte{0x00, 0x00})
		h.Write(msg)
		got := make([]byte, 64)
		h.Read(got)
		if bytes.Equal(got, mu) {
			return msg
		}
	}
	return nil
}

func TestMLDSA65Keyring(t *testing.T) {
	mock := newMockMLDSAKMS(t)
	kr := loadTestKeyring(t, "alias/pq-key", mock)

	pk, ok := kr.pubKey.(*mldsa65.PubKey)
	require.True(t, ok, "want the cosmos-sdk mldsa65.PubKey, got %T", kr.pubKey)
	require.Equal(t, mock.pub, pk.Bytes())
	require.Len(t, pk.Address(), 20)
	require.Equal(t, sdk.AccAddress(pk.Address()).String(), kr.addr)

	algos, _ := kr.SupportedAlgorithms()
	require.Len(t, algos, 1)
	require.Equal(t, pk.Type(), string(algos[0].Name()))

	short := []byte("sign me")
	long := make([]byte, kmsMaxRawMessageSize+1)
	_, err := rand.Read(long)
	require.NoError(t, err)
	mock.known = [][]byte{long}

	for name, tc := range map[string]struct {
		msg     []byte
		msgType kmstypes.MessageType
	}{
		"raw":         {short, kmstypes.MessageTypeRaw},
		"raw at max":  {make([]byte, kmsMaxRawMessageSize), kmstypes.MessageTypeRaw},
		"external mu": {long, kmstypes.MessageTypeExternalMu},
	} {
		t.Run(name, func(t *testing.T) {
			sig, gotPub, err := kr.Sign("alias/pq-key", tc.msg, signing.SignMode_SIGN_MODE_DIRECT)
			require.NoError(t, err)
			require.Equal(t, tc.msgType, mock.lastReq.MessageType)
			require.Len(t, sig, circlmldsa65.SignatureSize)
			require.True(t, gotPub.VerifySignature(tc.msg, sig))
			require.False(t, gotPub.VerifySignature(append([]byte{1}, tc.msg...), sig))
		})
	}

	sig, _, err := kr.SignByAddress(sdk.AccAddress(pk.Address()), short, signing.SignMode_SIGN_MODE_DIRECT)
	require.NoError(t, err)
	require.True(t, pk.VerifySignature(short, sig))
}

// The record's pubkey must use the type URL that celestia-app registers.
func TestMLDSA65RecordPubKeyAny(t *testing.T) {
	kr := loadTestKeyring(t, "alias/pq-key", newMockMLDSAKMS(t))
	require.Equal(t, "/cosmos.crypto.mldsa65.PubKey", kr.record.PubKey.TypeUrl)

	registry := codectypes.NewInterfaceRegistry()
	cryptocodec.RegisterInterfaces(registry)
	var got cryptotypes.PubKey
	require.NoError(t, registry.UnpackAny(&codectypes.Any{TypeUrl: kr.record.PubKey.TypeUrl, Value: kr.record.PubKey.Value}, &got))
	require.True(t, kr.pubKey.Equals(got))
}

func TestMLDSA65OIDMatchesCircl(t *testing.T) {
	oid := circlmldsa65.Scheme().(interface{ Oid() asn1.ObjectIdentifier }).Oid()
	require.True(t, oid.Equal(oidMLDSA65))
}

func TestMLDSA65PubKeyFromDERErrors(t *testing.T) {
	_, err := mldsa65PubKeyFromDER([]byte("not der"))
	require.Error(t, err)

	// Right OID, wrong length.
	_, err = mldsa65PubKeyFromDER(spkiDER(oidMLDSA65, make([]byte, 1312)))
	require.Error(t, err)

	// ML-DSA-44 OID.
	_, err = mldsa65PubKeyFromDER(spkiDER(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, make([]byte, 1952)))
	require.Error(t, err)
}

func TestUnsupportedKeySpecs(t *testing.T) {
	for _, spec := range []kmstypes.KeySpec{
		kmstypes.KeySpecMlDsa44,
		kmstypes.KeySpecMlDsa87,
		kmstypes.KeySpecEccNistP256,
	} {
		_, err := kmsPubKeyToCosmos(spec, nil)
		require.ErrorContains(t, err, "unsupported kms key spec", spec)
	}
}
