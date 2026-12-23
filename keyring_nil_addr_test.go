package awskeyring

import (
	"testing"

	sdkerrors "github.com/cosmos/cosmos-sdk/types/errors"
	"github.com/cosmos/cosmos-sdk/types/tx/signing"
)

func TestKeyAndSignByAddressNilReturnsNotFound(t *testing.T) {
	k := &kmsKeyring{addr: "celestia1example"}

	if _, err := k.KeyByAddress(nil); err != sdkerrors.ErrKeyNotFound {
		t.Fatalf("KeyByAddress(nil) err = %v, want ErrKeyNotFound", err)
	}
	if _, _, err := k.SignByAddress(nil, []byte("msg"), signing.SignMode_SIGN_MODE_DIRECT); err != sdkerrors.ErrKeyNotFound {
		t.Fatalf("SignByAddress(nil) err = %v, want ErrKeyNotFound", err)
	}
}
