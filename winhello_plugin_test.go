//go:build windows

package winhello

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"os"
	"slices"
	"syscall"
	"testing"
	"unsafe"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/telesma-app/ctap/attestation"
	"github.com/telesma-app/ctap/credential"
	"github.com/telesma-app/ctap/extension"
	"github.com/telesma-app/ctap/protocol"
	"golang.org/x/sys/windows"
)

const clsid = "{1537ff70-8f94-495b-bad1-bcff96311d5f}"

func requirePluginTest(t *testing.T) {
	t.Helper()

	if enabled := os.Getenv("WINHELLO_PLUGIN_TESTS"); enabled != "1" && enabled != "true" {
		t.Skip("WINHELLO_PLUGIN_TESTS is not set")
	}
}

func TestPluginAuthenticatorState(t *testing.T) {
	requirePluginTest(t)

	state, err := PluginGetAuthenticatorState(clsid)
	require.NoError(t, err)
	assert.Equal(t, PluginAuthenticatorState(PluginAuthenticatorStateEnabled), state)
}

func TestPluginAuthenticatorCredentials(t *testing.T) {
	requirePluginTest(t)
	require.NoError(t, requireWebAuthn(procWebAuthNPluginAuthenticatorRemoveCredentials))

	name := "winhello-test-" + rand.Text()
	added := &PluginCredentialDetail{
		CredentialID: []byte(rand.Text()), RPID: testRPID, RPName: "WinHello Test",
		UserID: []byte(name), UserName: name, UserDisplayName: "WinHello Test",
	}
	require.NoError(t, PluginAuthenticatorAddCredentials(clsid, []*PluginCredentialDetail{added}))
	cleanupTestCredential(t, added.CredentialID, func(id []byte) error {
		return PluginAuthenticatorRemoveCredentials(clsid, []*PluginCredentialDetail{{CredentialID: id}})
	})

	credentials, err := PluginAuthenticatorGetAllCredentials(clsid)
	require.NoError(t, err)
	require.True(t, slices.ContainsFunc(credentials, func(item *PluginCredentialDetail) bool {
		return bytes.Equal(item.CredentialID, added.CredentialID) && bytes.Equal(item.UserID, added.UserID)
	}))
}

func TestPluginPerformUserVerification(t *testing.T) {
	requirePluginTest(t)

	_, err := PluginPerformUserVerification(&PluginUserVerificationRequestOptions{
		WindowHandle:  0,
		TransactionID: clsid,
		Username:      "",
		DisplayHint:   "",
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPluginGetUserVerificationCount(t *testing.T) {
	requirePluginTest(t)

	count, err := PluginGetUserVerificationCount(clsid)
	if err != nil {
		t.Fatal(err)
	}

	assert.Greater(t, count, uint32(0))
}

func TestPluginGetUserVerificationPublicKey(t *testing.T) {
	requirePluginTest(t)

	pubKey, err := PluginGetUserVerificationPublicKey(clsid)
	if err != nil {
		t.Fatal(err)
	}

	assert.NotEmpty(t, pubKey)
}

func TestPluginGetOperationSigningPublicKey(t *testing.T) {
	requirePluginTest(t)

	pubKey, err := PluginGetOperationSigningPublicKey(clsid)
	if err != nil {
		t.Fatal(err)
	}

	assert.NotEmpty(t, pubKey)
}

func requirePluginEncoding(t *testing.T, err error) {
	t.Helper()

	// Windows Server can export encoder stubs that return E_NOTIMPL.
	if errors.Is(err, errors.ErrUnsupported) || errors.Is(err, windows.Errno(windows.E_NOTIMPL)) {
		t.Skip(err)
	}

	require.NoError(t, err)
}

func TestPluginEncodeMakeCredentialResponse(t *testing.T) {
	b, err := hex.DecodeString("13d2cbaa54c70765984a2c06e961c05dbebc030509adb7f9b24fe39518885faa45000033b3eabb46cce24180bfae9e96fa6d2975cf006008172df33bb4e0a992eb2294d5f7d022f475f4429c4c2945707c9c0de078ea201a0fb90f30be44d93c808267f3b506fbcafb76293ce7fcb47c2488bfe1d0fc214734811d5e6a0bc901766f953e8e70ae1ae3ae647c88a4f3fe2cdd801b71d48ea50102032620012158206d21de7d8f97ea995b9163b190150c20b4f9b98ab622893cffbf896b217eba392258208e260991d7cdbf6f6dbb36dc718fab30bdfaa9aff33c30b5068f1822e33bf75e")
	if err != nil {
		t.Fatal(err)
	}

	encodedResponse, err := PluginEncodeMakeCredentialResponse(&WinHelloMakeCredentialResponse{
		AuthenticatorMakeCredentialResponse: &protocol.AuthenticatorMakeCredentialResponse{
			Format:               attestation.AttestationStatementFormatIdentifierNone,
			AuthDataRaw:          b,
			AttestationStatement: map[string]any{},
		},
	})
	requirePluginEncoding(t, err)

	var response protocol.AuthenticatorMakeCredentialResponse
	if err := cbor.Unmarshal(encodedResponse, &response); err != nil {
		t.Fatal(err)
	}

	assert.Equal(t, attestation.AttestationStatementFormatIdentifierNone, response.Format)
	assert.Equal(t, b, response.AuthDataRaw)
	assert.Equal(t, map[string]any{}, response.AttestationStatement)
}

func pluginTestResponse() *CTAPCBORGetAssertionResponse {
	rpIDHash := sha256.Sum256([]byte("example.org"))

	return &CTAPCBORGetAssertionResponse{
		WinHelloGetAssertionResponse: &WinHelloGetAssertionResponse{
			AuthenticatorGetAssertionResponse: &protocol.AuthenticatorGetAssertionResponse{
				Credential:          credential.PublicKeyCredentialDescriptor{Type: credential.PublicKeyCredentialTypePublicKey, ID: []byte("test credential")},
				AuthDataRaw:         append(rpIDHash[:], 0x05, 0, 0, 0, 0),
				Signature:           []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01},
				User:                &credential.PublicKeyCredentialUserEntity{ID: []byte("inner"), Name: "test", DisplayName: "Test"},
				NumberOfCredentials: 2,
				UserSelected:        true,
				LargeBlobKey:        bytes.Repeat([]byte{1}, 32),
			},
		},
	}
}

func TestPluginAssertionOptions(t *testing.T) {
	v := availableVersions(9)
	r := pluginTestResponse()
	base := r.AuthenticatorGetAssertionResponse
	native, err := v.pluginAssertionResponse(r)
	require.NoError(t, err)
	require.NotNil(t, native.PUserInformation)
	assert.Equal(t, base.User.ID, unsafe.Slice(native.PUserInformation.PbId, native.PUserInformation.CbId))
	assert.Equal(t, base.User.ID, unsafe.Slice(native.WebAuthNAssertion.PbUserId, native.WebAuthNAssertion.CbUserId))
	assert.Equal(t, uint32(2), native.DwNumberOfCredentials)
	assert.Equal(t, int32(1), native.LUserSelected)
	assert.Equal(t, base.LargeBlobKey, unsafe.Slice(native.PbLargeBlobKey, native.CbLargeBlobKey))

	r.UserInformation = &credential.PublicKeyCredentialUserEntity{ID: []byte("outer")}
	r.NumberOfCredentials = 3
	r.UserSelected = -1
	r.LargeBlobKey = bytes.Repeat([]byte{2}, 32)
	native, err = v.pluginAssertionResponse(r)
	require.NoError(t, err)
	require.NotNil(t, native.PUserInformation)
	assert.Equal(t, r.UserInformation.ID, unsafe.Slice(native.WebAuthNAssertion.PbUserId, native.WebAuthNAssertion.CbUserId))
	assert.Equal(t, uint32(3), native.DwNumberOfCredentials)
	assert.Equal(t, int32(-1), native.LUserSelected)
	assert.Equal(t, r.LargeBlobKey, unsafe.Slice(native.PbLargeBlobKey, native.CbLargeBlobKey))
	assert.Equal(t, []byte("inner"), base.User.ID)

	r.UserSelected = 2
	_, err = v.pluginAssertionResponse(r)
	require.Error(t, err)

	r.UserSelected = 0
	r.NumberOfCredentials = math.MaxUint32 + 1
	_, err = v.pluginAssertionResponse(r)
	require.Error(t, err)

	r.NumberOfCredentials = 0
	r.Credential.Type = "bad\x00type"
	_, err = v.pluginAssertionResponse(r)
	require.ErrorIs(t, err, syscall.EINVAL)

	for _, empty := range []*CTAPCBORGetAssertionResponse{nil, {}, {WinHelloGetAssertionResponse: &WinHelloGetAssertionResponse{}}} {
		_, err := v.pluginAssertionResponse(empty)
		require.Error(t, err)
	}
}

func TestPluginEncodeGetAssertionResponse(t *testing.T) {
	for _, tt := range []struct {
		name     string
		embedded bool
		outer    int
		selected *bool
	}{
		{"inherit_true", true, 0, new(true)},
		{"omit", false, 0, nil},
		{"force_false", true, -1, new(false)},
		{"force_true", false, 1, new(true)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			input := pluginTestResponse()
			base := input.AuthenticatorGetAssertionResponse
			base.UserSelected = tt.embedded
			input.UserSelected = tt.outer
			base.UnsignedExtensionOutputs = map[extension.ExtensionIdentifier]any{"test": true}

			wantUser, wantCount, wantKey := base.User, base.NumberOfCredentials, base.LargeBlobKey
			wantOutputs := base.UnsignedExtensionOutputs

			if tt.outer != 0 {
				wantUser = &credential.PublicKeyCredentialUserEntity{ID: []byte("override")}
				wantCount = 3
				wantKey = bytes.Repeat([]byte{2}, 32)
				input.UserInformation = wantUser
				input.NumberOfCredentials = wantCount
				input.LargeBlobKey = wantKey
				wantOutputs = map[extension.ExtensionIdentifier]any{"test": false}
				raw, err := cbor.Marshal(wantOutputs)
				require.NoError(t, err)

				input.UnsignedExtensionOutputsRaw = raw
			}

			encoded, err := PluginEncodeGetAssertionResponse(input)
			requirePluginEncoding(t, err)

			var out protocol.AuthenticatorGetAssertionResponse
			require.NoError(t, cbor.Unmarshal(encoded, &out))
			assert.Equal(t, base.Credential, out.Credential)
			assert.Equal(t, base.AuthDataRaw, out.AuthDataRaw)
			assert.Equal(t, base.Signature, out.Signature)
			assert.Equal(t, wantUser, out.User)
			assert.Equal(t, wantCount, out.NumberOfCredentials)
			assert.Equal(t, wantKey, out.LargeBlobKey)
			assert.Equal(t, wantOutputs, out.UnsignedExtensionOutputs)
			// Distinguish an omitted userSelected from false.
			var fields map[int]any
			require.NoError(t, cbor.Unmarshal(encoded, &fields))

			if tt.selected == nil {
				assert.NotContains(t, fields, 6)
			} else {
				assert.Equal(t, *tt.selected, fields[6])
			}
		})
	}
}
