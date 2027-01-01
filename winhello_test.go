//go:build windows

package winhello

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"log/slog"
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/telesma-app/ctap/cose"
	"github.com/telesma-app/ctap/credential"
	"github.com/telesma-app/ctap/webauthn"
	"github.com/telesma-app/winhello/pkg/hiddenwindow"
	"golang.org/x/sys/windows"
)

func requireInteractiveTest(t *testing.T) {
	t.Helper()

	if enabled := os.Getenv("WINHELLO_TESTS"); enabled != "1" && enabled != "true" {
		t.Skip("WINHELLO_TESTS is not set")
	}
}

func interactiveWindow(t *testing.T) windows.HWND {
	t.Helper()
	requireInteractiveTest(t)

	wnd, err := hiddenwindow.New(slog.New(slog.DiscardHandler), "WebAuthn Tests")
	require.NoError(t, err)
	t.Cleanup(wnd.Close)

	return wnd.WindowHandle()
}

func cleanupTestCredential(t *testing.T, id []byte, remove func([]byte) error) {
	t.Helper()
	require.NotEmpty(t, id)
	owned := bytes.Clone(id)

	t.Cleanup(func() { assert.NoError(t, remove(owned)) })
}

func TestCleanupUsesCreatedCredentialID(t *testing.T) {
	var removed [][]byte

	t.Run("create", func(t *testing.T) {
		id := []byte{1, 0, 255}
		cleanupTestCredential(t, id, func(target []byte) error {
			removed = append(removed, target)
			return nil
		})
		clear(id)
		require.Empty(t, removed)
	})
	assert.Equal(t, [][]byte{{1, 0, 255}}, removed)
}

const testRPID = "example.org"

func createTestCredential(t *testing.T, hwnd windows.HWND, attachment WinHelloAuthenticatorAttachment) credential.PublicKeyCredentialDescriptor {
	t.Helper()

	platform := attachment == WinHelloAuthenticatorAttachmentPlatform
	inputs := &webauthn.CreateAuthenticationExtensionsClientInputs{
		CreateCredentialPropertiesInputs: &webauthn.CreateCredentialPropertiesInputs{CredentialProperties: true},
	}

	if platform {
		// Check cleanup support before creating a passkey.
		require.NoError(t, requireWebAuthn(procWebAuthNDeletePlatformCredential))
	} else {
		inputs.PRFInputs = &webauthn.PRFInputs{}
	}

	name := "winhello-test-" + rand.Text()
	created, err := MakeCredential(hwnd, []byte("{}"),
		credential.PublicKeyCredentialRpEntity{ID: testRPID, Name: "WinHello Test"},
		credential.PublicKeyCredentialUserEntity{ID: []byte(name), Name: name, DisplayName: "WinHello Test"},
		[]credential.PublicKeyCredentialParameters{{Type: credential.PublicKeyCredentialTypePublicKey, Algorithm: cose.AlgorithmES256}},
		nil, inputs, &AuthenticatorMakeCredentialOptions{
			AuthenticatorAttachment:         attachment,
			AttestationConveyancePreference: WinHelloAttestationConveyancePreferenceDirect,
			RequireResidentKey:              platform,
		})
	require.NoError(t, err)

	if platform {
		cleanupTestCredential(t, created.CredentialID, DeletePlatformCredential)
	} else {
		require.NotEmpty(t, created.CredentialID)

		if !created.PRFEnabled {
			t.Skip("security key did not enable PRF")
		}
	}

	require.NotNil(t, created.ExtensionOutputs.CreateCredentialPropertiesOutputs)
	assert.Equal(t, new(platform), created.ExtensionOutputs.CredentialProperties.ResidentKey)

	return credential.PublicKeyCredentialDescriptor{ID: created.CredentialID, Type: credential.PublicKeyCredentialTypePublicKey}
}

func TestPlatformCredentialLifecycle(t *testing.T) {
	hwnd := interactiveWindow(t)
	created := createTestCredential(t, hwnd, WinHelloAuthenticatorAttachmentPlatform)
	list, err := PlatformCredentialList(testRPID, false)
	require.NoError(t, err)
	require.True(t, slices.ContainsFunc(list, func(item *WebAuthnCredentialDetails) bool {
		return bytes.Equal(item.CredentialID, created.ID)
	}))

	assertion, err := GetAssertion(hwnd, testRPID, []byte("{}"), []credential.PublicKeyCredentialDescriptor{created}, nil,
		&AuthenticatorGetAssertionOptions{
			AuthenticatorAttachment:     WinHelloAuthenticatorAttachmentPlatform,
			UserVerificationRequirement: WinHelloUserVerificationRequirementDiscouraged,
			CredentialHints:             []credential.PublicKeyCredentialHint{credential.PublicKeyCredentialHintClientDevice},
		})
	require.NoError(t, err)
	assert.Equal(t, created.ID, assertion.Credential.ID)
}

func TestCrossPlatformPRF(t *testing.T) {
	hwnd := interactiveWindow(t)
	created := createTestCredential(t, hwnd, WinHelloAuthenticatorAttachmentCrossPlatform)
	id := base64.RawURLEncoding.EncodeToString(created.ID)
	inputs := &webauthn.GetAuthenticationExtensionsClientInputs{
		PRFInputs: &webauthn.PRFInputs{PRF: webauthn.AuthenticationExtensionsPRFInputs{
			EvalByCredential: map[string]webauthn.AuthenticationExtensionsPRFValues{id: {First: []byte("first")}},
		}},
	}
	evaluate := func() []byte {
		t.Helper()

		assertion, err := GetAssertion(hwnd, testRPID, []byte("{}"), []credential.PublicKeyCredentialDescriptor{created}, inputs,
			&AuthenticatorGetAssertionOptions{
				AuthenticatorAttachment:     WinHelloAuthenticatorAttachmentCrossPlatform,
				UserVerificationRequirement: WinHelloUserVerificationRequirementDiscouraged,
				CredentialHints:             []credential.PublicKeyCredentialHint{credential.PublicKeyCredentialHintSecurityKey},
			})
		require.NoError(t, err)
		require.Equal(t, created.ID, assertion.Credential.ID)
		require.NotNil(t, assertion.ExtensionOutputs.GetPRFOutputs)
		result := assertion.ExtensionOutputs.PRF.Results.First
		require.Len(t, result, 32)

		return result
	}
	first := evaluate()
	assert.True(t, bytes.Equal(first, evaluate()), "PRF results differ")
}

func TestIsUserVerifyingPlatformAuthenticatorAvailable(t *testing.T) {
	requireInteractiveTest(t)

	available, err := IsUserVerifyingPlatformAuthenticatorAvailable()
	require.NoError(t, err)
	assert.True(t, available)
}

func TestAuthenticatorList(t *testing.T) {
	requireInteractiveTest(t)

	list, err := AuthenticatorList()
	require.NoError(t, err)
	assert.NotEmpty(t, list)
}
