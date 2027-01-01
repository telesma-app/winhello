package winhello

import (
	"bytes"
	"encoding/base64"
	"errors"
	"math"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/telesma-app/ctap/credential"
	"github.com/telesma-app/ctap/webauthn"
	"golang.org/x/sys/windows"
)

func TestGetAssertionPRFByCredential(t *testing.T) {
	credentialID := []byte{0xfb, 0xff}
	first, second := []byte("first"), []byte("second")
	opts, err := availableVersions(9).getAssertionOptions(
		[]credential.PublicKeyCredentialDescriptor{{
			Type:       credential.PublicKeyCredentialTypePublicKey,
			ID:         credentialID,
			Transports: []credential.AuthenticatorTransport{credential.AuthenticatorTransportSmartCard},
		}},
		&webauthn.GetAuthenticationExtensionsClientInputs{
			PRFInputs: &webauthn.PRFInputs{PRF: webauthn.AuthenticationExtensionsPRFInputs{
				EvalByCredential: map[string]webauthn.AuthenticationExtensionsPRFValues{
					base64.RawURLEncoding.EncodeToString(credentialID): {First: first, Second: second},
				},
			}},
		},
		nil,
	)
	require.NoError(t, err)

	require.NotNil(t, opts.PAllowCredentialList)
	assert.Equal(t, uint32(1), opts.PAllowCredentialList.CCredentials)
	assert.Equal(t, uint32(0x40), (*opts.PAllowCredentialList.PpCredentials).DwTransports)
	require.NotNil(t, opts.PHmacSecretSaltValues)
	assert.Nil(t, opts.PHmacSecretSaltValues.PGlobalHmacSalt)
	assert.Equal(t, uint32(1), opts.PHmacSecretSaltValues.CCredWithHmacSecretSaltList)
	entry := opts.PHmacSecretSaltValues.PCredWithHmacSecretSaltList
	require.NotNil(t, entry)
	assert.Equal(t, credentialID, unsafe.Slice(entry.PbCredID, entry.CbCredID))
	require.NotNil(t, entry.PHmacSecretSalt)
	assert.Equal(t, first, unsafe.Slice(entry.PHmacSecretSalt.PbFirst, entry.PHmacSecretSalt.CbFirst))
	assert.Equal(t, second, unsafe.Slice(entry.PHmacSecretSalt.PbSecond, entry.PHmacSecretSalt.CbSecond))
	assert.Zero(t, opts.DwFlags)
}

func TestNativeBooleanExtensionInputs(t *testing.T) {
	for _, tt := range []struct {
		name    string
		enabled bool
	}{
		{name: "disabled"},
		{name: "enabled", enabled: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			get, err := availableVersions(9).getAssertionOptions(nil, &webauthn.GetAuthenticationExtensionsClientInputs{
				GetCredentialBlobInputs: &webauthn.GetCredentialBlobInputs{GetCredBlob: tt.enabled},
			}, nil)
			require.NoError(t, err)

			create, err := availableVersions(9).makeCredentialOptions(nil, &webauthn.CreateAuthenticationExtensionsClientInputs{
				CreateHMACSecretInputs:   &webauthn.CreateHMACSecretInputs{HMACCreateSecret: tt.enabled},
				CreateMinPinLengthInputs: &webauthn.CreateMinPinLengthInputs{MinPinLength: tt.enabled},
			}, nil)
			require.NoError(t, err)

			assert.Zero(t, create.BEnablePrf)

			if !tt.enabled {
				assert.Zero(t, get.Extensions.CExtensions)
				assert.Zero(t, create.Extensions.CExtensions)

				return
			}

			assert.Equal(t, uint32(1), get.Extensions.CExtensions)
			assert.Equal(t, uint32(2), create.Extensions.CExtensions)

			for _, exts := range []_WEBAUTHN_EXTENSIONS{get.Extensions, create.Extensions} {
				for _, ext := range unsafe.Slice(exts.PExtensions, exts.CExtensions) {
					assert.Equal(t, uint32(4), ext.CbExtension)
					assert.Equal(t, int32(1), *(*int32)(unsafe.Pointer(ext.PvExtension)))
				}
			}
		})
	}
}

func TestU2FAppIDOutputBuffer(t *testing.T) {
	opts, err := availableVersions(9).getAssertionOptions(nil, nil, &AuthenticatorGetAssertionOptions{
		U2FAppID: "https://example.org/app-id",
	})
	require.NoError(t, err)

	assert.Equal(t, "https://example.org/app-id", windows.UTF16PtrToString(opts.PwszU2fAppId))
	require.NotNil(t, opts.PbU2fAppId)
	assert.Zero(t, *opts.PbU2fAppId)
}

func TestMakeCredentialPRFOptions(t *testing.T) {
	first, second := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	for _, tt := range []struct {
		name      string
		inputs    webauthn.CreateAuthenticationExtensionsClientInputs
		wantEval  bool
		wantFlags uint32
	}{
		{"enable_only", webauthn.CreateAuthenticationExtensionsClientInputs{PRFInputs: &webauthn.PRFInputs{}}, false, 0},
		{"PRF_eval", webauthn.CreateAuthenticationExtensionsClientInputs{
			PRFInputs: &webauthn.PRFInputs{PRF: webauthn.AuthenticationExtensionsPRFInputs{
				Eval: webauthn.AuthenticationExtensionsPRFValues{First: first, Second: second},
			}},
		}, true, 0},
		{"raw_HMAC_secret_MC", webauthn.CreateAuthenticationExtensionsClientInputs{
			CreateHMACSecretMCInputs: &webauthn.CreateHMACSecretMCInputs{
				HMACGetSecret: webauthn.HMACGetSecretInput{Salt1: first, Salt2: second},
			},
		}, true, 0x00100000},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts, err := availableVersions(9).makeCredentialOptions(nil, &tt.inputs, nil)
			require.NoError(t, err)

			assert.Equal(t, int32(1), opts.BEnablePrf)
			assert.Equal(t, tt.wantFlags, opts.DwFlags)

			if tt.wantEval {
				require.NotNil(t, opts.PPRFGlobalEval)
				assert.Equal(t, first, unsafe.Slice(opts.PPRFGlobalEval.PbFirst, opts.PPRFGlobalEval.CbFirst))
				assert.Equal(t, second, unsafe.Slice(opts.PPRFGlobalEval.PbSecond, opts.PPRFGlobalEval.CbSecond))
			} else {
				assert.Nil(t, opts.PPRFGlobalEval)
			}
		})
	}
}

func TestTimeoutConversion(t *testing.T) {
	const maxTimeout = math.MaxUint32 * time.Millisecond

	v := availableVersions(9)

	for _, tc := range []struct {
		timeout time.Duration
		want    uint32
		invalid bool
	}{
		{-time.Nanosecond, 0, true},
		{0, 0, false},
		{time.Nanosecond, 1, false},
		{time.Millisecond, 1, false},
		{time.Millisecond + time.Nanosecond, 2, false},
		{time.Minute, 60000, false},
		{maxTimeout, math.MaxUint32, false},
		{maxTimeout + time.Nanosecond, 0, true},
		{time.Duration(math.MaxInt64), 0, true},
	} {
		t.Run(tc.timeout.String(), func(t *testing.T) {
			create, createErr := v.makeCredentialOptions(nil, nil, &AuthenticatorMakeCredentialOptions{Timeout: tc.timeout})

			get, getErr := v.getAssertionOptions(nil, nil, &AuthenticatorGetAssertionOptions{Timeout: tc.timeout})
			if tc.invalid {
				require.Error(t, createErr)
				require.Error(t, getErr)
				assert.Nil(t, create)
				assert.Nil(t, get)

				return
			}

			require.NoError(t, createErr)
			require.NoError(t, getErr)
			assert.Equal(t, tc.want, create.DwTimeoutMilliseconds)
			assert.Equal(t, tc.want, get.DwTimeoutMilliseconds)
		})
	}
}

func TestEmbeddedNUL(t *testing.T) {
	// Keep native operations unreachable even if validation regresses.
	replaceWebAuthnProc(t, &procWebAuthNGetApiVersionNumber, windows.NewLazySystemDLL("kernel32.dll").NewProc("WebAuthNGetApiVersionNumber"))

	const bad = "invalid\x00suffix"

	_, err := GetAssertion(0, bad, nil, nil, nil, nil)
	require.ErrorIs(t, err, syscall.EINVAL)
	_, err = PlatformCredentialList(bad, false)
	require.ErrorIs(t, err, syscall.EINVAL)

	var (
		rp   credential.PublicKeyCredentialRpEntity
		user credential.PublicKeyCredentialUserEntity
	)
	for _, field := range []*string{&rp.ID, &rp.Name, &user.Name, &user.DisplayName, &user.Icon} {
		*field = bad
		_, err := MakeCredential(0, nil, rp, user, nil, nil, nil, nil)
		require.ErrorIs(t, err, syscall.EINVAL)

		*field = ""
	}

	_, err = MakeCredential(0, nil, rp, user, []credential.PublicKeyCredentialParameters{{Type: bad}}, nil, nil, nil)
	require.ErrorIs(t, err, syscall.EINVAL)

	v := availableVersions(9)
	list := []credential.PublicKeyCredentialDescriptor{{Type: bad}}
	_, err = v.makeCredentialOptions(list, nil, nil)
	require.ErrorIs(t, err, syscall.EINVAL)
	_, err = v.getAssertionOptions(list, nil, nil)
	require.ErrorIs(t, err, syscall.EINVAL)

	hints := []credential.PublicKeyCredentialHint{credential.PublicKeyCredentialHintSecurityKey, bad}
	for _, opts := range []*AuthenticatorGetAssertionOptions{{U2FAppID: bad}, {RemoteWebOrigin: bad}, {CredentialHints: hints}} {
		_, err := v.getAssertionOptions(nil, nil, opts)
		require.ErrorIs(t, err, syscall.EINVAL)
	}

	for _, opts := range []*AuthenticatorMakeCredentialOptions{{RemoteWebOrigin: bad}, {CredentialHints: hints}} {
		_, err := v.makeCredentialOptions(nil, nil, opts)
		require.ErrorIs(t, err, syscall.EINVAL)
	}

	_, err = utf16List([]string{"example.org", bad})
	require.ErrorIs(t, err, syscall.EINVAL)
}

func TestSecurityKeyOptionsAcrossVersions(t *testing.T) {
	allowed := []credential.PublicKeyCredentialDescriptor{
		{Type: credential.PublicKeyCredentialTypePublicKey, ID: []byte{1, 0, 255}},
		{Type: credential.PublicKeyCredentialTypePublicKey, ID: []byte{254, 88}},
	}
	hints := []credential.PublicKeyCredentialHint{credential.PublicKeyCredentialHintSecurityKey}

	for api := uint32(1); api <= 10; api++ {
		v := availableVersions(api)
		get, err := v.getAssertionOptions(allowed, nil, &AuthenticatorGetAssertionOptions{
			Timeout:                     time.Minute,
			AuthenticatorAttachment:     WinHelloAuthenticatorAttachmentCrossPlatform,
			UserVerificationRequirement: WinHelloUserVerificationRequirementPreferred,
			CredentialHints:             hints,
		})
		require.NoError(t, err)
		assert.Equal(t, uint32(60000), get.DwTimeoutMilliseconds)
		assert.Equal(t, uint32(2), get.DwAuthenticatorAttachment)
		assert.Equal(t, uint32(2), get.DwUserVerificationRequirement)
		require.NotNil(t, get.PAllowCredentialList)
		list := get.PAllowCredentialList
		require.Equal(t, uint32(2), list.CCredentials)

		for i, desc := range unsafe.Slice(list.PpCredentials, list.CCredentials) {
			assert.Equal(t, allowed[i].ID, unsafe.Slice(desc.PbId, desc.CbId))
			assert.Equal(t, "public-key", windows.UTF16PtrToString(desc.PwszCredentialType))
		}

		create, err := v.makeCredentialOptions(allowed, nil, &AuthenticatorMakeCredentialOptions{CredentialHints: hints})
		require.NoError(t, err)
		require.NotNil(t, create.PExcludeCredentialList)
		assert.Equal(t, list.CCredentials, create.PExcludeCredentialList.CCredentials)

		if api < 8 {
			assert.Zero(t, get.CCredentialHints)
			assert.Nil(t, get.PpwszCredentialHints)
			assert.Zero(t, create.CCredentialHints)
			assert.Nil(t, create.PpwszCredentialHints)

			continue
		}

		require.Equal(t, uint32(1), get.CCredentialHints)
		require.Equal(t, uint32(1), create.CCredentialHints)
		assert.Equal(t, "security-key", windows.UTF16PtrToString(*get.PpwszCredentialHints))
		assert.Equal(t, "security-key", windows.UTF16PtrToString(*create.PpwszCredentialHints))
	}
}

func TestVersionedOptions(t *testing.T) {
	enterprise := &AuthenticatorMakeCredentialOptions{EnterpriseAttestation: WinHelloEnterpriseAttestationPlatformManaged}
	_, err := availableVersions(2).makeCredentialOptions(nil, nil, enterprise)
	require.ErrorIs(t, err, errors.ErrUnsupported)
	create, err := availableVersions(3).makeCredentialOptions(nil, nil, enterprise)
	require.NoError(t, err)
	assert.Equal(t, uint32(enterprise.EnterpriseAttestation), create.DwEnterpriseAttestation)

	autofill := &AuthenticatorGetAssertionOptions{AutoFill: true}
	_, err = availableVersions(6).getAssertionOptions(nil, nil, autofill)
	require.ErrorIs(t, err, errors.ErrUnsupported)
	get, err := availableVersions(7).getAssertionOptions(nil, nil, autofill)
	require.NoError(t, err)
	assert.Equal(t, int32(1), get.BAutoFill)

	for _, tc := range []struct {
		name   string
		api    uint32
		create AuthenticatorMakeCredentialOptions
		get    AuthenticatorGetAssertionOptions
	}{
		{"private mode", 4, AuthenticatorMakeCredentialOptions{BrowserInPrivateMode: true}, AuthenticatorGetAssertionOptions{BrowserInPrivateMode: true}},
		{"JSON extensions", 7, AuthenticatorMakeCredentialOptions{JsonExt: []byte("{}")}, AuthenticatorGetAssertionOptions{JsonExt: []byte("{}")}},
		{"authenticator ID", 9, AuthenticatorMakeCredentialOptions{AuthenticatorID: []byte{1}}, AuthenticatorGetAssertionOptions{AuthenticatorID: []byte{1}}},
		{"remote origin", 9, AuthenticatorMakeCredentialOptions{RemoteWebOrigin: "https://example.org"}, AuthenticatorGetAssertionOptions{RemoteWebOrigin: "https://example.org"}},
		{"options JSON", 9, AuthenticatorMakeCredentialOptions{PublicKeyCredentialCreationOptionsJSON: []byte("{}")}, AuthenticatorGetAssertionOptions{PublicKeyCredentialRequestOptionsJSON: []byte("{}")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := availableVersions(tc.api - 1)
			_, err := old.makeCredentialOptions(nil, nil, &tc.create)
			require.ErrorIs(t, err, errors.ErrUnsupported)
			_, err = old.getAssertionOptions(nil, nil, &tc.get)
			require.ErrorIs(t, err, errors.ErrUnsupported)

			supported := availableVersions(tc.api)
			_, err = supported.makeCredentialOptions(nil, nil, &tc.create)
			require.NoError(t, err)
			_, err = supported.getAssertionOptions(nil, nil, &tc.get)
			require.NoError(t, err)
		})
	}
}
