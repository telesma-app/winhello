package winhello

import (
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/telesma-app/ctap/credential"
	"github.com/telesma-app/ctap/extension"
	"github.com/telesma-app/ctap/webauthn"
)

func validateMakeCredentialExtensions(inputs *webauthn.CreateAuthenticationExtensionsClientInputs, opts *AuthenticatorMakeCredentialOptions) error {
	if inputs == nil {
		return nil
	}

	if inputs.PreviewSignInputs != nil {
		return fmt.Errorf("previewSign has no Windows WebAuthn API 9 binding: %w", errors.ErrUnsupported)
	}

	if inputs.CreatePinComplexityPolicyInputs != nil && inputs.PinComplexityPolicy {
		return fmt.Errorf("pinComplexityPolicy has no Windows WebAuthn API 9 binding: %w", errors.ErrUnsupported)
	}

	if inputs.CreateHMACSecretMCInputs != nil {
		if inputs.PRFInputs != nil {
			return errors.New("hmac-secret-mc and prf cannot be requested together")
		}

		if err := validateHMACSalts(inputs.HMACGetSecret); err != nil {
			return err
		}
	}

	if inputs.PRFInputs != nil {
		if inputs.PRF.EvalByCredential != nil {
			return errors.New("prf.evalByCredential is only valid for GetAssertion")
		}

		if err := validatePRFValues(inputs.PRF.Eval, false); err != nil {
			return err
		}
	}

	if inputs.CreateCredentialProtectionInputs != nil {
		switch inputs.CredentialProtectionPolicy {
		case extension.CredentialProtectionPolicyUserVerificationOptional,
			extension.CredentialProtectionPolicyUserVerificationOptionalWithCredentialIDList,
			extension.CredentialProtectionPolicyUserVerificationRequired:
		default:
			return errors.New("invalid credentialProtectionPolicy")
		}
	}

	if inputs.LargeBlobInputs != nil {
		blob := inputs.LargeBlob
		if blob.Read != nil || blob.Write != nil {
			return errors.New("largeBlob.read and largeBlob.write are only valid for GetAssertion")
		}

		switch blob.Support {
		case "", extension.LargeBlobSupportPreferred, extension.LargeBlobSupportRequired:
		default:
			return errors.New("largeBlob.support must be preferred or required")
		}

		if opts != nil && opts.LargeBlobSupport != WinHelloLargeBlobSupportNone {
			return errors.New("largeBlob extension conflicts with Windows LargeBlobSupport option")
		}
	}

	return nil
}

func validateGetAssertionExtensions(inputs *webauthn.GetAuthenticationExtensionsClientInputs, allowList []credential.PublicKeyCredentialDescriptor, opts *AuthenticatorGetAssertionOptions) error {
	if inputs == nil {
		return nil
	}

	if inputs.PreviewSignInputs != nil {
		return fmt.Errorf("previewSign has no Windows WebAuthn API 9 binding: %w", errors.ErrUnsupported)
	}

	if inputs.PaymentInputs != nil && inputs.Payment.IsPayment {
		return fmt.Errorf("payment for GetAssertion has no Windows WebAuthn API 9 binding: %w", errors.ErrUnsupported)
	}

	if inputs.GetHMACSecretInputs != nil {
		if inputs.PRFInputs != nil {
			return errors.New("hmac-secret and prf cannot be requested together")
		}

		if err := validateHMACSalts(inputs.HMACGetSecret); err != nil {
			return err
		}
	}

	if inputs.PRFInputs != nil {
		if err := validatePRFValues(inputs.PRF.Eval, false); err != nil {
			return err
		}

		if len(inputs.PRF.EvalByCredential) > 0 && len(allowList) == 0 {
			return errors.New("prf.evalByCredential requires a non-empty allowList")
		}

		allowed := make(map[string]bool, len(allowList))
		for _, cred := range allowList {
			allowed[base64.RawURLEncoding.EncodeToString(cred.ID)] = true
		}

		for encodedID, values := range inputs.PRF.EvalByCredential {
			id, err := base64.RawURLEncoding.Strict().DecodeString(encodedID)
			if err != nil || encodedID == "" || base64.RawURLEncoding.EncodeToString(id) != encodedID {
				return errors.New("prf.evalByCredential requires canonical base64url credential IDs")
			}

			if !allowed[encodedID] {
				return errors.New("prf.evalByCredential credential ID is not present in allowList")
			}

			if err := validatePRFValues(values, true); err != nil {
				return err
			}
		}
	}

	if inputs.LargeBlobInputs != nil {
		blob := inputs.LargeBlob
		if blob.Support != "" {
			return errors.New("largeBlob.support is only valid for MakeCredential")
		}

		if blob.Read != nil && blob.Write != nil {
			return errors.New("largeBlob.read and largeBlob.write cannot be requested together")
		}

		if blob.Write != nil && len(allowList) != 1 {
			return errors.New("largeBlob.write requires exactly one allowed credential")
		}

		if opts != nil && (opts.CredentialLargeBlobOperation != WinHelloCredentialLargeBlobOperationNone || opts.CredentialLargeBlob != nil) {
			return errors.New("largeBlob extension conflicts with Windows CredentialLargeBlob options")
		}
	}

	return nil
}

func validatePRFValues(values webauthn.AuthenticationExtensionsPRFValues, required bool) error {
	// An empty PRF input is valid. Only nil means absent.
	if values.First == nil && (required || values.Second != nil) {
		return errors.New("prf.first is required when an evaluation is supplied")
	}

	return nil
}

func validateHMACSalts(values webauthn.HMACGetSecretInput) error {
	if len(values.Salt1) != 32 {
		return errors.New("hmac-secret salt1 must be exactly 32 bytes")
	}

	if values.Salt2 != nil && len(values.Salt2) != 32 {
		return errors.New("hmac-secret salt2 must be exactly 32 bytes when present")
	}

	return nil
}

// Windows added the largeBlob fields in API 3 and enabled them in API 5.
func (v *currentVersion) checkMakeOptions(o *_WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS, in *webauthn.CreateAuthenticationExtensionsClientInputs) error {
	switch {
	case v.api == 0:
		return nil // Let requireWebAuthn report the DLL error.
	case v.api < 2 && in != nil && in.CreateCredentialProtectionInputs != nil:
		return unavailableOption("credProtect", 2)
	case v.api < 3 && in != nil && in.CreateCredentialBlobInputs != nil && in.CredBlob != nil:
		return unavailableOption("credBlob", 3)
	case v.api < 3 && in != nil && in.CreateMinPinLengthInputs != nil && in.MinPinLength:
		return unavailableOption("minPinLength", 3)
	case o.DwVersion < 4 && o.DwEnterpriseAttestation != 0:
		return unavailableOption("enterprise attestation", 3)
	case o.DwVersion < 5 && o.BBrowserInPrivateMode != 0:
		return unavailableOption("private browsing", 4)
	case o.DwVersion < 8 && o.PPRFGlobalEval != nil:
		return unavailableOption("PRF evaluation at registration", 8)
	case o.DwVersion < 6 && o.BEnablePrf != 0:
		return unavailableOption("PRF registration", 6)
	case o.DwVersion < 7 && o.CbJsonExt != 0:
		return unavailableOption("JSON extensions", 7)
	case o.DwVersion < 8 && o.BThirdPartyPayment != 0:
		return unavailableOption("third-party payment", 8)
	case o.DwVersion < 9 && (o.CbAuthenticatorId != 0 || o.PwszRemoteWebOrigin != nil || o.CbPublicKeyCredentialCreationOptionsJSON != 0):
		return unavailableOption("authenticator ID, remote origin or creation options JSON", 9)
	}

	if o.DwVersion < 4 {
		o.BPreferResidentKey = 0
	}

	switch WinHelloLargeBlobSupport(o.DwLargeBlobSupport) {
	case WinHelloLargeBlobSupportNone:
	case WinHelloLargeBlobSupportPreferred:
		if v.api < 5 || o.BRequireResidentKey == 0 {
			o.DwLargeBlobSupport = uint32(WinHelloLargeBlobSupportNone)
		}
	case WinHelloLargeBlobSupportRequired:
		if v.api < 5 {
			return unavailableOption("required largeBlob support", 5)
		}

		if o.BRequireResidentKey == 0 {
			return fmt.Errorf("required largeBlob support needs RequireResidentKey on Windows: %w", errors.ErrUnsupported)
		}

		// Windows gives bPreferResidentKey precedence over bRequireResidentKey.
		o.BPreferResidentKey = 0
	default:
		return errors.New("invalid LargeBlobSupport")
	}

	return nil
}

func (v *currentVersion) checkGetOptions(o *_WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS, in *webauthn.GetAuthenticationExtensionsClientInputs) error {
	switch {
	case v.api == 0:
		return nil // Let requireWebAuthn report the DLL error.
	case v.api < 3 && in != nil && in.GetCredentialBlobInputs != nil && in.GetCredBlob:
		return unavailableOption("credBlob", 3)
	case v.api < 5 && (o.DwCredLargeBlobOperation != 0 || o.PbCredLargeBlob != nil):
		return unavailableOption("largeBlob operation", 5)
	case o.DwVersion < 6 && o.PHmacSecretSaltValues != nil:
		return unavailableOption("PRF or hmac-secret evaluation", 4)
	case o.DwVersion < 6 && o.BBrowserInPrivateMode != 0:
		return unavailableOption("private browsing", 4)
	case o.DwVersion < 7 && (o.BAutoFill != 0 || o.CbJsonExt != 0):
		return unavailableOption("autofill or JSON extensions", 7)
	case o.DwVersion < 9 && (o.CbAuthenticatorId != 0 || o.PwszRemoteWebOrigin != nil || o.CbPublicKeyCredentialRequestOptionsJSON != 0):
		return unavailableOption("authenticator ID, remote origin or request options JSON", 9)
	}

	return nil
}

func unavailableOption(feature string, minAPI uint32) error {
	return fmt.Errorf("%s requires Windows WebAuthn API %d: %w", feature, minAPI, errors.ErrUnsupported)
}
