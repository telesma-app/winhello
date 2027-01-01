//go:build windows

package winhello

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"math"
	"unsafe"

	"github.com/fxamacker/cbor/v2"
	"github.com/telesma-app/ctap/attestation"
	"github.com/telesma-app/ctap/cose"
	"github.com/telesma-app/ctap/protocol"
	"github.com/telesma-app/winhello/internal/utils"
	"golang.org/x/sys/windows"
)

var (
	procWebAuthNPluginGetAuthenticatorState                   = modWebAuthn.NewProc("WebAuthNPluginGetAuthenticatorState")
	procWebAuthNPluginAddAuthenticator                        = modWebAuthn.NewProc("WebAuthNPluginAddAuthenticator")
	procWebAuthNPluginFreeAddAuthenticatorResponse            = modWebAuthn.NewProc("WebAuthNPluginFreeAddAuthenticatorResponse")
	procWebAuthNPluginRemoveAuthenticator                     = modWebAuthn.NewProc("WebAuthNPluginRemoveAuthenticator")
	procWebAuthNPluginUpdateAuthenticatorDetails              = modWebAuthn.NewProc("WebAuthNPluginUpdateAuthenticatorDetails")
	procWebAuthNPluginAuthenticatorAddCredentials             = modWebAuthn.NewProc("WebAuthNPluginAuthenticatorAddCredentials")
	procWebAuthNPluginAuthenticatorRemoveCredentials          = modWebAuthn.NewProc("WebAuthNPluginAuthenticatorRemoveCredentials")
	procWebAuthNPluginAuthenticatorRemoveAllCredentials       = modWebAuthn.NewProc("WebAuthNPluginAuthenticatorRemoveAllCredentials")
	procWebAuthNPluginAuthenticatorGetAllCredentials          = modWebAuthn.NewProc("WebAuthNPluginAuthenticatorGetAllCredentials")
	procWebAuthNPluginAuthenticatorFreeCredentialDetailsArray = modWebAuthn.NewProc("WebAuthNPluginAuthenticatorFreeCredentialDetailsArray")
	procWebAuthNPluginPerformUserVerification                 = modWebAuthn.NewProc("WebAuthNPluginPerformUserVerification")
	procWebAuthNPluginFreeUserVerificationResponse            = modWebAuthn.NewProc("WebAuthNPluginFreeUserVerificationResponse")
	procWebAuthNPluginGetUserVerificationCount                = modWebAuthn.NewProc("WebAuthNPluginGetUserVerificationCount")
	procWebAuthNPluginGetUserVerificationPublicKey            = modWebAuthn.NewProc("WebAuthNPluginGetUserVerificationPublicKey")
	procWebAuthNPluginGetOperationSigningPublicKey            = modWebAuthn.NewProc("WebAuthNPluginGetOperationSigningPublicKey")
	procWebAuthNPluginFreePublicKeyResponse                   = modWebAuthn.NewProc("WebAuthNPluginFreePublicKeyResponse")
	procWebAuthNEncodeMakeCredentialResponse                  = modWebAuthn.NewProc("WebAuthNEncodeMakeCredentialResponse")
	procWebAuthNDecodeMakeCredentialRequest                   = modWebAuthn.NewProc("WebAuthNDecodeMakeCredentialRequest")
	procWebAuthNFreeDecodedMakeCredentialRequest              = modWebAuthn.NewProc("WebAuthNFreeDecodedMakeCredentialRequest")
	procWebAuthNDecodeGetAssertionRequest                     = modWebAuthn.NewProc("WebAuthNDecodeGetAssertionRequest")
	procWebAuthNFreeDecodedGetAssertionRequest                = modWebAuthn.NewProc("WebAuthNFreeDecodedGetAssertionRequest")
	procWebAuthNEncodeGetAssertionResponse                    = modWebAuthn.NewProc("WebAuthNEncodeGetAssertionResponse")
)

type PluginAuthenticatorState int32

const (
	PluginAuthenticatorStateDisabled = iota
	PluginAuthenticatorStateEnabled
)

func PluginGetAuthenticatorState(clsid string) (PluginAuthenticatorState, error) {
	if err := requireWebAuthn(procWebAuthNPluginGetAuthenticatorState); err != nil {
		return 0, err
	}

	rclsid, err := windows.GUIDFromString(clsid)
	if err != nil {
		return 0, err
	}

	var state PluginAuthenticatorState

	r1, _, _ := procWebAuthNPluginGetAuthenticatorState.Call(
		uintptr(unsafe.Pointer(&rclsid)),
		uintptr(unsafe.Pointer(&state)),
	)
	if hr := windows.Handle(r1); hr != windows.S_OK {
		return 0, windows.Errno(hr)
	}

	return state, nil
}

type PluginAddAuthenticatorOptions struct {
	AuthenticatorName string // required
	CLSID             string // required
	PluginRPID        string
	LightThemeLogoSvg string
	DarkThemeLogoSvg  string
	AuthenticatorInfo *protocol.AuthenticatorGetInfoResponse
	SupportedRPIDs    []string
}

func PluginAddAuthenticator(winHelloOpts *PluginAddAuthenticatorOptions) ([]byte, error) {
	if err := requireWebAuthn(procWebAuthNPluginAddAuthenticator, procWebAuthNPluginFreeAddAuthenticatorResponse); err != nil {
		return nil, err
	}

	authenticatorNamePtr, err := windows.UTF16PtrFromString(winHelloOpts.AuthenticatorName)
	if err != nil {
		return nil, err
	}

	opts := &_WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS{
		PwszAuthenticatorName: authenticatorNamePtr,
	}

	if winHelloOpts.PluginRPID != "" {
		opts.PwszPluginRpId, err = windows.UTF16PtrFromString(winHelloOpts.PluginRPID)
		if err != nil {
			return nil, err
		}
	}

	if winHelloOpts.LightThemeLogoSvg != "" {
		opts.PwszLightThemeLogoSvg, err = windows.UTF16PtrFromString(winHelloOpts.LightThemeLogoSvg)
		if err != nil {
			return nil, err
		}
	}

	if winHelloOpts.DarkThemeLogoSvg != "" {
		opts.PwszDarkThemeLogoSvg, err = windows.UTF16PtrFromString(winHelloOpts.DarkThemeLogoSvg)
		if err != nil {
			return nil, err
		}
	}

	clsid, err := windows.GUIDFromString(winHelloOpts.CLSID)
	if err != nil {
		return nil, err
	}

	opts.Rclsid = (*_GUID)(&clsid)

	encMode, _ := cbor.CTAP2EncOptions().EncMode()

	authenticatorInfo, err := encMode.Marshal(winHelloOpts.AuthenticatorInfo)
	if err != nil {
		return nil, err
	}

	opts.CbAuthenticatorInfo = uint32(len(authenticatorInfo))
	opts.PbAuthenticatorInfo = unsafe.SliceData(authenticatorInfo)

	opts.PpwszSupportedRpIds, err = utf16List(winHelloOpts.SupportedRPIDs)
	if err != nil {
		return nil, fmt.Errorf("supported RP IDs: %w", err)
	}

	opts.CSupportedRpIds = uint32(len(winHelloOpts.SupportedRPIDs))

	var addAuthenticatorResponsePtr *_WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE

	r1, _, _ := procWebAuthNPluginAddAuthenticator.Call(
		uintptr(unsafe.Pointer(opts)),
		uintptr(unsafe.Pointer(&addAuthenticatorResponsePtr)),
	)
	if hr := windows.Handle(r1); hr != windows.S_OK {
		return nil, windows.Errno(hr)
	}

	defer procWebAuthNPluginFreeAddAuthenticatorResponse.Call(uintptr(unsafe.Pointer(addAuthenticatorResponsePtr))) //nolint:errcheck // Native function returns void.

	opSignPubKey := bytes.Clone(unsafe.Slice(
		addAuthenticatorResponsePtr.PbOpSignPubKey,
		addAuthenticatorResponsePtr.CbOpSignPubKey,
	))

	return opSignPubKey, nil
}

func PluginRemoveAuthenticator(clsid string) error {
	if err := requireWebAuthn(procWebAuthNPluginRemoveAuthenticator); err != nil {
		return err
	}

	rclsid, err := windows.GUIDFromString(clsid)
	if err != nil {
		return err
	}

	r1, _, _ := procWebAuthNPluginRemoveAuthenticator.Call(
		uintptr(unsafe.Pointer(&rclsid)),
	)
	if hr := windows.Handle(r1); hr != windows.S_OK {
		return windows.Errno(hr)
	}

	return nil
}

type PluginUpdateAuthenticatorDetailsOptions struct {
	AuthenticatorName string
	CLSID             string
	NewCLSID          string
	LightThemeLogoSvg string
	DarkThemeLogoSvg  string
	AuthenticatorInfo *protocol.AuthenticatorGetInfoResponse
	SupportedRPIDs    []string
}

func PluginUpdateAuthenticatorDetails(winHelloOpts *PluginUpdateAuthenticatorDetailsOptions) error {
	if err := requireWebAuthn(procWebAuthNPluginUpdateAuthenticatorDetails); err != nil {
		return err
	}

	authenticatorNamePtr, err := windows.UTF16PtrFromString(winHelloOpts.AuthenticatorName)
	if err != nil {
		return err
	}

	opts := &_WEBAUTHN_PLUGIN_UPDATE_AUTHENTICATOR_DETAILS{
		PwszAuthenticatorName: authenticatorNamePtr,
	}

	if winHelloOpts.LightThemeLogoSvg != "" {
		opts.PwszLightThemeLogoSvg, err = windows.UTF16PtrFromString(winHelloOpts.LightThemeLogoSvg)
		if err != nil {
			return err
		}
	}

	if winHelloOpts.DarkThemeLogoSvg != "" {
		opts.PwszDarkThemeLogoSvg, err = windows.UTF16PtrFromString(winHelloOpts.DarkThemeLogoSvg)
		if err != nil {
			return err
		}
	}

	clsid, err := windows.GUIDFromString(winHelloOpts.CLSID)
	if err != nil {
		return err
	}

	opts.Rclsid = (*_GUID)(&clsid)

	if winHelloOpts.NewCLSID != "" {
		newCLSID, err := windows.GUIDFromString(winHelloOpts.NewCLSID)
		if err != nil {
			return err
		}

		opts.RclsidNew = (*_GUID)(&newCLSID)
	}

	encMode, _ := cbor.CTAP2EncOptions().EncMode()

	authenticatorInfo, err := encMode.Marshal(winHelloOpts.AuthenticatorInfo)
	if err != nil {
		return err
	}

	opts.CbAuthenticatorInfo = uint32(len(authenticatorInfo))
	opts.PbAuthenticatorInfo = unsafe.SliceData(authenticatorInfo)

	opts.PpwszSupportedRpIds, err = utf16List(winHelloOpts.SupportedRPIDs)
	if err != nil {
		return fmt.Errorf("supported RP IDs: %w", err)
	}

	opts.CSupportedRpIds = uint32(len(winHelloOpts.SupportedRPIDs))

	r1, _, _ := procWebAuthNPluginUpdateAuthenticatorDetails.Call(
		uintptr(unsafe.Pointer(opts)),
	)
	if hr := windows.Handle(r1); hr != windows.S_OK {
		return windows.Errno(hr)
	}

	return nil
}

type PluginCredentialDetail struct {
	CredentialID    []byte
	RPID            string
	RPName          string
	UserID          []byte
	UserName        string
	UserDisplayName string
}

func PluginAuthenticatorAddCredentials(clsid string, credentials []*PluginCredentialDetail) error {
	if err := requireWebAuthn(procWebAuthNPluginAuthenticatorAddCredentials); err != nil {
		return err
	}

	rclsid, err := windows.GUIDFromString(clsid)
	if err != nil {
		return err
	}

	pCredDetails, err := pluginCredentialDetails(credentials)
	if err != nil {
		return err
	}

	r1, _, _ := procWebAuthNPluginAuthenticatorAddCredentials.Call(
		uintptr(unsafe.Pointer(&rclsid)),
		uintptr(len(pCredDetails)),
		uintptr(unsafe.Pointer(unsafe.SliceData(pCredDetails))),
	)
	if hr := windows.Handle(r1); hr != windows.S_OK {
		return windows.Errno(hr)
	}

	return nil
}

func PluginAuthenticatorRemoveCredentials(clsid string, credentials []*PluginCredentialDetail) error {
	if err := requireWebAuthn(procWebAuthNPluginAuthenticatorRemoveCredentials); err != nil {
		return err
	}

	rclsid, err := windows.GUIDFromString(clsid)
	if err != nil {
		return err
	}

	pCredDetails, err := pluginCredentialDetails(credentials)
	if err != nil {
		return err
	}

	r1, _, _ := procWebAuthNPluginAuthenticatorRemoveCredentials.Call(
		uintptr(unsafe.Pointer(&rclsid)),
		uintptr(len(pCredDetails)),
		uintptr(unsafe.Pointer(unsafe.SliceData(pCredDetails))),
	)
	if hr := windows.Handle(r1); hr != windows.S_OK {
		return windows.Errno(hr)
	}

	return nil
}

func pluginCredentialDetails(credentials []*PluginCredentialDetail) ([]_WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS, error) {
	details := make([]_WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS, len(credentials))
	for i, cred := range credentials {
		rpID, err := windows.UTF16PtrFromString(cred.RPID)
		if err != nil {
			return nil, err
		}

		rpName, err := windows.UTF16PtrFromString(cred.RPName)
		if err != nil {
			return nil, err
		}

		userName, err := windows.UTF16PtrFromString(cred.UserName)
		if err != nil {
			return nil, err
		}

		displayName, err := windows.UTF16PtrFromString(cred.UserDisplayName)
		if err != nil {
			return nil, err
		}

		details[i] = _WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS{
			CbCredentialId:      uint32(len(cred.CredentialID)),
			PbCredentialId:      unsafe.SliceData(cred.CredentialID),
			PwszRpId:            rpID,
			PwszRpName:          rpName,
			CbUserId:            uint32(len(cred.UserID)),
			PbUserId:            unsafe.SliceData(cred.UserID),
			PwszUserName:        userName,
			PwszUserDisplayName: displayName,
		}
	}

	return details, nil
}

func PluginAuthenticatorRemoveAllCredentials(clsid string) error {
	if err := requireWebAuthn(procWebAuthNPluginAuthenticatorRemoveAllCredentials); err != nil {
		return err
	}

	rclsid, err := windows.GUIDFromString(clsid)
	if err != nil {
		return err
	}

	r1, _, _ := procWebAuthNPluginAuthenticatorRemoveAllCredentials.Call(
		uintptr(unsafe.Pointer(&rclsid)),
	)
	if hr := windows.Handle(r1); hr != windows.S_OK {
		return windows.Errno(hr)
	}

	return nil
}

func PluginAuthenticatorGetAllCredentials(clsid string) ([]*PluginCredentialDetail, error) {
	if err := requireWebAuthn(procWebAuthNPluginAuthenticatorGetAllCredentials, procWebAuthNPluginAuthenticatorFreeCredentialDetailsArray); err != nil {
		return nil, err
	}

	rclsid, err := windows.GUIDFromString(clsid)
	if err != nil {
		return nil, err
	}

	var (
		cCredDetails uint32
		pCredDetails *_WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS
	)

	r1, _, _ := procWebAuthNPluginAuthenticatorGetAllCredentials.Call(
		uintptr(unsafe.Pointer(&rclsid)),
		uintptr(unsafe.Pointer(&cCredDetails)),
		uintptr(unsafe.Pointer(&pCredDetails)),
	)
	if hr := windows.Handle(r1); hr != windows.S_OK {
		return nil, windows.Errno(hr)
	}

	rawCredDetails := unsafe.Slice(pCredDetails, cCredDetails)

	credDetails := make([]*PluginCredentialDetail, cCredDetails)
	for i, rawCredDetail := range rawCredDetails {
		credDetails[i] = &PluginCredentialDetail{
			CredentialID:    bytes.Clone(unsafe.Slice(rawCredDetail.PbCredentialId, rawCredDetail.CbCredentialId)),
			RPID:            windows.UTF16PtrToString(rawCredDetail.PwszRpId),
			RPName:          windows.UTF16PtrToString(rawCredDetail.PwszRpName),
			UserID:          bytes.Clone(unsafe.Slice(rawCredDetail.PbUserId, rawCredDetail.CbUserId)),
			UserName:        windows.UTF16PtrToString(rawCredDetail.PwszUserName),
			UserDisplayName: windows.UTF16PtrToString(rawCredDetail.PwszUserDisplayName),
		}
	}

	_, _, _ = procWebAuthNPluginAuthenticatorFreeCredentialDetailsArray.Call(
		uintptr(cCredDetails),
		uintptr(unsafe.Pointer(pCredDetails)),
	)

	return credDetails, nil
}

type PluginUserVerificationRequestOptions struct {
	WindowHandle  windows.HWND
	TransactionID string
	Username      string
	DisplayHint   string
}

func PluginPerformUserVerification(winHelloOpts *PluginUserVerificationRequestOptions) ([]byte, error) {
	if err := requireWebAuthn(procWebAuthNPluginPerformUserVerification, procWebAuthNPluginFreeUserVerificationResponse); err != nil {
		return nil, err
	}

	guidTransactionID, err := windows.GUIDFromString(winHelloOpts.TransactionID)
	if err != nil {
		return nil, err
	}

	username, err := windows.UTF16PtrFromString(winHelloOpts.Username)
	if err != nil {
		return nil, fmt.Errorf("username: %w", err)
	}

	hint, err := windows.UTF16PtrFromString(winHelloOpts.DisplayHint)
	if err != nil {
		return nil, fmt.Errorf("display hint: %w", err)
	}

	userVerificationRequest := &_WEBAUTHN_PLUGIN_USER_VERIFICATION_REQUEST{
		Hwnd:               uintptr(winHelloOpts.WindowHandle),
		RguidTransactionId: (*_GUID)(&guidTransactionID),
		PwszUsername:       username,
		PwszDisplayHint:    hint,
	}

	var (
		cbResponse uint32
		pbResponse *byte
	)

	r1, _, _ := procWebAuthNPluginPerformUserVerification.Call(
		uintptr(unsafe.Pointer(userVerificationRequest)),
		uintptr(unsafe.Pointer(&cbResponse)),
		uintptr(unsafe.Pointer(&pbResponse)),
	)
	if hr := windows.Handle(r1); hr != windows.S_OK {
		return nil, windows.Errno(hr)
	}

	defer procWebAuthNPluginFreeUserVerificationResponse.Call(uintptr(unsafe.Pointer(pbResponse))) //nolint:errcheck // Native function returns void.

	return bytes.Clone(unsafe.Slice(pbResponse, cbResponse)), nil
}

func PluginGetUserVerificationCount(clsid string) (uint32, error) {
	if err := requireWebAuthn(procWebAuthNPluginGetUserVerificationCount); err != nil {
		return 0, err
	}

	rclsid, err := windows.GUIDFromString(clsid)
	if err != nil {
		return 0, err
	}

	var count uint32

	r1, _, _ := procWebAuthNPluginGetUserVerificationCount.Call(
		uintptr(unsafe.Pointer(&rclsid)),
		uintptr(unsafe.Pointer(&count)),
	)
	if hr := windows.Handle(r1); hr != windows.S_OK {
		return 0, windows.Errno(hr)
	}

	return count, nil
}

func PluginGetUserVerificationPublicKey(clsid string) (crypto.PublicKey, error) {
	if err := requireWebAuthn(procWebAuthNPluginGetUserVerificationPublicKey, procWebAuthNPluginFreePublicKeyResponse); err != nil {
		return nil, err
	}

	rclsid, err := windows.GUIDFromString(clsid)
	if err != nil {
		return nil, err
	}

	var (
		cbPublicKey uint32
		pPublicKey  *byte
	)

	r1, _, _ := procWebAuthNPluginGetUserVerificationPublicKey.Call(
		uintptr(unsafe.Pointer(&rclsid)),
		uintptr(unsafe.Pointer(&cbPublicKey)),
		uintptr(unsafe.Pointer(&pPublicKey)),
	)
	if hr := windows.Handle(r1); hr != windows.S_OK {
		return nil, windows.Errno(hr)
	}

	pubKeyBytes := bytes.Clone(unsafe.Slice(pPublicKey, cbPublicKey))

	_, _, _ = procWebAuthNPluginFreePublicKeyResponse.Call(
		uintptr(unsafe.Pointer(pPublicKey)),
	)

	pubKey, err := utils.PublicKeyFromCNGBlob(pubKeyBytes)
	if err != nil {
		return nil, err
	}

	return pubKey, nil
}

func PluginGetOperationSigningPublicKey(clsid string) (crypto.PublicKey, error) {
	if err := requireWebAuthn(procWebAuthNPluginGetOperationSigningPublicKey, procWebAuthNPluginFreePublicKeyResponse); err != nil {
		return nil, err
	}

	rclsid, err := windows.GUIDFromString(clsid)
	if err != nil {
		return nil, err
	}

	var (
		cbPublicKey uint32
		pPublicKey  *byte
	)

	r1, _, _ := procWebAuthNPluginGetOperationSigningPublicKey.Call(
		uintptr(unsafe.Pointer(&rclsid)),
		uintptr(unsafe.Pointer(&cbPublicKey)),
		uintptr(unsafe.Pointer(&pPublicKey)),
	)
	if hr := windows.Handle(r1); hr != windows.S_OK {
		return nil, windows.Errno(hr)
	}

	pubKeyBytes := bytes.Clone(unsafe.Slice(pPublicKey, cbPublicKey))

	_, _, _ = procWebAuthNPluginFreePublicKeyResponse.Call(
		uintptr(unsafe.Pointer(pPublicKey)),
	)

	pubKey, err := utils.PublicKeyFromCNGBlob(pubKeyBytes)
	if err != nil {
		return nil, err
	}

	return pubKey, nil
}

func PluginEncodeMakeCredentialResponse(decodedResponse *WinHelloMakeCredentialResponse) ([]byte, error) {
	if err := requireWebAuthn(procWebAuthNEncodeMakeCredentialResponse); err != nil {
		return nil, err
	}

	pCredAttestation := new(_WEBAUTHN_CREDENTIAL_ATTESTATION)
	pCredAttestation.DwVersion = currVer.credentialAttestation

	if decodedResponse == nil || decodedResponse.AuthenticatorMakeCredentialResponse == nil {
		return nil, errors.New("invalid make credential response")
	}

	format := decodedResponse.Format
	if format == "" {
		format = attestation.AttestationStatementFormatIdentifierNone
	}

	formatType, err := windows.UTF16PtrFromString(string(format))
	if err != nil {
		return nil, err
	}

	pCredAttestation.PwszFormatType = formatType

	// Authenticator data
	if decodedResponse.AuthDataRaw != nil {
		pCredAttestation.CbAuthenticatorData = uint32(len(decodedResponse.AuthDataRaw))
		pCredAttestation.PbAuthenticatorData = unsafe.SliceData(decodedResponse.AuthDataRaw)
	}

	// CBOR attestation information
	if format == attestation.AttestationStatementFormatIdentifierNone || decodedResponse.AttestationStatement == nil {
		pCredAttestation.DwAttestationDecodeType = uint32(WinHelloAttestationDecodeNone)
	} else {
		encMode, _ := cbor.CTAP2EncOptions().EncMode()

		attStt, err := encMode.Marshal(decodedResponse.AttestationStatement)
		if err != nil {
			return nil, err
		}

		pCredAttestation.CbAttestation = uint32(len(attStt))
		pCredAttestation.PbAttestation = unsafe.SliceData(attStt)
		pCredAttestation.DwAttestationDecodeType = uint32(WinHelloAttestationDecodeCommon)

		var commonAttestation *_WEBAUTHN_COMMON_ATTESTATION

		if att, ok := decodedResponse.PackedAttestationStatementFormat(); ok {
			x509Chain := make([]_WEBAUTHN_X5C, len(att.X509Chain))
			for i, x5c := range att.X509Chain {
				x509Chain[i] = _WEBAUTHN_X5C{
					CbData: uint32(len(x5c)),
					PbData: unsafe.SliceData(x5c),
				}
			}

			commonAttestation = &_WEBAUTHN_COMMON_ATTESTATION{
				DwVersion:   currVer.commonAttestation,
				LAlg:        int32(att.Algorithm),
				CbSignature: uint32(len(att.Signature)),
				PbSignature: unsafe.SliceData(att.Signature),
				CX5c:        uint32(len(x509Chain)),
				PX5c:        unsafe.SliceData(x509Chain),
			}
		}

		if att, ok := decodedResponse.FIDOU2FAttestationStatementFormat(); ok {
			x509Chain := make([]_WEBAUTHN_X5C, len(att.X509Chain))
			for i, x5c := range att.X509Chain {
				x509Chain[i] = _WEBAUTHN_X5C{
					CbData: uint32(len(x5c)),
					PbData: unsafe.SliceData(x5c),
				}
			}

			commonAttestation = &_WEBAUTHN_COMMON_ATTESTATION{
				DwVersion:   currVer.commonAttestation,
				LAlg:        int32(cose.AlgorithmES256),
				CbSignature: uint32(len(att.Signature)),
				PbSignature: unsafe.SliceData(att.Signature),
				CX5c:        uint32(len(x509Chain)),
				PX5c:        unsafe.SliceData(x509Chain),
			}
		}

		if att, ok := decodedResponse.TPMAttestationStatementFormat(); ok {
			version, err := windows.UTF16PtrFromString(att.Version)
			if err != nil {
				return nil, fmt.Errorf("TPM version: %w", err)
			}

			x509Chain := make([]_WEBAUTHN_X5C, len(att.X509Chain))
			for i, x5c := range att.X509Chain {
				x509Chain[i] = _WEBAUTHN_X5C{
					CbData: uint32(len(x5c)),
					PbData: unsafe.SliceData(x5c),
				}
			}

			commonAttestation = &_WEBAUTHN_COMMON_ATTESTATION{
				DwVersion:   currVer.commonAttestation,
				LAlg:        int32(att.Algorithm),
				CbSignature: uint32(len(att.Signature)),
				PbSignature: unsafe.SliceData(att.Signature),
				CX5c:        uint32(len(x509Chain)),
				PX5c:        unsafe.SliceData(x509Chain),
				PwszVer:     version,
				CbCertInfo:  uint32(len(att.CertInfo)),
				PbCertInfo:  unsafe.SliceData(att.CertInfo),
				CbPubArea:   uint32(len(att.PubArea)),
				PbPubArea:   unsafe.SliceData(att.PubArea),
			}
		}

		pCredAttestation.PvAttestationDecode = (*byte)(unsafe.Pointer(commonAttestation))
	}

	// The Credential ID bytes extracted from the Authenticator Data.
	if decodedResponse.AuthData != nil && decodedResponse.AuthData.AttestedCredentialData != nil {
		pCredAttestation.CbCredentialId = uint32(len(decodedResponse.AuthData.AttestedCredentialData.CredentialID))
		pCredAttestation.PbCredentialId = unsafe.SliceData(decodedResponse.AuthData.AttestedCredentialData.CredentialID)
	}
	// Fallback
	if decodedResponse.CredentialID != nil {
		pCredAttestation.CbCredentialId = uint32(len(decodedResponse.CredentialID))
		pCredAttestation.PbCredentialId = unsafe.SliceData(decodedResponse.CredentialID)
	}

	var (
		cbResp uint32
		pbResp *byte
	)

	r1, _, _ := procWebAuthNEncodeMakeCredentialResponse.Call(
		uintptr(unsafe.Pointer(pCredAttestation)),
		uintptr(unsafe.Pointer(&cbResp)),
		uintptr(unsafe.Pointer(&pbResp)),
	)
	if hr := windows.Handle(r1); hr != windows.S_OK {
		return nil, windows.Errno(hr)
	}

	defer windows.CoTaskMemFree(unsafe.Pointer(pbResp))

	return bytes.Clone(unsafe.Slice(pbResp, cbResp)), nil
}

func PluginDecodeMakeCredentialRequest(encodedRequest []byte) (*MakeCredentialRequest, error) {
	if err := requireWebAuthn(procWebAuthNDecodeMakeCredentialRequest, procWebAuthNFreeDecodedMakeCredentialRequest); err != nil {
		return nil, err
	}

	var decodedRequest *_WEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST

	r1, _, _ := procWebAuthNDecodeMakeCredentialRequest.Call(
		uintptr(len(encodedRequest)),
		uintptr(unsafe.Pointer(unsafe.SliceData(encodedRequest))),
		uintptr(unsafe.Pointer(&decodedRequest)),
	)
	if hr := windows.Handle(r1); hr != windows.S_OK {
		return nil, windows.Errno(hr)
	}

	defer procWebAuthNFreeDecodedMakeCredentialRequest.Call(uintptr(unsafe.Pointer(decodedRequest))) //nolint:errcheck // Native function returns void.

	return decodedRequest.ToMakeCredentialRequest()
}

func PluginDecodeGetAssertionRequest(encodedRequest []byte) (*CTAPCBORGetAssertionRequest, error) {
	if err := requireWebAuthn(procWebAuthNDecodeGetAssertionRequest, procWebAuthNFreeDecodedGetAssertionRequest); err != nil {
		return nil, err
	}

	var decodedRequest *_WEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST

	r1, _, _ := procWebAuthNDecodeGetAssertionRequest.Call(
		uintptr(len(encodedRequest)),
		uintptr(unsafe.Pointer(unsafe.SliceData(encodedRequest))),
		uintptr(unsafe.Pointer(&decodedRequest)),
	)
	if hr := windows.Handle(r1); hr != windows.S_OK {
		return nil, windows.Errno(hr)
	}

	defer procWebAuthNFreeDecodedGetAssertionRequest.Call(uintptr(unsafe.Pointer(decodedRequest))) //nolint:errcheck // Native function returns void.

	return decodedRequest.ToGetAssertionRequest()
}

func PluginEncodeGetAssertionResponse(decodedResponse *CTAPCBORGetAssertionResponse) ([]byte, error) {
	if err := requireWebAuthn(procWebAuthNEncodeGetAssertionResponse); err != nil {
		return nil, err
	}

	pGetAssertionResponse, err := currVer.pluginAssertionResponse(decodedResponse)
	if err != nil {
		return nil, err
	}

	var (
		cbResp uint32
		pbResp *byte
	)

	r1, _, _ := procWebAuthNEncodeGetAssertionResponse.Call(
		uintptr(unsafe.Pointer(pGetAssertionResponse)),
		uintptr(unsafe.Pointer(&cbResp)),
		uintptr(unsafe.Pointer(&pbResp)),
	)
	if hr := windows.Errno(uint32(r1)); hr != 0 {
		return nil, hr
	}

	defer windows.CoTaskMemFree(unsafe.Pointer(pbResp))

	return bytes.Clone(unsafe.Slice(pbResp, cbResp)), nil
}

func (v *currentVersion) pluginAssertionResponse(decodedResponse *CTAPCBORGetAssertionResponse) (*_WEBAUTHN_CTAPCBOR_GET_ASSERTION_RESPONSE, error) {
	if decodedResponse == nil || decodedResponse.WinHelloGetAssertionResponse == nil || decodedResponse.AuthenticatorGetAssertionResponse == nil {
		return nil, errors.New("invalid get assertion response")
	}

	typ, err := windows.UTF16PtrFromString(string(decodedResponse.Credential.Type))
	if err != nil {
		return nil, fmt.Errorf("credential type: %w", err)
	}

	pGetAssertionResponse := new(_WEBAUTHN_CTAPCBOR_GET_ASSERTION_RESPONSE)

	pGetAssertionResponse.WebAuthNAssertion = _WEBAUTHN_ASSERTION{
		DwVersion:           v.assertion,
		CbAuthenticatorData: uint32(len(decodedResponse.AuthDataRaw)),
		PbAuthenticatorData: unsafe.SliceData(decodedResponse.AuthDataRaw),
		CbSignature:         uint32(len(decodedResponse.Signature)),
		PbSignature:         unsafe.SliceData(decodedResponse.Signature),
		Credential: _WEBAUTHN_CREDENTIAL{
			DwVersion:          v.credential,
			CbId:               uint32(len(decodedResponse.Credential.ID)),
			PbId:               unsafe.SliceData(decodedResponse.Credential.ID),
			PwszCredentialType: typ,
		},
		Extensions:                   _WEBAUTHN_EXTENSIONS{},
		CbCredLargeBlob:              uint32(len(decodedResponse.CredLargeBlob)),
		PbCredLargeBlob:              unsafe.SliceData(decodedResponse.CredLargeBlob),
		DwCredLargeBlobStatus:        uint32(decodedResponse.CredLargeBlobStatus),
		DwUsedTransport:              transportsToFlags(decodedResponse.UsedTransport),
		CbClientDataJSON:             uint32(len(decodedResponse.ClientDataJSON)),
		PbClientDataJSON:             unsafe.SliceData(decodedResponse.ClientDataJSON),
		CbAuthenticationResponseJSON: uint32(len(decodedResponse.AuthenticationResponseJSON)),
		PbAuthenticationResponseJSON: unsafe.SliceData(decodedResponse.AuthenticationResponseJSON),
	}

	base := decodedResponse.AuthenticatorGetAssertionResponse

	user := decodedResponse.UserInformation
	if user == nil {
		user = base.User
	}

	if user != nil {
		info, err := v.userInformation(*user)
		if err != nil {
			return nil, err
		}

		pGetAssertionResponse.PUserInformation = info
		pGetAssertionResponse.WebAuthNAssertion.CbUserId = info.CbId
		pGetAssertionResponse.WebAuthNAssertion.PbUserId = info.PbId
	}

	if decodedResponse.hmacSecret != nil {
		pGetAssertionResponse.WebAuthNAssertion.PHmacSecret = &_WEBAUTHN_HMAC_SECRET_SALT{
			CbFirst:  uint32(len(decodedResponse.hmacSecret.First)),
			PbFirst:  unsafe.SliceData(decodedResponse.hmacSecret.First),
			CbSecond: uint32(len(decodedResponse.hmacSecret.Second)),
			PbSecond: unsafe.SliceData(decodedResponse.hmacSecret.Second),
		}
	}

	count := decodedResponse.NumberOfCredentials
	if count == 0 {
		count = base.NumberOfCredentials
	}

	if count > math.MaxUint32 {
		return nil, errors.New("number of credentials exceeds DWORD")
	}

	pGetAssertionResponse.DwNumberOfCredentials = uint32(count)

	selected := decodedResponse.UserSelected
	if selected == 0 && base.UserSelected {
		selected = 1
	}

	if selected < -1 || selected > 1 {
		return nil, errors.New("UserSelected must be -1, 0 or 1")
	}

	pGetAssertionResponse.LUserSelected = int32(selected)

	key := decodedResponse.LargeBlobKey
	if key == nil {
		key = base.LargeBlobKey
	}

	pGetAssertionResponse.CbLargeBlobKey = uint32(len(key))
	pGetAssertionResponse.PbLargeBlobKey = unsafe.SliceData(key)

	outputs := decodedResponse.UnsignedExtensionOutputsRaw
	if outputs == nil && base.UnsignedExtensionOutputs != nil {
		encMode, _ := cbor.CTAP2EncOptions().EncMode()

		outputs, err = encMode.Marshal(base.UnsignedExtensionOutputs)
		if err != nil {
			return nil, err
		}
	}

	pGetAssertionResponse.CbUnsignedExtensionOutputs = uint32(len(outputs))
	pGetAssertionResponse.PbUnsignedExtensionOutputs = unsafe.SliceData(outputs)

	return pGetAssertionResponse, nil
}
