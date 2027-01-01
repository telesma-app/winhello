package winhello

import (
	"errors"
	"fmt"
	"math"
	"time"
	"unsafe"

	"github.com/telesma-app/ctap/credential"
	"golang.org/x/sys/windows"
)

func timeoutMilliseconds(d time.Duration) (uint32, error) {
	if d < 0 || d > math.MaxUint32*time.Millisecond {
		return 0, errors.New("timeout must be between 0 and 4294967295 milliseconds")
	}
	// Round up so a positive duration never selects the platform default.
	return uint32((d + time.Millisecond - 1) / time.Millisecond), nil
}

func optionalUTF16(s string) (*uint16, error) {
	if s == "" {
		return nil, nil
	}

	return windows.UTF16PtrFromString(s)
}

func utf16List[S ~string](values []S) (**uint16, error) {
	if len(values) == 0 {
		return nil, nil
	}

	ptrs := make([]*uint16, len(values))
	for i, s := range values {
		p, err := windows.UTF16PtrFromString(string(s))
		if err != nil {
			return nil, fmt.Errorf("element %d: %w", i, err)
		}

		ptrs[i] = p
	}

	return unsafe.SliceData(ptrs), nil
}

func (v *currentVersion) credentialList(descriptors []credential.PublicKeyCredentialDescriptor) (*_WEBAUTHN_CREDENTIAL_LIST, error) {
	if len(descriptors) == 0 {
		return nil, nil
	}

	entries := make([]*_WEBAUTHN_CREDENTIAL_EX, len(descriptors))
	for i, desc := range descriptors {
		typ, err := windows.UTF16PtrFromString(string(desc.Type))
		if err != nil {
			return nil, fmt.Errorf("credential %d type: %w", i, err)
		}

		entries[i] = &_WEBAUTHN_CREDENTIAL_EX{
			DwVersion:          v.credentialEx,
			CbId:               uint32(len(desc.ID)),
			PbId:               unsafe.SliceData(desc.ID),
			PwszCredentialType: typ,
			DwTransports:       transportsToFlags(desc.Transports),
		}
	}

	return &_WEBAUTHN_CREDENTIAL_LIST{
		CCredentials:  uint32(len(entries)),
		PpCredentials: unsafe.SliceData(entries),
	}, nil
}

func (v *currentVersion) userInformation(user credential.PublicKeyCredentialUserEntity) (*_WEBAUTHN_USER_ENTITY_INFORMATION, error) {
	name, err := windows.UTF16PtrFromString(user.Name)
	if err != nil {
		return nil, fmt.Errorf("user name: %w", err)
	}

	displayName, err := windows.UTF16PtrFromString(user.DisplayName)
	if err != nil {
		return nil, fmt.Errorf("user display name: %w", err)
	}

	icon, err := windows.UTF16PtrFromString(user.Icon)
	if err != nil {
		return nil, fmt.Errorf("user icon: %w", err)
	}

	return &_WEBAUTHN_USER_ENTITY_INFORMATION{
		DwVersion:       v.userEntityInformation,
		CbId:            uint32(len(user.ID)),
		PbId:            unsafe.SliceData(user.ID),
		PwszName:        name,
		PwszDisplayName: displayName,
		PwszIcon:        icon,
	}, nil
}

func (v *currentVersion) rpInformation(rp credential.PublicKeyCredentialRpEntity) (*_WEBAUTHN_RP_ENTITY_INFORMATION, error) {
	id, err := windows.UTF16PtrFromString(rp.ID)
	if err != nil {
		return nil, fmt.Errorf("RP ID: %w", err)
	}

	name, err := windows.UTF16PtrFromString(rp.Name)
	if err != nil {
		return nil, fmt.Errorf("RP name: %w", err)
	}

	return &_WEBAUTHN_RP_ENTITY_INFORMATION{
		DwVersion: v.rpEntityInformation,
		PwszId:    id,
		PwszName:  name,
	}, nil
}
