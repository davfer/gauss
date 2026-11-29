package gauss

// Authentication Method Reference (AMR) values registered in the IANA "Authentication Method Reference Values" Registry.
// Reference: RFC 8176, Section 2
const (
	// AMRPwd indicates Password authentication.
	AMRPwd = "pwd"

	// AMROtp indicates One-time password.
	AMROtp = "otp"

	// AMRMfa indicates Multiple-factor authentication.
	AMRMfa = "mfa"

	// AMRUser indicates User presence test.
	AMRUser = "user"

	// AMRHwk indicates Proof-of-possession of a hardware-secured key.
	AMRHwk = "hwk"

	// AMRSwk indicates Proof-of-possession of a software-secured key.
	AMRSwk = "swk"

	// AMRFace indicates Facial recognition biometric.
	AMRFace = "face"

	// AMRFpt indicates Fingerprint biometric.
	AMRFpt = "fpt"

	// AMRPin indicates Personal Identification Number.
	AMRPin = "pin"
)
