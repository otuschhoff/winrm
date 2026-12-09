package winrm

import (
	"encoding/base64"
	"encoding/binary"
	"unicode/utf16"
)

// Powershell wraps a PowerShell script
// and prepares it for execution by the winrm client
func Powershell(psCmd string) string {
	// Disable unnecessary progress bars which considered as stderr.
	psCmd = "$ProgressPreference = 'SilentlyContinue';" + psCmd

	// Encode string to UTF-16LE without BOM, then base64-encode for powershell.exe.
	encoded := encodeUTF16LE(psCmd)
	psCmd = base64.StdEncoding.EncodeToString(encoded)

	// Specify powershell.exe to run encoded command
	return "powershell.exe -EncodedCommand " + psCmd
}

const utf16CodeUnitBytes = 2

func encodeUTF16LE(s string) []byte {
	codeUnits := utf16.Encode([]rune(s))
	buf := make([]byte, len(codeUnits)*utf16CodeUnitBytes)
	for i, u := range codeUnits {
		binary.LittleEndian.PutUint16(buf[i*utf16CodeUnitBytes:], u)
	}
	return buf
}
