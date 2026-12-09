// Package cimxml implements the DMTF DSP0227 / DSP0230 WS-CIM XML binding
// over WS-Management (github.com/otuschhoff/winrm/wsman).
package cimxml

import (
	"errors"
	"fmt"
	"strings"
)

// WS-Management CIM filter dialects (DSP0227 / MS-WSMV).
const (
	DialectWQL         = "http://schemas.microsoft.com/wbem/wsman/1/WQL"
	DialectCQL         = "http://schemas.dmtf.org/wbem/cql/1/dsp0202.pdf"
	DialectSelector    = "http://schemas.dmtf.org/wbem/wsman/1/wsman/SelectorFilter"
	DialectAssociation = "http://schemas.dmtf.org/wbem/wsman/1/cimbinding/associationFilter"

	DefaultNamespace = "root/cimv2"

	wmiResourcePrefix   = "http://schemas.microsoft.com/wbem/wsman/1/wmi/"
	wscimResourcePrefix = "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/"
)

// NormalizeNamespace normalizes a WMI/CIM namespace path (for example
// `root\cimv2` -> `root/cimv2`), stripping leading/trailing slashes and
// rejecting path traversal, empty segments, or control characters.
func NormalizeNamespace(namespace string) (string, error) {
	trimmed := strings.TrimSpace(namespace)
	if trimmed == "" {
		return DefaultNamespace, nil
	}
	replaced := strings.ReplaceAll(trimmed, `\`, "/")
	replaced = strings.Trim(replaced, "/")
	if replaced == "" {
		return DefaultNamespace, nil
	}
	for _, r := range replaced {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '\t' {
			return "", fmt.Errorf("invalid character %q in CIM namespace %q", r, namespace)
		}
	}
	parts := strings.Split(replaced, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid segment %q in CIM namespace %q", seg, namespace)
		}
	}
	return strings.Join(parts, "/"), nil
}

// ResourceURI constructs a Windows WinRM WMI ResourceURI for namespace and
// className (e.g. `http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service`).
// Empty namespace defaults to `root/cimv2`; empty className defaults to `*`.
func ResourceURI(namespace, className string) string {
	ns, err := NormalizeNamespace(namespace)
	if err != nil {
		ns = DefaultNamespace
	}
	cls := strings.TrimSpace(className)
	if cls == "" {
		cls = "*"
	}
	return wmiResourcePrefix + ns + "/" + cls
}

// WSCIMResourceURI constructs a DMTF standard WS-CIM ResourceURI for className.
func WSCIMResourceURI(className string) string {
	cls := strings.TrimSpace(className)
	if cls == "" {
		cls = "*"
	}
	return wscimResourcePrefix + cls
}

// MethodAction builds the WS-Management Action URI for invoking a CIM method.
func MethodAction(namespace, className, method string) string {
	return ResourceURI(namespace, className) + "/" + strings.TrimSpace(method)
}

// ParseResourceURI extracts the WMI namespace and class name from a Windows
// WMI or DMTF WS-CIM ResourceURI.
func ParseResourceURI(uri string) (string, string, error) {
	trimmed := strings.TrimSpace(uri)
	if trimmed == "" {
		return "", "", errors.New("empty ResourceURI")
	}
	if rest, ok := strings.CutPrefix(trimmed, wmiResourcePrefix); ok {
		rest = strings.Trim(rest, "/")
		idx := strings.LastIndexByte(rest, '/')
		if idx <= 0 || idx == len(rest)-1 {
			return "", "", fmt.Errorf("invalid WMI ResourceURI %q", uri)
		}
		return rest[:idx], rest[idx+1:], nil
	}
	if rest, ok := strings.CutPrefix(trimmed, wscimResourcePrefix); ok {
		cls := strings.Trim(rest, "/")
		if cls == "" {
			return "", "", fmt.Errorf("invalid WS-CIM ResourceURI %q", uri)
		}
		return "", cls, nil
	}
	idx := strings.LastIndexByte(trimmed, '/')
	if idx > 0 && idx < len(trimmed)-1 {
		return "", trimmed[idx+1:], nil
	}
	return "", trimmed, nil
}
