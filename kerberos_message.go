package winrm

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"mime"
	"strconv"
	"strings"
)

const (
	kerberosEncryptedProtocol      = "application/HTTP-SPNEGO-session-encrypted"
	kerberosMultipartBoundary      = "Encrypted Boundary"
	kerberosSOAPContentType        = soapXMLContentType
	kerberosEncryptedContentType   = `multipart/encrypted;protocol="` + kerberosEncryptedProtocol + `";boundary="` + kerberosMultipartBoundary + `"`
	kerberosMaxWrapOverhead        = 256
	kerberosMaxMetadataSize        = 4096
	kerberosSealMetadataReserve    = 256
	kerberosGSSLengthPrefixSize    = 4
	kerberosMinEncryptedStreamSize = kerberosGSSLengthPrefixSize + 1
	kerberosStreamMarkerHeader     = "Content-Type: application/octet-stream\r\n"
	kerberosMultipartStreamMarker  = "\t" + kerberosStreamMarkerHeader
	kerberosDefaultMarkerStr       = "--" + kerberosMultipartBoundary
	kerberosSealHeaderPrefix       = kerberosDefaultMarkerStr + "\r\n\tContent-Type: " + kerberosEncryptedProtocol + "\r\n\tOriginalContent: type=" + kerberosSOAPContentType + ";Length="
	kerberosSealHeaderMid          = "\r\n" + kerberosDefaultMarkerStr + "\r\n" + kerberosMultipartStreamMarker
	kerberosSealFooter             = kerberosDefaultMarkerStr + "--\r\n"
)

type kerberosMessageFramer struct {
	maxPlaintextSize int
}

type kerberosMessageProtector interface {
	wrap(message []byte) (header, payload []byte, err error)
	unwrap(header, payload []byte) ([]byte, error)
}

func newKerberosMessageFramer(maxPlaintextSize int) (*kerberosMessageFramer, error) {
	if maxPlaintextSize <= 0 {
		return nil, errors.New("Kerberos plaintext size limit must be positive")
	}
	maxInt := int(^uint(0) >> 1)
	if maxPlaintextSize > maxInt-kerberosMaxWrapOverhead-kerberosMaxMetadataSize {
		return nil, errors.New("Kerberos plaintext size limit is too large")
	}
	return &kerberosMessageFramer{maxPlaintextSize: maxPlaintextSize}, nil
}

func (framer *kerberosMessageFramer) seal(message []byte, protector kerberosMessageProtector) (string, []byte, error) {
	if protector == nil {
		return "", nil, errors.New("Kerberos message protector is required")
	}
	if len(message) > framer.maxPlaintextSize {
		return "", nil, fmt.Errorf("Kerberos plaintext length %d exceeds limit %d", len(message), framer.maxPlaintextSize)
	}
	header, payload, err := protector.wrap(message)
	if err != nil {
		return "", nil, err
	}
	if len(header)+len(payload) > len(message)+kerberosMaxWrapOverhead {
		return "", nil, errors.New("wrapped Kerberos token exceeds overhead limit")
	}

	if len(header) > kerberosMaxWrapOverhead {
		return "", nil, fmt.Errorf("wrapped Kerberos header length %d exceeds limit %d", len(header), kerberosMaxWrapOverhead)
	}

	var body bytes.Buffer
	body.Grow(len(kerberosSealHeaderPrefix) + len(kerberosSealHeaderMid) + kerberosGSSLengthPrefixSize + len(header) + len(payload) + len(kerberosSealFooter) + kerberosSealMetadataReserve)
	body.WriteString(kerberosSealHeaderPrefix)
	const decimalBase = 10
	var lenBuf [20]byte
	body.Write(strconv.AppendInt(lenBuf[:0], int64(len(message)), decimalBase))
	body.WriteString(kerberosSealHeaderMid)
	var headerLenPrefix [kerberosGSSLengthPrefixSize]byte
	binary.LittleEndian.PutUint32(headerLenPrefix[:], uint32(len(header))) //nolint:gosec // length is bounded by kerberosMaxWrapOverhead above.
	body.Write(headerLenPrefix[:])
	body.Write(header)
	body.Write(payload)
	body.WriteString(kerberosSealFooter)

	return kerberosEncryptedContentType, body.Bytes(), nil
}

func (framer *kerberosMessageFramer) open(contentType string, body []byte, protector kerberosMessageProtector) ([]byte, error) {
	if protector == nil {
		return nil, errors.New("Kerberos message protector is required")
	}
	boundary, err := validateKerberosOpenHeader(contentType, len(body), framer.maxPlaintextSize)
	if err != nil {
		return nil, err
	}

	marker := []byte("--" + boundary)
	streamDelimiter := append(append([]byte(nil), marker...), []byte("\r\n"+kerberosMultipartStreamMarker)...)
	metadata, encryptedStream, hasClosingBoundary, found := splitKerberosEncryptedBody(body, streamDelimiter, boundary)
	if !found || len(metadata) > kerberosMaxMetadataSize {
		return nil, errors.New("invalid Kerberos multipart metadata")
	}
	if !hasClosingBoundary {
		return nil, errors.New("Kerberos multipart terminal boundary is missing")
	}
	if len(encryptedStream) < kerberosMinEncryptedStreamSize {
		return nil, errors.New("Kerberos encrypted stream is truncated")
	}

	expectedLength, err := parseKerberosMetadata(metadata, marker, framer.maxPlaintextSize)
	if err != nil {
		return nil, err
	}
	headerLength := uint64(binary.LittleEndian.Uint32(encryptedStream[:kerberosGSSLengthPrefixSize]))
	if headerLength == 0 || headerLength > kerberosMaxWrapOverhead {
		return nil, fmt.Errorf("Kerberos security header length %d is invalid", headerLength)
	}
	headerEnd := uint64(kerberosGSSLengthPrefixSize) + headerLength
	if headerEnd > uint64(len(encryptedStream)) {
		return nil, errors.New("Kerberos encrypted stream is truncated")
	}
	message, err := protector.unwrap(encryptedStream[kerberosGSSLengthPrefixSize:headerEnd], encryptedStream[headerEnd:])
	if err != nil {
		return nil, err
	}
	if len(message) != expectedLength {
		return nil, fmt.Errorf("Kerberos plaintext length %d does not match declared length %d", len(message), expectedLength)
	}
	return message, nil
}

func validateKerberosOpenHeader(contentType string, bodyLen, maxPlaintextSize int) (string, error) {
	mediaType, parameters, err := mime.ParseMediaType(contentType)
	if err != nil {
		return "", fmt.Errorf("parse Kerberos response content type: %w", err)
	}
	if !strings.EqualFold(mediaType, "multipart/encrypted") {
		return "", fmt.Errorf("unexpected Kerberos response media type %q", mediaType)
	}
	if !strings.EqualFold(parameters["protocol"], kerberosEncryptedProtocol) {
		return "", fmt.Errorf("unexpected Kerberos response protocol %q", parameters["protocol"])
	}
	boundary := parameters["boundary"]
	if boundary == "" {
		return "", errors.New("Kerberos response boundary is missing")
	}
	if !validKerberosBoundary(boundary) {
		return "", errors.New("Kerberos response boundary is invalid")
	}
	if bodyLen > maxPlaintextSize+kerberosMaxWrapOverhead+kerberosMaxMetadataSize {
		return "", fmt.Errorf("Kerberos response length %d exceeds configured limit", bodyLen)
	}
	return boundary, nil
}

func splitKerberosEncryptedBody(body, streamMarker []byte, boundary string) ([]byte, []byte, bool, bool) {
	metadata, stream, found := bytes.Cut(body, streamMarker)
	if !found {
		return nil, nil, false, false
	}
	terminalBoundary := []byte("--" + boundary + "--\r\n")
	if bytes.HasSuffix(stream, terminalBoundary) {
		return metadata, stream[:len(stream)-len(terminalBoundary)], true, true
	}
	if end := bytes.LastIndex(stream, terminalBoundary); end >= 0 {
		return metadata, stream[:end], true, true
	}
	return metadata, stream, false, true
}

func validKerberosBoundary(boundary string) bool {
	if boundary == "" || len(boundary) > 70 || boundary[len(boundary)-1] == ' ' {
		return false
	}
	for index := range len(boundary) {
		if boundary[index] < 0x20 || boundary[index] > 0x7e {
			return false
		}
	}
	return true
}

func parseKerberosMetadata(metadata, marker []byte, maxPlaintextSize int) (int, error) {
	metadata = bytes.TrimSuffix(metadata, []byte("\r\n"))
	lines := bytes.Split(metadata, []byte("\r\n"))
	if len(lines) != 3 || !bytes.Equal(lines[0], marker) {
		return 0, errors.New("invalid Kerberos multipart metadata")
	}
	contentType, ok := cutKerberosHeader(lines[1], "Content-Type")
	if !ok || !strings.EqualFold(contentType, kerberosEncryptedProtocol) {
		return 0, errors.New("invalid Kerberos multipart protocol header")
	}
	originalContent, ok := cutKerberosHeader(lines[2], "OriginalContent")
	if !ok {
		return 0, errors.New("Kerberos OriginalContent header is missing")
	}
	const typePrefix = "type="
	lengthSeparator := strings.Index(originalContent, ";Length=")
	if !strings.HasPrefix(originalContent, typePrefix) || lengthSeparator < len(typePrefix) || strings.Contains(originalContent[lengthSeparator+1:], ";Length=") {
		return 0, errors.New("invalid Kerberos OriginalContent header")
	}
	originalMediaType, parameters, err := mime.ParseMediaType(originalContent[len(typePrefix):lengthSeparator])
	if err != nil || !strings.EqualFold(originalMediaType, "application/soap+xml") || !strings.EqualFold(parameters["charset"], "UTF-8") || len(parameters) != 1 {
		return 0, errors.New("invalid Kerberos OriginalContent media type")
	}
	if maxPlaintextSize <= 0 {
		return 0, errors.New("invalid Kerberos plaintext size limit")
	}
	length, err := strconv.ParseUint(originalContent[lengthSeparator+len(";Length="):], 10, 63)
	if err != nil || length > uint64(maxPlaintextSize) {
		return 0, errors.New("invalid Kerberos OriginalContent length")
	}
	return int(length), nil
}

func cutKerberosHeader(line []byte, name string) (string, bool) {
	prefix := "\t" + name + ": "
	if !bytes.HasPrefix(line, []byte(prefix)) {
		return "", false
	}
	return string(line[len(prefix):]), true
}
