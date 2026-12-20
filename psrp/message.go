package psrp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// MessageHeaderLength is the fixed 40-byte MS-PSRP §2.2.1 message header size.
const MessageHeaderLength = 40

// Destination identifies the recipient of a PSRP message (MS-PSRP §2.2.1).
type Destination uint32

// MS-PSRP message destination values.
const (
	DestinationClient Destination = 0x00000001
	DestinationServer Destination = 0x00000002
)

// MessageType identifies the MS-PSRP §2.2.1 message type.
type MessageType uint32

// Core MS-PSRP message types (MS-PSRP §2.2.1).
const (
	MessageSessionCapability        MessageType = 0x00010002
	MessageInitRunspacePool         MessageType = 0x00010004
	MessagePublicKey                MessageType = 0x00010005
	MessageEncryptedSessionKey      MessageType = 0x00010006
	MessagePublicKeyRequest         MessageType = 0x00010007
	MessageConnectRunspacePool      MessageType = 0x00010008
	MessageSetMaxRunspaces          MessageType = 0x00021002
	MessageSetMinRunspaces          MessageType = 0x00021003
	MessageRunspaceAvailability     MessageType = 0x00021004
	MessageRunspacePoolState        MessageType = 0x00021005
	MessageCreatePipeline           MessageType = 0x00021006
	MessageGetAvailableRunspaces    MessageType = 0x00021007
	MessageUserEvent                MessageType = 0x00021008
	MessageApplicationPrivateData   MessageType = 0x00021009
	MessageGetCommandMetadata       MessageType = 0x0002100A
	MessageRunspacePoolHostCall     MessageType = 0x00021100
	MessageRunspacePoolHostResponse MessageType = 0x00021101
	MessagePipelineInput            MessageType = 0x00041002
	MessageEndOfPipelineInput       MessageType = 0x00041003
	MessagePipelineOutput           MessageType = 0x00041004
	MessageErrorRecord              MessageType = 0x00041005
	MessagePipelineState            MessageType = 0x00041006
	MessageDebugRecord              MessageType = 0x00041007
	MessageVerboseRecord            MessageType = 0x00041008
	MessageWarningRecord            MessageType = 0x00041009
	MessageProgressRecord           MessageType = 0x00041010
	MessageInformationRecord        MessageType = 0x00041011
	MessagePipelineHostCall         MessageType = 0x00041100
	MessagePipelineHostResponse     MessageType = 0x00041101
)

// Message represents a single MS-PSRP §2.2.1 message (40-byte header + UTF-8 CLIXML payload).
type Message struct {
	Destination    Destination
	Type           MessageType
	RunspacePoolID GUID
	PipelineID     GUID
	Data           []byte
}

const (
	msgDestEnd       = 4
	msgTypeEnd       = 8
	msgPoolIDEnd     = 24
	msgPipelineIDEnd = 40
)

// MarshalBinary serializes m into the 40-byte MS-PSRP wire header followed by Data.
func (m Message) MarshalBinary() ([]byte, error) {
	if m.Destination != DestinationClient && m.Destination != DestinationServer {
		return nil, fmt.Errorf("invalid PSRP destination %d", m.Destination)
	}
	if m.Type == 0 {
		return nil, errors.New("PSRP message type is required")
	}
	out := make([]byte, MessageHeaderLength+len(m.Data))
	binary.LittleEndian.PutUint32(out[0:msgDestEnd], uint32(m.Destination))
	binary.LittleEndian.PutUint32(out[msgDestEnd:msgTypeEnd], uint32(m.Type))
	rpBytes := m.RunspacePoolID.MarshalDotNet()
	plBytes := m.PipelineID.MarshalDotNet()
	copy(out[msgTypeEnd:msgPoolIDEnd], rpBytes[:])
	copy(out[msgPoolIDEnd:msgPipelineIDEnd], plBytes[:])
	copy(out[MessageHeaderLength:], m.Data)
	return out, nil
}

// DecodeMessage parses a 40-byte MS-PSRP wire header and payload, stripping any
// leading UTF-8 BOM from Data.
func DecodeMessage(raw []byte) (*Message, error) {
	if len(raw) < MessageHeaderLength {
		return nil, fmt.Errorf("truncated PSRP message: have %d bytes, need at least %d", len(raw), MessageHeaderLength)
	}
	dest := Destination(binary.LittleEndian.Uint32(raw[0:msgDestEnd]))
	if dest != DestinationClient && dest != DestinationServer {
		return nil, fmt.Errorf("invalid PSRP destination %d", dest)
	}
	msgType := MessageType(binary.LittleEndian.Uint32(raw[msgDestEnd:msgTypeEnd]))
	if msgType == 0 {
		return nil, errors.New("PSRP message type is zero")
	}
	rpID, err := UnmarshalDotNetGUID(raw[msgTypeEnd:msgPoolIDEnd])
	if err != nil {
		return nil, fmt.Errorf("decode RunspacePoolID: %w", err)
	}
	plID, err := UnmarshalDotNetGUID(raw[msgPoolIDEnd:msgPipelineIDEnd])
	if err != nil {
		return nil, fmt.Errorf("decode PipelineID: %w", err)
	}
	payload := bytes.TrimPrefix(raw[MessageHeaderLength:], []byte{0xEF, 0xBB, 0xBF})
	return &Message{
		Destination:    dest,
		Type:           msgType,
		RunspacePoolID: rpID,
		PipelineID:     plID,
		Data:           payload[:len(payload):len(payload)],
	}, nil
}
