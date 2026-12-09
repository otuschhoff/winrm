package psrp

import (
	"fmt"
)

// ErrorRecord represents a decoded PowerShell ErrorRecord from an ERROR_RECORD
// or PIPELINE_STATE failure message.
type ErrorRecord struct {
	Message               string
	FullyQualifiedErrorID string
	Category              string
	CategoryActivity      string
	CategoryReason        string
	ScriptStackTrace      string
	ExceptionType         string
	Raw                   *PSObject
}

// Error implements the error interface.
func (e *ErrorRecord) Error() string {
	if e == nil {
		return "PowerShell error"
	}
	if e.Message != "" {
		if e.FullyQualifiedErrorID != "" {
			return fmt.Sprintf("%s (%s)", e.Message, e.FullyQualifiedErrorID)
		}
		return e.Message
	}
	if e.FullyQualifiedErrorID != "" {
		return e.FullyQualifiedErrorID
	}
	return "PowerShell error"
}

// DecodeErrorRecord extracts a structured ErrorRecord from a decoded CLIXML *PSObject.
func DecodeErrorRecord(obj *PSObject) *ErrorRecord {
	if obj == nil {
		return &ErrorRecord{}
	}
	rec := &ErrorRecord{
		FullyQualifiedErrorID: obj.StringProperty("FullyQualifiedErrorId"),
		ScriptStackTrace:      obj.StringProperty("ErrorDetails_ScriptStackTrace"),
		CategoryActivity:      obj.StringProperty("ErrorCategory_Activity"),
		CategoryReason:        obj.StringProperty("ErrorCategory_Reason"),
		Category:              obj.StringProperty("ErrorCategory_Message"),
		Message:               obj.StringProperty("ErrorDetails_Message"),
		Raw:                   obj,
	}
	if rec.ScriptStackTrace == "" {
		rec.ScriptStackTrace = obj.StringProperty("ScriptStackTrace")
	}
	applyExceptionDetails(rec, obj)
	if rec.Message == "" {
		rec.Message = obj.ToString
	}
	return rec
}

func applyExceptionDetails(rec *ErrorRecord, obj *PSObject) {
	exVal, ok := obj.Property("Exception")
	if !ok {
		return
	}
	exObj, isObj := exVal.(*PSObject)
	if !isObj || exObj == nil {
		return
	}
	if rec.Message == "" {
		rec.Message = exObj.StringProperty("Message")
	}
	if rec.Message == "" {
		rec.Message = exObj.ToString
	}
	if len(exObj.TypeNames) > 0 {
		rec.ExceptionType = exObj.TypeNames[0]
	}
}

// ProgressRecord represents a decoded PowerShell PROGRESS_RECORD message.
type ProgressRecord struct {
	ActivityID        int64
	ParentActivityID  int64
	Activity          string
	StatusDescription string
	CurrentOperation  string
	PercentComplete   int64
	SecondsRemaining  int64
	RecordType        string
}

// DecodeProgressRecord extracts a ProgressRecord from a decoded CLIXML *PSObject.
func DecodeProgressRecord(obj *PSObject) *ProgressRecord {
	if obj == nil {
		return &ProgressRecord{}
	}
	rec := &ProgressRecord{
		Activity:          obj.StringProperty("Activity"),
		StatusDescription: obj.StringProperty("StatusDescription"),
		CurrentOperation:  obj.StringProperty("CurrentOperation"),
		RecordType:        obj.StringProperty("Type"),
	}
	if v, ok := obj.IntProperty("ActivityId"); ok {
		rec.ActivityID = v
	}
	if v, ok := obj.IntProperty("ParentActivityId"); ok {
		rec.ParentActivityID = v
	}
	if v, ok := obj.IntProperty("PercentComplete"); ok {
		rec.PercentComplete = v
	}
	if v, ok := obj.IntProperty("SecondsRemaining"); ok {
		rec.SecondsRemaining = v
	}
	return rec
}

// InformationRecord represents a decoded PowerShell INFORMATION_RECORD message.
type InformationRecord struct {
	Message  string
	Source   string
	Tags     []string
	Computer string
	User     string
	Raw      *PSObject
}

// DecodeInformationRecord extracts an InformationRecord from a decoded CLIXML *PSObject.
func DecodeInformationRecord(obj *PSObject) *InformationRecord {
	if obj == nil {
		return &InformationRecord{}
	}
	rec := &InformationRecord{
		Message:  obj.StringProperty("MessageData"),
		Source:   obj.StringProperty("Source"),
		Computer: obj.StringProperty("Computer"),
		User:     obj.StringProperty("User"),
		Raw:      obj,
	}
	if tagsVal, ok := obj.Property("Tags"); ok {
		if tagsObj, isObj := tagsVal.(*PSObject); isObj && tagsObj != nil {
			for _, item := range tagsObj.List {
				if s, isStr := item.(string); isStr {
					rec.Tags = append(rec.Tags, s)
				}
			}
		}
	}
	return rec
}

// CommandMetadata describes a remote cmdlet/function returned by GET_COMMAND_METADATA.
type CommandMetadata struct {
	Name        string
	CommandType string
	Parameters  []string
}

// DecodeCommandMetadata extracts CommandMetadata from a decoded CLIXML *PSObject.
func DecodeCommandMetadata(obj *PSObject) CommandMetadata {
	if obj == nil {
		return CommandMetadata{}
	}
	meta := CommandMetadata{
		Name:        obj.StringProperty("Name"),
		CommandType: obj.StringProperty("CommandType"),
	}
	if paramsVal, ok := obj.Property("Parameters"); ok {
		if paramsObj, isObj := paramsVal.(*PSObject); isObj && paramsObj != nil {
			meta.Parameters = sortedMapKeys(paramsObj.Dictionary)
		}
	}
	return meta
}
