package eventing

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// BookmarkEntry represents a single <Bookmark> element inside a Windows Event
// Log <BookmarkList>.
type BookmarkEntry struct {
	Channel   string
	RecordID  uint64
	IsCurrent bool
}

// BookmarkList holds the parsed entries and canonical XML of an MS-EVEN6
// <BookmarkList>...</BookmarkList> payload.
type BookmarkList struct {
	Entries []BookmarkEntry
	RawXML  string
}

type xmlBookmarkList struct {
	XMLName   xml.Name           `xml:"BookmarkList"`
	Bookmarks []xmlBookmarkEntry `xml:"Bookmark"`
}

type xmlBookmarkEntry struct {
	Channel   string `xml:"Channel,attr"`
	RecordID  string `xml:"RecordId,attr"`
	IsCurrent string `xml:"IsCurrent,attr"`
}

// ParseBookmark parses an MS-EVEN6 bookmark XML string (either a bare
const maxBookmarkXMLBytes = 1 << 20

// <BookmarkList>...</BookmarkList> or wrapped inside <w:Bookmark>...</w:Bookmark>)
// into a BookmarkList.
func ParseBookmark(raw string) (*BookmarkList, error) {
	if len(raw) > maxBookmarkXMLBytes {
		return nil, fmt.Errorf("bookmark XML size %d exceeds maximum %d bytes", len(raw), maxBookmarkXMLBytes)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty bookmark XML")
	}

	canonicalBytes, err := extractBookmarkBytes([]byte(trimmed))
	if err != nil {
		return nil, err
	}
	if len(canonicalBytes) == 0 {
		return nil, errors.New("bookmark XML does not contain a <BookmarkList> element")
	}

	var parsed xmlBookmarkList
	if err := xml.Unmarshal(canonicalBytes, &parsed); err != nil {
		return nil, fmt.Errorf("decode BookmarkList XML: %w", err)
	}

	entries := make([]BookmarkEntry, 0, len(parsed.Bookmarks))
	for i, item := range parsed.Bookmarks {
		entry, convErr := convertBookmarkEntry(i, item)
		if convErr != nil {
			return nil, convErr
		}
		entries = append(entries, entry)
	}
	return &BookmarkList{
		Entries: entries,
		RawXML:  string(canonicalBytes),
	}, nil
}

func convertBookmarkEntry(idx int, item xmlBookmarkEntry) (BookmarkEntry, error) {
	channel := strings.TrimSpace(item.Channel)
	if channel == "" {
		return BookmarkEntry{}, fmt.Errorf("bookmark entry %d: missing Channel attribute", idx)
	}
	recID, err := parseOptionalUint64(item.RecordID, "RecordId")
	if err != nil {
		return BookmarkEntry{}, fmt.Errorf("bookmark entry %d: %w", idx, err)
	}
	isCurrent := false
	if cur := strings.TrimSpace(item.IsCurrent); cur != "" {
		b, boolErr := strconv.ParseBool(cur)
		if boolErr != nil {
			return BookmarkEntry{}, fmt.Errorf("bookmark entry %d: parse IsCurrent %q: %w", idx, cur, boolErr)
		}
		isCurrent = b
	}
	return BookmarkEntry{
		Channel:   channel,
		RecordID:  recID,
		IsCurrent: isCurrent,
	}, nil
}

// ExtractBookmarkFromXML locates the first <BookmarkList>...</BookmarkList>
// element inside raw XML (such as a SOAP header, <w:Bookmark>, or PullResponse
// body) and returns its exact XML slice. Returns ("", nil) if no BookmarkList
// is present.
func ExtractBookmarkFromXML(raw []byte) (string, error) {
	b, err := extractBookmarkBytes(raw)
	if err != nil || len(b) == 0 {
		return "", err
	}
	return string(b), nil
}

func extractBookmarkBytes(raw []byte) ([]byte, error) {
	if len(raw) > maxBookmarkXMLBytes {
		return nil, fmt.Errorf("bookmark XML size %d exceeds maximum %d bytes", len(raw), maxBookmarkXMLBytes)
	}
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(raw), []byte{0xEF, 0xBB, 0xBF})
	if len(trimmed) == 0 {
		return nil, nil
	}

	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	for {
		startOffset := dec.InputOffset()
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("scan XML for BookmarkList: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "BookmarkList" {
			continue
		}
		return sliceSkippedElementBytes(dec, trimmed, startOffset)
	}
}

func sliceSkippedElementBytes(dec *xml.Decoder, trimmed []byte, startOffset int64) ([]byte, error) {
	if skipErr := dec.Skip(); skipErr != nil {
		return nil, fmt.Errorf("read XML element: %w", skipErr)
	}
	endOffset := dec.InputOffset()
	if startOffset < 0 || endOffset <= startOffset || int(endOffset) > len(trimmed) {
		return nil, errors.New("invalid XML element byte offsets")
	}
	slice := bytes.TrimSpace(trimmed[startOffset:endOffset])
	if idx := bytes.IndexByte(slice, '<'); idx > 0 {
		slice = slice[idx:]
	}
	out := make([]byte, len(slice))
	copy(out, slice)
	return out, nil
}

func sliceSkippedElement(dec *xml.Decoder, trimmed []byte, startOffset int64) (string, error) {
	b, err := sliceSkippedElementBytes(dec, trimmed, startOffset)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
