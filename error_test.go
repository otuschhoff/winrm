package winrm

import (
	"errors"
	"testing"
)

func TestError(t *testing.T) {
	err := winrmError{
		message: "Some test error",
	}
	same := errors.New("Some test error")
	func(err, same error) {
		var wErr winrmError
		if !errors.As(err, &wErr) {
			t.Fatal("expected errors.As to match winrmError")
		}
		if wErr.Error() != same.Error() {
			t.Fatalf("Error() = %q, want %q", wErr.Error(), same.Error())
		}
	}(err, same)
}
