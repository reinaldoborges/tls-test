package report

import (
	"fmt"
	"os"
)

// Export creates the requested file, or replaces it only when overwrite is true.
func Export(path, content string, overwrite bool) error {
	flags := os.O_WRONLY | os.O_CREATE
	if !overwrite {
		flags |= os.O_EXCL
	}
	file, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return fmt.Errorf("open report: %w", err)
	}
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return fmt.Errorf("secure report permissions: %w", err)
	}
	if overwrite {
		if err := file.Truncate(0); err != nil {
			file.Close()
			return fmt.Errorf("truncate report: %w", err)
		}
	}
	_, writeErr := file.WriteString(content)
	closeErr := file.Close()
	if writeErr != nil {
		return fmt.Errorf("write report: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close report: %w", closeErr)
	}
	return nil
}
