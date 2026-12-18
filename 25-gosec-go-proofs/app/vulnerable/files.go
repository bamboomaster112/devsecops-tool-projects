package docs

import (
	"os"
	"path/filepath"
)

// ReadDoc returns a document from the docs folder, e.g. ReadDoc("/srv/docs", "pricing.md").
func ReadDoc(base, name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(base, name))
}
