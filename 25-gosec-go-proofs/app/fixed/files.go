package docs

import "os"

// ReadDoc returns a document from the docs folder. os.Root (Go 1.24) refuses any path,
// symlink or ".." that would leave the folder.
func ReadDoc(base, name string) ([]byte, error) {
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(name)
}
