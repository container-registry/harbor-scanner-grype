package grype

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testDocument = `{"skipped": [{"a": [1, {"b": "]}"}]}, null], "items": [{"id": "x"}, {"id": "y"}], "name": "n", "last": {}}`

func decodeTestDocument(document string) (ids []string, err error) {
	err = decodeDocument(strings.NewReader(document), []string{"items", "name"}, func(d *json.Decoder, key string) error {
		if key != "items" {
			return skipValue(d)
		}
		return decodeArray(d, func(item struct{ ID string }) { ids = append(ids, item.ID) })
	})
	return ids, err
}

func TestDecodeDocument(t *testing.T) {
	ids, err := decodeTestDocument(testDocument + "\n")
	require.NoError(t, err)
	assert.Equal(t, []string{"x", "y"}, ids)
}

// An interrupted Syft or Grype can end with exit code 0, so nothing but the
// document itself shows that it is complete.
func TestDecodeDocument_EveryCutIsAnError(t *testing.T) {
	for length := range len(testDocument) {
		_, err := decodeTestDocument(testDocument[:length])
		require.Error(t, err, testDocument[:length])
	}
}

func TestDecodeDocument_Invalid(t *testing.T) {
	for name, document := range map[string]string{
		"whitespace only":     " \n",
		"text":                "no vulnerabilities found",
		"null":                "null",
		"array":               "[]",
		"empty object":        "{}",
		"missing key":         `{"items": []}`,
		"null items":          `{"items": null, "name": ""}`,
		"items not an array":  `{"items": {}, "name": ""}`,
		"item of wrong type":  `{"items": ["x"], "name": ""}`,
		"null item":           `{"items": [null], "name": ""}`,
		"key twice":           `{"items": [], "name": "", "items": []}`,
		"second document":     testDocument + testDocument,
		"text after document": testDocument + "x",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := decodeTestDocument(document)
			require.Error(t, err)
		})
	}
}

func TestDecodeFile(t *testing.T) {
	handle := func(d *json.Decoder, _ string) error { return skipValue(d) }
	require.NoError(t, decodeFile(writeFile(t, testDocument), nil, handle))
	require.ErrorContains(t, decodeFile(writeFile(t, ""), nil, handle), "the output is not a complete JSON document")
	require.ErrorIs(t, decodeFile("/does/not/exist", nil, handle), os.ErrNotExist)
}
