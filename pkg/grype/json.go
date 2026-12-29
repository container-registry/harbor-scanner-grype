package grype

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
)

// decodeFile is decodeDocument for the output file of a command.
func decodeFile(path string, required []string, handle func(d *json.Decoder, key string) error) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := decodeDocument(file, required, handle); err != nil {
		return fmt.Errorf("the output is not a complete JSON document: %w", err)
	}
	return nil
}

// decodeDocument reads an input that must be exactly one JSON object with all
// required keys. It calls handle for each key, and handle must read the value.
// It keeps no more than one token in memory.
func decodeDocument(r io.Reader, required []string, handle func(d *json.Decoder, key string) error) error {
	d := json.NewDecoder(r)
	if err := expect(d, '{'); err != nil {
		return err
	}
	var seen []string
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return err
		}
		// Token accepts only strings as keys.
		key, _ := token.(string)
		if slices.Contains(seen, key) {
			return fmt.Errorf("repeated key %q", key)
		}
		seen = append(seen, key)
		if err := handle(d, key); err != nil {
			return fmt.Errorf("key %q: %w", key, err)
		}
	}
	if err := expect(d, '}'); err != nil {
		return err
	}
	for _, key := range required {
		if !slices.Contains(seen, key) {
			return fmt.Errorf("missing key %q", key)
		}
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("content after the end")
	}
	return nil
}

// decodeArray reads an array and calls handle for each element. It keeps only
// one element in memory.
func decodeArray[T any](d *json.Decoder, handle func(T)) error {
	if err := expect(d, '['); err != nil {
		return err
	}
	for d.More() {
		var element *T
		if err := d.Decode(&element); err != nil {
			return err
		}
		if element == nil {
			return errors.New("null instead of an object")
		}
		handle(*element)
	}
	return expect(d, ']')
}

// skipValue reads one value of any size without keeping it.
func skipValue(d *json.Decoder) error {
	for depth := 0; ; {
		token, err := d.Token()
		if err != nil {
			return err
		}
		switch token {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth <= 0 {
			return nil
		}
	}
}

func expect(d *json.Decoder, delim json.Delim) error {
	token, err := d.Token()
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	if err != nil {
		return err
	}
	if token != delim {
		return fmt.Errorf("found %v instead of %v", token, delim)
	}
	return nil
}
