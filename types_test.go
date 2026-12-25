package crypt

import (
	"bytes"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testEncoded = "$argon2id$v=19$m=65536,t=3,p=4$" + testSalt16 + "$" + testKey32

type testDigests struct {
	Digest      Digest
	Pointer     *Digest
	Null        NullDigest
	NullPointer *NullDigest
}

func newTestDigests(t *testing.T) testDigests {
	t.Helper()

	digest, err := NewDigestDecode(testEncoded)
	require.NoError(t, err)

	null, err := NewNullDigestDecode(testEncoded)
	require.NoError(t, err)

	return testDigests{Digest: *digest, Pointer: digest, Null: *null, NullPointer: null}
}

func TestDigestMarshalJSONByValue(t *testing.T) {
	have := newTestDigests(t)

	for _, value := range []any{have, &have} {
		data, err := json.Marshal(value)
		require.NoError(t, err)

		var actual map[string]string

		require.NoError(t, json.Unmarshal(data, &actual))
		assert.Equal(t, map[string]string{"Digest": testEncoded, "Pointer": testEncoded, "Null": testEncoded, "NullPointer": testEncoded}, actual)

		var decoded testDigests

		require.NoError(t, json.Unmarshal(data, &decoded))
		assert.Equal(t, have, decoded)
	}
}

func TestDigestValueByValue(t *testing.T) {
	have := newTestDigests(t)

	for _, valuer := range []driver.Valuer{have.Digest, have.Pointer, have.Null, have.NullPointer} {
		value, err := valuer.Value()
		require.NoError(t, err)
		assert.Equal(t, testEncoded, value)
	}
}

func TestDigestIsRedacted(t *testing.T) {
	have := newTestDigests(t)

	const expected = "<redacted argon2id digest>"

	for _, value := range []any{have.Digest, have.Pointer, have.Null, have.NullPointer} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			assert.Equal(t, expected, fmt.Sprintf(format, value), "%T with %s", value, format)
		}

		assert.Equal(t, testEncoded, value.(fmt.Stringer).String())

		var text, data bytes.Buffer

		slog.New(slog.NewTextHandler(&text, nil)).Info("test", "digest", value)
		slog.New(slog.NewJSONHandler(&data, nil)).Info("test", "digest", value)

		for _, output := range []string{text.String(), data.String()} {
			assert.Contains(t, output, "redacted argon2id digest")
			assert.NotContains(t, output, testSalt16)
			assert.NotContains(t, output, testKey32)
		}
	}

	formatted := fmt.Sprintf("%v %+v %#v", have, have, have)

	assert.NotContains(t, formatted, testSalt16)
	assert.NotContains(t, formatted, testKey32)
	assert.Equal(t, "<empty digest>", fmt.Sprint(Digest{}))
	assert.Equal(t, "<empty digest>", fmt.Sprint(NullDigest{}))
	assert.Equal(t, "<nil>", fmt.Sprint((*Digest)(nil)))

	_, err := Decode(expected)
	assert.Error(t, err)
}

type testLogValuer struct {
	Name   string
	Digest Digest
	Null   NullDigest
}

func (v testLogValuer) LogValue() slog.Value {
	return slog.GroupValue(slog.String("name", v.Name), slog.Any("digest", v.Digest), slog.Any("null", v.Null))
}

func TestDigestIsRedactedInLoggedStruct(t *testing.T) {
	have := newTestDigests(t)
	value := testLogValuer{Name: "john", Digest: have.Digest, Null: have.Null}

	for name, handler := range map[string]func(w io.Writer) slog.Handler{
		"JSON": func(w io.Writer) slog.Handler { return slog.NewJSONHandler(w, nil) },
		"Text": func(w io.Writer) slog.Handler { return slog.NewTextHandler(w, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			var output bytes.Buffer

			slog.New(handler(&output)).Info("test", "value", value, "pointer", &value)

			assert.Equal(t, 4, strings.Count(output.String(), "<redacted argon2id digest>"))
			assert.NotContains(t, output.String(), testSalt16)
			assert.NotContains(t, output.String(), testKey32)
		})
	}

	// Without the LogValue method the JSON must still be suitable for storage.
	data, err := json.Marshal(value)
	require.NoError(t, err)
	assert.Contains(t, string(data), testKey32)
}
