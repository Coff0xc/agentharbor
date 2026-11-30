package canonical

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// Marshal reproduces Python's json.dumps(..., ensure_ascii=False,
// separators=(",", ":"), sort_keys=True) for values used by the public
// evidence and audit contracts. Map keys are sorted and HTML characters are
// not escaped.
func Marshal(value any) ([]byte, error) {
	var out bytes.Buffer
	if err := appendValue(&out, reflect.ValueOf(value)); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func appendValue(out *bytes.Buffer, value reflect.Value) error {
	if !value.IsValid() {
		out.WriteString("null")
		return nil
	}
	if value.Kind() == reflect.Interface {
		if value.IsNil() {
			out.WriteString("null")
			return nil
		}
		return appendValue(out, value.Elem())
	}
	if value.Kind() == reflect.Pointer {
		if value.IsNil() {
			out.WriteString("null")
			return nil
		}
		return appendValue(out, value.Elem())
	}
	if value.Type() == reflect.TypeOf(json.Number("")) {
		number := value.Interface().(json.Number).String()
		parsed, err := strconv.ParseFloat(number, 64)
		if err != nil {
			return err
		}
		if strings.ContainsAny(number, ".eE") {
			return appendFloat(out, parsed)
		} else {
			out.WriteString(number)
		}
		return nil
	}
	if value.Type() == reflect.TypeOf(json.RawMessage{}) {
		compact := bytes.Buffer{}
		if err := json.Compact(&compact, value.Bytes()); err != nil {
			return err
		}
		out.Write(compact.Bytes())
		return nil
	}
	switch value.Kind() {
	case reflect.Bool:
		out.WriteString(strconv.FormatBool(value.Bool()))
	case reflect.String:
		appendString(out, value.String())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		out.WriteString(strconv.FormatInt(value.Int(), 10))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		out.WriteString(strconv.FormatUint(value.Uint(), 10))
	case reflect.Float32, reflect.Float64:
		return appendFloat(out, value.Float())
	case reflect.Slice, reflect.Array:
		out.WriteByte('[')
		for index := 0; index < value.Len(); index++ {
			if index > 0 {
				out.WriteByte(',')
			}
			if err := appendValue(out, value.Index(index)); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case reflect.Map:
		if value.Type().Key().Kind() != reflect.String {
			return fmt.Errorf("canonical JSON requires string map keys")
		}
		keys := value.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
		out.WriteByte('{')
		for index, key := range keys {
			if index > 0 {
				out.WriteByte(',')
			}
			appendString(out, key.String())
			out.WriteByte(':')
			if err := appendValue(out, value.MapIndex(key)); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	case reflect.Struct:
		encoded, err := json.Marshal(value.Interface())
		if err != nil {
			return err
		}
		decoder := json.NewDecoder(bytes.NewReader(encoded))
		decoder.UseNumber()
		var generic map[string]any
		if err := decoder.Decode(&generic); err != nil {
			return err
		}
		return appendValue(out, reflect.ValueOf(generic))
	default:
		return fmt.Errorf("unsupported canonical JSON type %s", value.Type())
	}
	return nil
}

func appendFloat(out *bytes.Buffer, number float64) error {
	if math.IsNaN(number) || math.IsInf(number, 0) {
		return fmt.Errorf("non-finite number")
	}
	format := byte('f')
	// CPython uses fixed notation for exponents from -4 through 15.
	if magnitude := math.Abs(number); magnitude != 0 && (magnitude < 1e-4 || magnitude >= 1e16) {
		format = 'e'
	}
	text := strconv.FormatFloat(number, format, -1, 64)
	if !strings.ContainsAny(text, ".eE") {
		text += ".0"
	}
	out.WriteString(text)
	return nil
}

func appendString(out *bytes.Buffer, value string) {
	out.WriteByte('"')
	for _, r := range value {
		switch r {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\b':
			out.WriteString(`\b`)
		case '\f':
			out.WriteString(`\f`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(out, `\u%04x`, r)
			} else {
				out.WriteRune(r)
			}
		}
	}
	out.WriteByte('"')
}
