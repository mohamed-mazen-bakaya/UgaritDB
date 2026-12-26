package ugarit

import (
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// replace calls parameter for each question mark outside of quotes and comments.
func replace(query string, parameter func() string) string {
	var out strings.Builder
	for i := 0; i < len(query); {
		end := i + 1
		switch rest := query[i:]; {
		case rest[0] == '\'' || rest[0] == '"':
			// A doubled quote ends one quoted part and starts the next.
			if length := strings.IndexByte(rest[1:], rest[0]); length >= 0 {
				end = i + length + 2
			} else {
				end = len(query)
			}
		case strings.HasPrefix(rest, "--"):
			if length := strings.IndexAny(rest, "\r\n"); length >= 0 {
				end = i + length
			} else {
				end = len(query)
			}
		case strings.HasPrefix(rest, "/*"):
			if length := strings.Index(rest[2:], "*/"); length >= 0 {
				end = i + length + 4
			} else {
				end = len(query)
			}
		case rest[0] == '?':
			out.WriteString(parameter())
			i = end
			continue
		}
		out.WriteString(query[i:end])
		i = end
	}
	return out.String()
}

func bind(query string, args []driver.NamedValue) (string, error) {
	literals := make([]string, len(args))
	for i, arg := range args {
		if arg.Name != "" {
			return "", errors.New("ugarit: named parameters are not supported")
		}
		text, err := literal(arg.Value)
		if err != nil {
			return "", err
		}
		literals[i] = text
	}
	used := 0
	out := replace(query, func() string {
		used++
		if used > len(literals) {
			return "?"
		}
		return literals[used-1]
	})
	if used != len(literals) {
		return "", fmt.Errorf("ugarit: the statement has %d parameters, but %d were given", used, len(literals))
	}
	return out, nil
}

// number puts a space before a minus sign, because "-?" would start a comment.
func number(text string) string {
	if strings.HasPrefix(text, "-") {
		return " " + text
	}
	return text
}

func literal(value driver.Value) (string, error) {
	switch v := value.(type) {
	case nil:
		return "NULL", nil
	case bool:
		return strings.ToUpper(strconv.FormatBool(v)), nil
	case int64:
		return number(strconv.FormatInt(v, 10)), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return "", errors.New("ugarit: NaN and infinity cannot be stored")
		}
		text := strconv.FormatFloat(v, 'g', -1, 64)
		if !strings.ContainsAny(text, ".e") {
			text += ".0"
		}
		return number(text), nil
	case time.Time:
		return "'" + v.UTC().Format("2006-01-02 15:04:05") + "'", nil
	case string:
		return "'" + strings.ReplaceAll(v, "'", "''") + "'", nil
	case []byte:
		if v == nil {
			return "NULL", nil
		}
		return "X'" + hex.EncodeToString(v) + "'", nil
	}
	return "", fmt.Errorf("ugarit: cannot send a parameter of the type %T", value)
}
