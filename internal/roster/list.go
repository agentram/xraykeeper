// Package roster has the rules for changes of several people and of the servers that they can use. It
// reads and changes no workspace.
package roster

import (
	"cmp"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"xraykeeper/internal/errtext"
)

// A list of people is CSV text: one name in a line, or columns with a header line. Several names, a file
// and the standard input all become such a list, and the operation gets it as one value.

// Columns are the names that a header line can have.
var Columns = []string{"username", "email", "uuid", "expiry", "quota-bytes", "group", "notes", "tags"}

// lineColumn keeps the line of the operator's own list when the operation gets the list written anew.
const lineColumn = "xraykeeper-line"

// Row is one line of a list, with the values as they are written there.
type Row struct {
	// Line counts the lines of the input as given; 0 means that the person did not come from a list.
	Line   int
	Values map[string]string
}

// Name is the username.
func (r Row) Name() string { return r.Values["username"] }

// Parse reads a list.
func Parse(text string) ([]Row, error) {
	text = strings.TrimPrefix(text, "\ufeff")
	reader := csv.NewReader(strings.NewReader(text))
	reader.FieldsPerRecord, reader.TrimLeadingSpace = -1, true
	if first, _, _ := strings.Cut(strings.TrimSpace(text), "\n"); strings.Contains(first, ";") && !strings.Contains(first, ",") {
		reader.Comma = ';' // some spreadsheets write it so
	}
	columns := []string{"username"}
	header, headerAllowed := false, true
	var rows []Row
	for {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			return rows, nil
		}
		if err != nil {
			var parse *csv.ParseError
			if errors.As(err, &parse) {
				return nil, fmt.Errorf("line %d of the list is not readable: %w", parse.Line, parse.Err)
			}
			return nil, errors.New("the list is not readable")
		}
		line, _ := reader.FieldPos(0)
		for i := range record {
			record[i] = strings.TrimSpace(record[i])
		}
		if headerAllowed && slices.ContainsFunc(record, func(v string) bool { return strings.EqualFold(v, "username") }) {
			columns, header, headerAllowed = nil, true, false
			for _, name := range record {
				name = strings.ReplaceAll(strings.ToLower(name), "_", "-")
				if !slices.Contains(Columns, name) && name != lineColumn || slices.Contains(columns, name) {
					return nil, fmt.Errorf("the list has a column %q; use each of these at most once: %s", name, strings.Join(Columns, ", "))
				}
				columns = append(columns, name)
			}
			continue
		}
		headerAllowed = false
		if strings.Join(record, "") == "" {
			continue
		}
		if len(record) > len(columns) {
			if !header {
				return nil, fmt.Errorf("line %d has several values; start the list with a line that names the columns, for example username,expiry", line)
			}
			return nil, fmt.Errorf("line %d has more values than the first line has columns", line)
		}
		row := Row{Line: line, Values: map[string]string{}}
		for i, value := range record {
			row.Values[columns[i]] = value
		}
		if own, ok := row.Values[lineColumn]; ok {
			row.Line, _ = strconv.Atoi(own)
			delete(row.Values, lineColumn)
		}
		rows = append(rows, row)
	}
}

// Encode writes the list with every column, so that it reads the same later.
func Encode(rows []Row) string {
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.Write(append(slices.Clone(Columns), lineColumn))
	for _, row := range rows {
		record := make([]string, len(Columns))
		for i, column := range Columns {
			record[i] = row.Values[column]
		}
		record = append(record, strconv.Itoa(row.Line))
		_ = w.Write(record)
	}
	w.Flush()
	return b.String()
}

// Rows are people who are named without a list.
func Rows(names []string) []Row {
	rows := make([]Row, len(names))
	for i, name := range names {
		rows[i] = Row{Values: map[string]string{"username": strings.TrimSpace(name)}}
	}
	return rows
}

// Problems collects what is wrong with a list, so that the operator sees everything at once.
type Problems struct {
	code string
	list []problem
}

type problem struct {
	line int
	text string
}

// MaxProblems bounds what an error lists.
const MaxProblems = 20

// Add remembers what is wrong with a row.
func (p *Problems) Add(row Row, err error) {
	code := cmp.Or(errtext.Code(err), "PEOPLE_INVALID")
	if p.code == "" {
		p.code = code
	} else if p.code != code {
		p.code = "PEOPLE_INVALID"
	}
	text := errtext.Message(err)
	if row.Line > 0 {
		text = fmt.Sprintf("line %d: %s", row.Line, text)
	}
	p.list = append(p.list, problem{row.Line, text})
}

// Err has all problems, or is nil without one.
func (p *Problems) Err() error {
	if len(p.list) == 0 {
		return nil
	}
	slices.SortStableFunc(p.list, func(a, b problem) int { return cmp.Compare(a.line, b.line) })
	var lines []string
	for i, problem := range p.list {
		if i == MaxProblems {
			lines = append(lines, fmt.Sprintf("and %d more", len(p.list)-i))
			break
		}
		lines = append(lines, problem.text)
	}
	text := lines[0]
	if len(p.list) > 1 {
		text = fmt.Sprintf("the list has %d problems, and nothing was changed:\n  %s", len(p.list), strings.Join(lines, "\n  "))
	}
	return NewError(p.code, errors.New(text), lines)
}

// ListError keeps the problems of a list apart, for Desk.
type ListError struct {
	code    string
	detail  error
	details []string
}

func (e *ListError) Error() string { return e.detail.Error() }
func (e *ListError) Unwrap() error { return e.detail }

// Code names the cause for other programs.
func (e *ListError) Code() string { return e.code }

// Problems are the details, one text each.
func (e *ListError) Problems() []string { return e.details }

// NewError is an error whose details are apart from its text.
func NewError(code string, detail error, details []string) error {
	return &ListError{code, detail, details}
}

// Unreadable refuses a list as a whole.
func Unreadable(err error) error {
	return NewError("PEOPLE_INVALID", err, []string{err.Error()})
}
