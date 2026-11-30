package terminal

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	toolPatternBytes = 256
	sedReplaceBytes  = 512
	awkFormatWidth   = 128
	awkPrecision     = 16
)

func unsupportedShellExpression(command string) bool {
	if strings.ContainsAny(command, "`") || strings.Contains(command, "${") || strings.Contains(command, "<<") {
		return true
	}
	if hasCommandSubstitution(command) {
		return true
	}
	stripped, _ := stripArithmeticGroups(command)
	var quote rune
	escaped := false
	for _, character := range stripped {
		if escaped {
			escaped = false
			if quote == 0 && strings.ContainsRune("{}()", character) {
				return true
			}
			continue
		}
		if character == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if character == quote {
				quote = 0
			}
			continue
		}
		if character == '\'' || character == '"' {
			quote = character
		} else if strings.ContainsRune("{}()", character) {
			return true
		}
	}
	return false
}

func hasCommandSubstitution(command string) bool {
	for i := 0; i+1 < len(command); i++ {
		if command[i] == '$' && command[i+1] == '(' && (i+2 >= len(command) || command[i+2] != '(') {
			return true
		}
	}
	return false
}

func stripArithmeticGroups(command string) (string, bool) {
	var out strings.Builder
	var quote rune
	escaped, commandSubst := false, false
	for i := 0; i < len(command); {
		character, size := utf8.DecodeRuneInString(command[i:])
		if escaped {
			out.WriteRune(character)
			escaped = false
			i += size
			continue
		}
		if character == '\\' && quote != '\'' {
			out.WriteRune(character)
			escaped = true
			i += size
			continue
		}
		if quote == '\'' {
			if character == quote {
				quote = 0
			}
			out.WriteRune(character)
			i += size
			continue
		}
		if quote == '"' {
			if character == quote {
				quote = 0
				out.WriteRune(character)
				i += size
				continue
			}
		}
		if character == '\'' || character == '"' {
			quote = character
			out.WriteRune(character)
			i += size
			continue
		}
		if character == '$' && i+1 < len(command) && command[i+1] == '(' {
			if i+2 < len(command) && command[i+2] == '(' {
				end := strings.Index(command[i+3:], "))")
				if end < 0 {
					return command, true
				}
				out.WriteByte('0')
				i += end + 5
				continue
			}
			commandSubst = true
			out.WriteString("$(")
			i += 2
			continue
		}
		out.WriteRune(character)
		i += size
	}
	return out.String(), commandSubst
}

type toolSource struct {
	name, text string
}

func (value *Shell) toolSources(files []string, incoming string) ([]toolSource, error) {
	if len(files) == 0 {
		files = []string{"-"}
	}
	result := make([]toolSource, 0, len(files))
	size := 0
	for _, file := range files {
		text, name := incoming, "(standard input)"
		if file != "-" {
			var err error
			text, err = value.Tree.Read(value.Resolve(file))
			if err != nil {
				return nil, err
			}
			name = file
		}
		size += len(text)
		if size > TreeBytes {
			return nil, errQuota
		}
		result = append(result, toolSource{name: name, text: text})
	}
	return result, nil
}

func toolLines(text string) []string {
	if text == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

type toolOutput struct{ strings.Builder }

func (output *toolOutput) write(text string) {
	remaining := OutputBytes + 1 - output.Len()
	if remaining <= 0 {
		return
	}
	if len(text) > remaining {
		text = text[:remaining]
	}
	output.WriteString(text)
}

func (output *toolOutput) full() bool { return output.Len() > OutputBytes }

func (output *toolOutput) result(status int) CommandResult {
	return (CommandResult{Stdout: output.String(), Status: status}).Bounded()
}

func toolError(name, reason string) CommandResult {
	return CommandResult{Stderr: name + ": " + reason + "\n", Status: 2}
}

// Only the documented BRE operators are translated; back-references never
// enter Go's linear-time matcher as a different kind of expression.
func basicExpression(pattern string) (string, error) {
	var result strings.Builder
	inClass, classFirst := false, false
	for index := 0; index < len(pattern); index++ {
		character := pattern[index]
		if inClass {
			if character == '[' && index+1 < len(pattern) && strings.ContainsRune(":.=", rune(pattern[index+1])) {
				end := strings.Index(pattern[index+2:], string(pattern[index+1])+"]")
				if end < 0 {
					return "", errors.New("invalid character class")
				}
				end += index + 4
				result.WriteString(pattern[index:end])
				index = end - 1
				classFirst = false
				continue
			}
			result.WriteByte(character)
			if character == ']' && !classFirst {
				inClass = false
			}
			if character != '^' || !classFirst {
				classFirst = false
			}
			continue
		}
		if character == '[' {
			inClass, classFirst = true, true
			result.WriteByte(character)
			continue
		}
		if character == '\\' {
			index++
			if index >= len(pattern) {
				return "", errors.New("trailing backslash")
			}
			escaped := pattern[index]
			if escaped >= '1' && escaped <= '9' {
				return "", errors.New("pattern back-reference unavailable")
			}
			if strings.ContainsRune("()+?|{}", rune(escaped)) {
				result.WriteByte(escaped)
			} else if strings.ContainsRune(`.^$*[]\`, rune(escaped)) {
				result.WriteByte('\\')
				result.WriteByte(escaped)
			} else {
				return "", errors.New("unsupported pattern escape")
			}
		} else {
			if strings.ContainsRune("()+?|{}", rune(character)) {
				result.WriteByte('\\')
			}
			result.WriteByte(character)
		}
	}
	return result.String(), nil
}

func toolRegexp(pattern string, extended, ignore bool) (*regexp.Regexp, error) {
	if len(pattern) > toolPatternBytes {
		return nil, errors.New("pattern limit reached")
	}
	var err error
	if !extended {
		pattern, err = basicExpression(pattern)
		if err != nil {
			return nil, err
		}
	}
	compiled, err := regexp.CompilePOSIX(pattern)
	if err != nil {
		return nil, errors.New("invalid or unsupported regular expression")
	}
	if compiled.NumSubexp() > 9 {
		return nil, errors.New("capture group limit reached")
	}
	if ignore {
		compiled, err = regexp.Compile("(?i)" + pattern)
		if err != nil {
			return nil, errors.New("invalid regular expression")
		}
		compiled.Longest()
	}
	return compiled, nil
}

type grepOptions struct {
	ignore, invert, number, only, count, quiet, whole bool
	hide, show, regex, extended, fixed                bool
	patterns, files                                   []string
}

func parseGrep(args []string) (grepOptions, error) {
	options := grepOptions{}
	operands, endOptions := []string{}, false
	for index := 0; index < len(args); index++ {
		argument := args[index]
		if !endOptions && argument == "--" {
			endOptions = true
			continue
		}
		if endOptions || argument == "-" || !strings.HasPrefix(argument, "-") {
			operands = append(operands, argument)
			continue
		}
		flags := argument[1:]
		if strings.HasPrefix(argument, "--") {
			long := map[string]string{"--ignore-case": "i", "--invert-match": "v", "--line-number": "n", "--only-matching": "o", "--count": "c", "--quiet": "q", "--silent": "q", "--line-regexp": "x", "--no-filename": "h", "--with-filename": "H", "--extended-regexp": "E", "--basic-regexp": "G", "--fixed-strings": "F"}
			var ok bool
			flags, ok = long[argument]
			if strings.HasPrefix(argument, "--regexp=") {
				flags, ok = "e"+strings.TrimPrefix(argument, "--regexp="), true
				if argument == "--regexp=" {
					options.patterns = append(options.patterns, "")
					options.regex = true
					continue
				}
			} else if argument == "--regexp" {
				flags, ok = "e", true
			}
			if !ok {
				return options, errors.New("unsupported option")
			}
		}
		for position := 0; position < len(flags); position++ {
			switch flags[position] {
			case 'i':
				options.ignore = true
			case 'v':
				options.invert = true
			case 'n':
				options.number = true
			case 'o':
				options.only, options.regex = true, true
			case 'c':
				options.count = true
			case 'q':
				options.quiet = true
			case 'x':
				options.whole = true
			case 'h':
				options.hide, options.show = true, false
			case 'H':
				options.show, options.hide = true, false
			case 'E', 'G', 'F':
				options.regex = true
				options.extended = flags[position] == 'E'
				options.fixed = flags[position] == 'F'
			case 'e':
				pattern := flags[position+1:]
				if pattern == "" {
					index++
					if index >= len(args) {
						return options, errors.New("missing pattern")
					}
					pattern = args[index]
				}
				options.patterns = append(options.patterns, pattern)
				options.regex = true
				position = len(flags)
			default:
				return options, errors.New("unsupported option")
			}
		}
	}
	if len(options.patterns) == 0 {
		if len(operands) == 0 {
			return options, errors.New("missing pattern")
		}
		options.patterns, operands = operands[:1], operands[1:]
	}
	if len(options.patterns) > 16 {
		return options, errors.New("pattern count limit reached")
	}
	options.files = operands
	return options, nil
}

func (value *Shell) grep(args []string, incoming string) CommandResult {
	options, err := parseGrep(args)
	if err != nil {
		return toolError("grep", err.Error())
	}
	patterns := []string{}
	for _, pattern := range options.patterns {
		for _, item := range strings.Split(pattern, "\n") {
			if options.fixed || !options.regex {
				item = regexp.QuoteMeta(item)
			}
			expression, compileErr := toolRegexp(item, options.extended || options.fixed || !options.regex, options.ignore)
			if compileErr != nil || len(patterns) >= 16 {
				return toolError("grep", "invalid, unsupported or excessive pattern")
			}
			patterns = append(patterns, "("+expression.String()+")")
		}
	}
	combined := strings.Join(patterns, "|")
	if options.whole {
		combined = "^(" + combined + ")$"
	}
	expression, err := regexp.Compile(combined)
	if err != nil {
		return toolError("grep", "invalid combined pattern")
	}
	expression.Longest()
	sources, err := value.toolSources(options.files, incoming)
	if err != nil {
		result := value.fileError("grep", err)
		result.Status = 2
		return result
	}
	showName := options.show || (len(sources) > 1 && !options.hide)
	output, status := toolOutput{}, 1
	for _, source := range sources {
		count := 0
		for number, line := range toolLines(source.text) {
			selected := expression.MatchString(line)
			if options.invert {
				selected = !selected
			}
			if !selected {
				continue
			}
			status, count = 0, count+1
			if options.quiet {
				return CommandResult{}
			}
			if options.count {
				continue
			}
			prefix := ""
			if showName {
				prefix += source.name + ":"
			}
			if options.number {
				prefix += strconv.Itoa(number+1) + ":"
			}
			if options.only {
				if options.invert {
					continue
				}
				for _, match := range expression.FindAllStringIndex(line, OutputBytes+1) {
					if match[1] == match[0] {
						continue
					}
					output.write(prefix + line[match[0]:match[1]] + "\n")
					if output.full() {
						return output.result(status)
					}
				}
			} else {
				output.write(prefix + line + "\n")
			}
			if output.full() {
				return output.result(status)
			}
		}
		if options.count {
			prefix := ""
			if showName {
				prefix = source.name + ":"
			}
			output.write(prefix + strconv.Itoa(count) + "\n")
		}
	}
	return output.result(status)
}

type awkTerm struct {
	kind  byte
	text  string
	field int
}

type awkStatement struct {
	formatted bool
	arguments [][]awkTerm
}

type awkParser struct {
	text  string
	index int
}

func (parser *awkParser) space() {
	for parser.index < len(parser.text) && strings.ContainsRune(" \t\r\n", rune(parser.text[parser.index])) {
		parser.index++
	}
}

func (parser *awkParser) term() (awkTerm, error) {
	if parser.index >= len(parser.text) {
		return awkTerm{}, errors.New("missing expression")
	}
	start := parser.index
	if parser.text[start] == '"' {
		parser.index++
		var literal strings.Builder
		for parser.index < len(parser.text) {
			character := parser.text[parser.index]
			parser.index++
			if character == '"' {
				return awkTerm{kind: 's', text: literal.String()}, nil
			}
			if character == '\\' {
				if parser.index >= len(parser.text) {
					break
				}
				character = parser.text[parser.index]
				parser.index++
				switch character {
				case 'n':
					character = '\n'
				case 't':
					character = '\t'
				case 'r':
					character = '\r'
				case '\\', '"':
				default:
					return awkTerm{}, errors.New("unsupported string escape")
				}
			}
			literal.WriteByte(character)
		}
		return awkTerm{}, errors.New("unterminated string")
	}
	kind := byte('s')
	if parser.text[start] == '$' {
		kind = 'f'
		parser.index++
		start++
	}
	for parser.index < len(parser.text) && parser.text[parser.index] >= '0' && parser.text[parser.index] <= '9' {
		parser.index++
	}
	if parser.index > start {
		number, err := strconv.Atoi(parser.text[start:parser.index])
		if err != nil || kind == 'f' && number > 256 {
			return awkTerm{}, errors.New("numeric or field limit reached")
		}
		return awkTerm{kind: kind, field: number, text: strconv.Itoa(number)}, nil
	}
	for parser.index < len(parser.text) && parser.text[parser.index] >= 'A' && parser.text[parser.index] <= 'Z' {
		parser.index++
	}
	symbol := parser.text[start:parser.index]
	if kind == 'f' && symbol == "NF" {
		return awkTerm{kind: 'l'}, nil
	}
	if kind != 'f' && (symbol == "NF" || symbol == "NR" || symbol == "FNR") {
		return awkTerm{kind: 'v', text: symbol}, nil
	}
	return awkTerm{}, errors.New("unsupported expression")
}

func parseAwk(program string) ([]awkStatement, error) {
	program = strings.TrimSpace(program)
	if len(program) < 2 || program[0] != '{' || program[len(program)-1] != '}' {
		return nil, errors.New("expected a restricted action block")
	}
	parser := awkParser{text: program[1 : len(program)-1]}
	statements := []awkStatement{}
	for {
		parser.space()
		if parser.index == len(parser.text) {
			break
		}
		statement := awkStatement{}
		remainder := parser.text[parser.index:]
		switch {
		case strings.HasPrefix(remainder, "printf"):
			statement.formatted = true
			parser.index += 6
		case strings.HasPrefix(remainder, "print"):
			parser.index += 5
		default:
			return nil, errors.New("only print and printf are available")
		}
		if parser.index < len(parser.text) && !strings.ContainsRune(" \t\r\n;", rune(parser.text[parser.index])) {
			return nil, errors.New("unsupported statement")
		}
		parser.space()
		if parser.index == len(parser.text) || parser.text[parser.index] == ';' {
			if statement.formatted {
				return nil, errors.New("printf requires a format")
			}
			statement.arguments = append(statement.arguments, []awkTerm{{kind: 'f'}})
		} else {
			for {
				expression := []awkTerm{}
				for {
					parser.space()
					if parser.index == len(parser.text) || parser.text[parser.index] == ',' || parser.text[parser.index] == ';' {
						break
					}
					term, err := parser.term()
					if err != nil || len(expression) >= 32 {
						return nil, errors.New("invalid or excessive expression")
					}
					expression = append(expression, term)
				}
				if len(expression) == 0 || len(statement.arguments) >= 16 {
					return nil, errors.New("missing or excessive output argument")
				}
				statement.arguments = append(statement.arguments, expression)
				if parser.index == len(parser.text) || parser.text[parser.index] != ',' {
					break
				}
				parser.index++
			}
		}
		statements = append(statements, statement)
		if len(statements) > 8 {
			return nil, errors.New("statement limit reached")
		}
		if parser.index < len(parser.text) {
			parser.index++
		}
	}
	if len(statements) == 0 {
		return nil, errors.New("empty action unavailable")
	}
	return statements, nil
}

func awkExpression(expression []awkTerm, line string, fields []string, number, fileNumber int) string {
	var result strings.Builder
	for _, term := range expression {
		switch term.kind {
		case 's':
			result.WriteString(term.text)
		case 'f':
			if term.field == 0 {
				result.WriteString(line)
			} else if term.field <= len(fields) {
				result.WriteString(fields[term.field-1])
			}
		case 'l':
			if len(fields) > 0 {
				result.WriteString(fields[len(fields)-1])
			}
		case 'v':
			n := len(fields)
			if term.text == "NR" {
				n = number
			} else if term.text == "FNR" {
				n = fileNumber
			}
			result.WriteString(strconv.Itoa(n))
		}
		if result.Len() > FileBytes {
			break
		}
	}
	return result.String()
}

var awkNumericPrefix = regexp.MustCompile(`^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?`)

func awkPrintf(arguments []string) (string, error) {
	format := arguments[0]
	if len(format) > 512 {
		return "", errors.New("format limit reached")
	}
	output := toolOutput{}
	argument := 1
	for index := 0; index < len(format); index++ {
		if format[index] != '%' {
			output.write(format[index : index+1])
			continue
		}
		start := index
		index++
		if index < len(format) && format[index] == '%' {
			output.write("%")
			continue
		}
		for index < len(format) && strings.ContainsRune("-+ 0#", rune(format[index])) {
			index++
		}
		widthStart := index
		for index < len(format) && format[index] >= '0' && format[index] <= '9' {
			index++
		}
		if index > widthStart {
			width, err := strconv.Atoi(format[widthStart:index])
			if err != nil || width > awkFormatWidth {
				return "", errors.New("format width limit reached")
			}
		}
		hasPrecision := index < len(format) && format[index] == '.'
		if hasPrecision {
			index++
			precisionStart := index
			for index < len(format) && format[index] >= '0' && format[index] <= '9' {
				index++
			}
			precision, err := strconv.Atoi(format[precisionStart:index])
			if err != nil || precision > awkPrecision {
				return "", errors.New("format precision limit reached")
			}
		}
		if index >= len(format) || argument >= len(arguments) {
			return "", errors.New("invalid format or missing argument")
		}
		specifier := format[index]
		directive := format[start : index+1]
		text := arguments[argument]
		argument++
		if specifier == 's' {
			output.write(fmt.Sprintf(directive, text))
		} else if strings.ContainsRune("difeg", rune(specifier)) {
			numeric := awkNumericPrefix.FindString(strings.TrimLeft(text, " \t\r\n"))
			number := float64(0)
			if numeric != "" {
				var err error
				number, err = strconv.ParseFloat(numeric, 64)
				if err != nil || math.IsInf(number, 0) || math.IsNaN(number) {
					return "", errors.New("numeric range unavailable")
				}
			}
			if specifier == 'd' || specifier == 'i' {
				if number >= math.MaxInt64 || number < math.MinInt64 {
					return "", errors.New("integer range unavailable")
				}
				directive = directive[:len(directive)-1] + "d"
				output.write(fmt.Sprintf(directive, int64(number)))
			} else {
				if specifier == 'g' && !hasPrecision {
					directive = directive[:len(directive)-1] + ".6g"
				}
				output.write(fmt.Sprintf(directive, number))
			}
		} else {
			return "", errors.New("unsupported format conversion")
		}
	}
	return output.String(), nil
}

func (value *Shell) awk(args []string, incoming string) CommandResult {
	separator, index := " ", 0
	for index < len(args) && strings.HasPrefix(args[index], "-") {
		argument := args[index]
		index++
		if argument == "--" {
			break
		}
		if !strings.HasPrefix(argument, "-F") {
			return toolError("awk", "unsupported option")
		}
		separator = argument[2:]
		if separator == "" {
			if index >= len(args) {
				return toolError("awk", "missing field separator")
			}
			separator = args[index]
			index++
		}
	}
	if index >= len(args) || separator == "" {
		return toolError("awk", "missing program or invalid field separator")
	}
	statements, err := parseAwk(args[index])
	if err != nil {
		return toolError("awk", err.Error())
	}
	var split *regexp.Regexp
	if separator != " " {
		if len([]rune(separator)) == 1 {
			separator = regexp.QuoteMeta(separator)
		}
		split, err = toolRegexp(separator, true, false)
		if err != nil || split.MatchString("") {
			return toolError("awk", "invalid or empty-matching field separator")
		}
	}
	sources, err := value.toolSources(args[index+1:], incoming)
	if err != nil {
		return value.fileError("awk", err)
	}
	output, number := toolOutput{}, 0
	for _, source := range sources {
		for fileNumber, line := range toolLines(source.text) {
			number++
			fields := strings.FieldsFunc(line, func(character rune) bool { return character == ' ' || character == '\t' })
			if split != nil && line != "" {
				fields = split.Split(line, -1)
			}
			for _, statement := range statements {
				arguments := make([]string, 0, len(statement.arguments))
				for _, expression := range statement.arguments {
					arguments = append(arguments, awkExpression(expression, line, fields, number, fileNumber+1))
				}
				if statement.formatted {
					text, formatErr := awkPrintf(arguments)
					if formatErr != nil {
						return toolError("awk", formatErr.Error())
					}
					output.write(text)
				} else {
					output.write(strings.Join(arguments, " ") + "\n")
				}
				if output.full() {
					return output.result(0)
				}
			}
		}
	}
	return output.result(0)
}

type sedProgram struct {
	first, last             int
	address                 *regexp.Regexp
	command                 byte
	pattern                 *regexp.Regexp
	replacement             string
	global, print, lastLine bool
	occurrence              int
}

func sedPart(script string, position int, delimiter byte, pattern bool) (string, int, error) {
	var result strings.Builder
	for position < len(script) {
		character := script[position]
		position++
		if character == delimiter {
			return result.String(), position, nil
		}
		if character == '\\' {
			if position == len(script) {
				break
			}
			next := script[position]
			position++
			if next == delimiter {
				if pattern {
					result.WriteString("[" + string(delimiter) + "]")
				} else {
					result.WriteByte(delimiter)
				}
			} else {
				result.WriteByte('\\')
				result.WriteByte(next)
			}
			continue
		}
		result.WriteByte(character)
	}
	return "", position, errors.New("unterminated expression")
}

func parseSed(script string, extended bool) (sedProgram, error) {
	program := sedProgram{occurrence: 1}
	script = strings.TrimSpace(script)
	position := 0
	readNumber := func() (int, error) {
		start := position
		for position < len(script) && script[position] >= '0' && script[position] <= '9' {
			position++
		}
		number, err := strconv.Atoi(script[start:position])
		if err != nil || number < 1 || number > TreeBytes {
			return 0, errors.New("invalid line address")
		}
		return number, nil
	}
	var err error
	if len(script) > 0 && script[0] >= '0' && script[0] <= '9' {
		program.first, err = readNumber()
		program.last = program.first
		if err != nil {
			return program, err
		}
		if position < len(script) && script[position] == ',' {
			position++
			if position < len(script) && script[position] == '$' {
				program.last = TreeBytes
				position++
			} else {
				program.last, err = readNumber()
				if err != nil {
					return program, err
				}
				if program.last < program.first {
					program.last = program.first
				}
			}
		}
	} else if len(script) > 0 && script[0] == '$' {
		program.lastLine = true
		position++
	} else if len(script) > 0 && script[0] == '/' {
		var address string
		address, position, err = sedPart(script, 1, '/', true)
		if err != nil || address == "" {
			return program, errors.New("invalid line expression")
		}
		program.address, err = toolRegexp(address, extended, false)
		if err != nil {
			return program, err
		}
	}
	for position < len(script) && (script[position] == ' ' || script[position] == '\t') {
		position++
	}
	if position >= len(script) {
		return program, errors.New("missing command")
	}
	program.command = script[position]
	position++
	if program.command == 'p' || program.command == 'd' {
		if strings.TrimSpace(script[position:]) != "" {
			return program, errors.New("multiple commands unavailable")
		}
		return program, nil
	}
	if program.command != 's' || position >= len(script) || !strings.ContainsRune("/#@:|!%,;=~", rune(script[position])) {
		return program, errors.New("unsupported command or delimiter")
	}
	delimiter := script[position]
	position++
	pattern, position, err := sedPart(script, position, delimiter, true)
	if err != nil || pattern == "" {
		return program, errors.New("missing or invalid pattern")
	}
	program.replacement, position, err = sedPart(script, position, delimiter, false)
	if err != nil || len(program.replacement) > sedReplaceBytes {
		return program, errors.New("replacement syntax or limit rejected")
	}
	ignore, numbered := false, false
	for position < len(script) {
		switch script[position] {
		case 'g':
			if program.global {
				return program, errors.New("duplicate global flag")
			}
			program.global = true
			position++
		case 'p':
			if program.print {
				return program, errors.New("duplicate print flag")
			}
			program.print = true
			position++
		case 'i', 'I':
			ignore = true
			position++
		default:
			if script[position] < '0' || script[position] > '9' || numbered {
				return program, errors.New("unsupported substitution flag")
			}
			program.occurrence, err = readNumber()
			if err != nil || program.occurrence > 256 {
				return program, errors.New("occurrence limit reached")
			}
			numbered = true
		}
	}
	program.pattern, err = toolRegexp(pattern, extended, ignore)
	if err != nil {
		return program, err
	}
	for index := 0; index < len(program.replacement); index++ {
		if program.replacement[index] == '\\' {
			index++
			if index >= len(program.replacement) {
				return program, errors.New("trailing replacement escape")
			}
			character := program.replacement[index]
			if character >= '1' && character <= '9' {
				if int(character-'0') > program.pattern.NumSubexp() {
					return program, errors.New("missing replacement group")
				}
			} else if !strings.ContainsRune("\\&nt", rune(character)) {
				return program, errors.New("unsupported replacement escape")
			}
		}
	}
	return program, nil
}

func (program sedProgram) replace(line string) (string, bool) {
	limit := len(line) + 1
	if !program.global {
		limit = program.occurrence
	}
	matches := program.pattern.FindAllStringSubmatchIndex(line, limit)
	var output strings.Builder
	cursor, changed := 0, false
	for index, match := range matches {
		if index+1 < program.occurrence {
			continue
		}
		if !program.global && changed {
			break
		}
		changed = true
		output.WriteString(line[cursor:match[0]])
		for position := 0; position < len(program.replacement); position++ {
			character := program.replacement[position]
			if character == '&' {
				output.WriteString(line[match[0]:match[1]])
			} else if character == '\\' {
				position++
				character = program.replacement[position]
				if character >= '1' && character <= '9' {
					group := int(character-'0') * 2
					if match[group] >= 0 {
						output.WriteString(line[match[group]:match[group+1]])
					}
				} else if character == 'n' {
					output.WriteByte('\n')
				} else if character == 't' {
					output.WriteByte('\t')
				} else {
					output.WriteByte(character)
				}
			} else {
				output.WriteByte(character)
			}
			if output.Len() > OutputBytes {
				return output.String(), changed
			}
		}
		cursor = match[1]
		if output.Len() > OutputBytes {
			return output.String(), changed
		}
	}
	output.WriteString(line[cursor:])
	return output.String(), changed
}

func (value *Shell) sed(args []string, incoming string) CommandResult {
	quiet, extended, index := false, false, 0
	script := ""
	for index < len(args) && strings.HasPrefix(args[index], "-") && args[index] != "-" {
		argument := args[index]
		index++
		if argument == "--" {
			break
		}
		flags := argument[1:]
		switch argument {
		case "--quiet", "--silent":
			flags = "n"
		case "--regexp-extended":
			flags = "E"
		case "--expression":
			flags = "e"
		}
		if strings.HasPrefix(argument, "--expression=") {
			flags = "e" + strings.TrimPrefix(argument, "--expression=")
		}
		for position := 0; position < len(flags); position++ {
			switch flags[position] {
			case 'n':
				quiet = true
			case 'E', 'r':
				extended = true
			case 'e':
				if script != "" {
					return toolError("sed", "multiple scripts unavailable")
				}
				script = flags[position+1:]
				if script == "" {
					if index >= len(args) {
						return toolError("sed", "missing expression")
					}
					script = args[index]
					index++
				}
				position = len(flags)
			default:
				return toolError("sed", "unsupported option")
			}
		}
	}
	if script == "" {
		if index >= len(args) {
			return toolError("sed", "missing script")
		}
		script = args[index]
		index++
	}
	program, err := parseSed(script, extended)
	if err != nil {
		return toolError("sed", err.Error())
	}
	sources, err := value.toolSources(args[index:], incoming)
	if err != nil {
		return value.fileError("sed", err)
	}
	total := 0
	for _, source := range sources {
		total += len(toolLines(source.text))
	}
	output, number := toolOutput{}, 0
	for _, source := range sources {
		lines := toolLines(source.text)
		for position, line := range lines {
			number++
			selected := program.first == 0 || number >= program.first && number <= program.last
			if program.lastLine {
				selected = number == total
			}
			if program.address != nil {
				selected = program.address.MatchString(line)
			}
			newline := "\n"
			if position == len(lines)-1 && !strings.HasSuffix(source.text, "\n") {
				newline = ""
			}
			if selected {
				switch program.command {
				case 'd':
					continue
				case 'p':
					output.write(line + newline)
				case 's':
					var changed bool
					line, changed = program.replace(line)
					if changed && program.print {
						output.write(line + newline)
					}
				}
			}
			if !quiet {
				output.write(line + newline)
			}
			if output.full() {
				return output.result(0)
			}
		}
	}
	return output.result(0)
}

func (value *Shell) uptime(args []string) CommandResult {
	mode := ""
	endOptions := false
	for _, argument := range args {
		if endOptions {
			return CommandResult{Stderr: "uptime: unexpected operand\n", Status: 1}
		}
		switch argument {
		case "-p", "--pretty":
			mode = "pretty"
		case "-s", "--since":
			mode = "since"
		case "--":
			endOptions = true
		default:
			return CommandResult{Stderr: "uptime: unsupported option or operand\n", Status: 1}
		}
	}
	seed := sha256.Sum256([]byte(value.Persona.Hostname + ":" + value.Persona.Build))
	base := time.Duration(2+int(seed[0])%28)*24*time.Hour + time.Duration(seed[1]%24)*time.Hour + time.Duration(seed[2]%60)*time.Minute
	elapsed := time.Since(value.Tree.started)
	if value.Tree.started.IsZero() || elapsed < 0 {
		elapsed = 0
	}
	uptime := base + elapsed
	date, err := time.Parse("2006.01.2", value.Persona.Build)
	if err != nil {
		date = time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)
	}
	clock := date.Add(12*time.Hour + time.Duration(seed[3]%60)*time.Minute)
	if mode == "since" {
		return CommandResult{Stdout: clock.Add(-base).Format("2006-01-02 15:04:05") + "\n"}
	}
	days, hours, minutes := int(uptime/(24*time.Hour)), int(uptime/time.Hour)%24, int(uptime/time.Minute)%60
	if mode == "pretty" {
		parts := []string{}
		for _, quantity := range []struct {
			number int
			unit   string
		}{{days, "day"}, {hours, "hour"}, {minutes, "minute"}} {
			if quantity.number > 0 {
				unit := quantity.unit
				if quantity.number != 1 {
					unit += "s"
				}
				parts = append(parts, strconv.Itoa(quantity.number)+" "+unit)
			}
		}
		return CommandResult{Stdout: "up " + strings.Join(parts, ", ") + "\n"}
	}
	return CommandResult{Stdout: fmt.Sprintf(" %s up %d days, %2d:%02d,  1 user,  load average: 0.%02d, 0.%02d, 0.%02d\n", clock.Add(elapsed).Format("15:04:05"), days, hours, minutes, seed[4]%20, seed[5]%15, seed[6]%10)}
}
