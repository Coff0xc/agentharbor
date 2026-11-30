package terminal

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Coff0xc/agentharbor/internal/persona"

	"github.com/google/uuid"
)

const (
	InputBytes           = 1024
	OutputBytes          = 2048
	FileBytes            = 8192
	TreeBytes            = 65536
	MaxEntries           = 256
	ExpandedTokenBytes   = 8192
	ExpandedCommandBytes = 65536
	EnvValueBytes        = 4096
	EnvBytes             = 16384
	CWDBytes             = 256
)

type CommandResult struct {
	Stdout    string
	Stderr    string
	Status    int
	Close     bool
	Truncated bool
}

func (value CommandResult) Bounded() CommandResult {
	value.Stdout = visible(value.Stdout)
	value.Stderr = visible(value.Stderr)
	if len(value.Stdout)+len(value.Stderr) <= OutputBytes {
		return value
	}
	value.Stdout = clip(value.Stdout, OutputBytes-80)
	value.Stderr = clip(value.Stderr, OutputBytes-80-len(value.Stdout))
	value.Stderr += "\nOutput limit reached.\n"
	value.Truncated = true
	return value
}

func visible(value string) string {
	var result strings.Builder
	for _, r := range value {
		if unicode.IsPrint(r) || r == '\n' || r == '\t' {
			result.WriteRune(r)
		} else {
			result.WriteRune('\uFFFD')
		}
	}
	return result.String()
}

func clip(value string, size int) string {
	if size <= 0 {
		return ""
	}
	raw := []byte(strings.ToValidUTF8(value, "\uFFFD"))
	if len(raw) <= size {
		return string(raw)
	}
	raw = raw[:size]
	for len(raw) > 0 && !utf8.Valid(raw) {
		raw = raw[:len(raw)-1]
	}
	return string(raw)
}

type VirtualTree struct {
	Files     map[string]string
	Dirs      map[string]bool
	BaseFiles map[string]bool
	started   time.Time
}

func NewTree(scene persona.Persona) *VirtualTree {
	files := scene.Files()
	dirs := map[string]bool{
		"/": true, "/tmp": true, "/var/tmp": true, "/proc": true, "/sys": true,
		"/dev": true, "/run": true, "/bin": true, "/sbin": true, "/usr/bin": true,
		"/usr/local/bin": true, "/root": true, "/home/deploy": true, "/var/www": true,
	}
	for name := range files {
		parent := path.Dir(name)
		for parent != "/" && parent != "." {
			dirs[parent] = true
			parent = path.Dir(parent)
		}
	}
	base := map[string]bool{}
	for name := range files {
		base[name] = true
	}
	return &VirtualTree{Files: files, Dirs: dirs, BaseFiles: base, started: time.Now()}
}

func (value *VirtualTree) Writable(file, username string) bool {
	if value.BaseFiles[file] {
		return false
	}
	roots := []string{"/tmp", "/var/tmp"}
	if username == "root" {
		roots = append(roots, "/root")
	} else {
		roots = append(roots, "/home/deploy")
	}
	for _, root := range roots {
		if strings.HasPrefix(file, root+"/") {
			return true
		}
	}
	return false
}

func (value *VirtualTree) Write(file, content, username string, appendMode bool) error {
	if !value.Writable(file, username) {
		return errPermission
	}
	if value.Dirs[file] {
		return errIsDirectory
	}
	if !value.Dirs[path.Dir(file)] {
		return errNotExist
	}
	previous := value.Files[file]
	updated := content
	if appendMode {
		updated = previous + content
	}
	if len(updated) > FileBytes {
		return errQuota
	}
	total := 0
	for _, item := range value.Files {
		total += len(item)
	}
	total += len(updated) - len(previous)
	if total > TreeBytes || (previous == "" && !value.BaseFiles[file] && len(value.Files) >= MaxEntries) {
		return errQuota
	}
	value.Files[file] = updated
	return nil
}

func (value *VirtualTree) Read(file string) (string, error) {
	if value.Dirs[file] {
		return "", errIsDirectory
	}
	text, ok := value.Files[file]
	if !ok {
		return "", errNotExist
	}
	return text, nil
}

var (
	errPermission   = errors.New("permission denied")
	errIsDirectory  = errors.New("is a directory")
	errNotDirectory = errors.New("not a directory")
	errNotExist     = errors.New("no such file or directory")
	errQuota        = errors.New("virtual storage quota exceeded")
)

type Retrieval func(context.Context, []string) (CommandResult, error)

type Shell struct {
	Persona   persona.Persona
	Tree      *VirtualTree
	Username  string
	Home      string
	CWD       string
	Env       map[string]string
	Status    int
	ChannelID string
	Retrieve  Retrieval
	pidValue  string
}

func NewShell(scene persona.Persona, tree *VirtualTree, username string, retrieve Retrieval) *Shell {
	home := "/home/deploy"
	if username == "root" {
		home = "/root"
	}
	id := strings.ReplaceAll(uuid.NewString(), "-", "")
	return &Shell{
		Persona: scene, Tree: tree, Username: username, Home: home, CWD: home,
		Env: map[string]string{
			"HOME": home, "USER": username, "LOGNAME": username, "SHELL": "/bin/bash",
			"PATH": "/usr/local/bin:/usr/bin:/bin", "HOSTNAME": scene.Hostname, "LANG": "C.UTF-8",
		},
		ChannelID: id, Retrieve: retrieve, pidValue: shellPID(id),
	}
}

func shellPID(channelID string) string {
	n := 1527
	if len(channelID) >= 8 {
		v, err := strconv.ParseUint(channelID[:8], 16, 32)
		if err == nil {
			n = 1000 + int(v%30000)
		}
	}
	return strconv.Itoa(n)
}

func (value *Shell) Prompt() string {
	cwd := value.CWD
	if strings.HasPrefix(cwd, value.Home) {
		cwd = "~" + strings.TrimPrefix(cwd, value.Home)
	}
	suffix := "$"
	if value.Username == "root" {
		suffix = "#"
	}
	return value.Username + "@" + value.Persona.Hostname + ":" + cwd + suffix + " "
}

func (value *Shell) Resolve(raw string) string {
	if raw == "~" || strings.HasPrefix(raw, "~/") {
		raw = value.Home + strings.TrimPrefix(raw, "~")
	}
	if strings.HasPrefix(raw, "/") {
		return path.Clean(raw)
	}
	return path.Clean(path.Join(value.CWD, raw))
}

type token struct {
	text   string
	expand bool
	op     bool
}

func tokenize(command string) ([]token, error) {
	result := []token{}
	for i := 0; i < len(command); {
		r, size := utf8.DecodeRuneInString(command[i:])
		if r == utf8.RuneError && size == 1 {
			return nil, errors.New("invalid UTF-8")
		}
		switch r {
		case ' ', '\t', '\r':
			i += size
		case '\n':
			if len(result) > 0 && (!result[len(result)-1].op || result[len(result)-1].text != ";") {
				result = append(result, token{text: ";", op: true})
			}
			i += size
		case '#':
			return result, nil
		case '&', '|':
			if (i+1 < len(command) && command[i:i+2] == "&&") || (i+1 < len(command) && command[i:i+2] == "||") {
				result = append(result, token{text: command[i : i+2], op: true})
				i += 2
			} else {
				result = append(result, token{text: string(r), op: true})
				i += size
			}
		case '>':
			if i+1 < len(command) && command[i+1] == '>' {
				result = append(result, token{text: ">>", op: true})
				i += 2
			} else {
				result = append(result, token{text: ">", op: true})
				i += size
			}
		case ';', '<':
			result = append(result, token{text: string(r), op: true})
			i += size
		default:
			item, next, err := readWord(command, i)
			if err != nil {
				return nil, err
			}
			result = append(result, item)
			i = next
		}
	}
	return result, nil
}

func readWord(command string, start int) (token, int, error) {
	var text strings.Builder
	expand, any := false, false
	i := start
	for i < len(command) {
		r, size := utf8.DecodeRuneInString(command[i:])
		if r == utf8.RuneError && size == 1 {
			return token{}, i, errors.New("invalid UTF-8")
		}
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' || strings.ContainsRune(";&|<>#", r) {
			break
		}
		any = true
		switch r {
		case '\'':
			end := strings.IndexByte(command[i+1:], '\'')
			if end < 0 {
				return token{}, i, errors.New("unterminated quote")
			}
			content := command[i+1 : i+1+end]
			text.WriteString(strings.ReplaceAll(content, "$", "\x01"))
			expand = true
			i += end + 2
		case '"':
			i += size
			closed := false
			for i < len(command) {
				next, nextSize := utf8.DecodeRuneInString(command[i:])
				if next == '"' {
					i += nextSize
					closed = true
					break
				}
				if next == '\\' && i+1 < len(command) {
					i++
					escaped, escapedSize := utf8.DecodeRuneInString(command[i:])
					if escaped == '$' || escaped == '"' || escaped == '\\' {
						if escaped == '$' {
							text.WriteRune('\x01')
						} else {
							text.WriteRune(escaped)
						}
						i += escapedSize
						expand = true
						continue
					}
					text.WriteRune('\\')
				}
				text.WriteRune(next)
				expand = true
				i += nextSize
			}
			if !closed {
				return token{}, i, errors.New("unterminated quote")
			}
		case '\\':
			if i+1 >= len(command) {
				return token{}, i, errors.New("dangling escape")
			}
			i++
			escaped, escapedSize := utf8.DecodeRuneInString(command[i:])
			if escaped == '$' {
				text.WriteRune('\x01')
			} else {
				text.WriteRune(escaped)
			}
			i += escapedSize
		default:
			if r == '$' {
				expand = true
			}
			text.WriteRune(r)
			i += size
		}
	}
	if !any {
		return token{}, i, errors.New("empty token")
	}
	return token{text: text.String(), expand: expand}, i, nil
}

var (
	environmentKeyPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,31}$`)
	errExpansionLimit     = errors.New("expansion limit reached")
	errArithmetic         = errors.New("arithmetic error")
)

func (value *Shell) expand(item token, remaining *int) (string, error) {
	limit := min(ExpandedTokenBytes, *remaining)
	raw := strings.ReplaceAll(item.text, "\x01", "\x00")
	if !item.expand {
		text := strings.ReplaceAll(raw, "\x00", "$")
		if len(text) > limit {
			return "", errExpansionLimit
		}
		*remaining -= len(text)
		return text, nil
	}
	var expanded strings.Builder
	appendText := func(text string) bool {
		if len(text) > limit-expanded.Len() {
			return false
		}
		expanded.WriteString(text)
		return true
	}
	for i := 0; i < len(raw); {
		if raw[i] == '\x00' {
			if !appendText("$") {
				return "", errExpansionLimit
			}
			i++
			continue
		}
		if raw[i] != '$' {
			if !appendText(raw[i : i+1]) {
				return "", errExpansionLimit
			}
			i++
			continue
		}
		if i+1 < len(raw) && raw[i+1] == '$' {
			if !appendText(value.pidValue) {
				return "", errExpansionLimit
			}
			i += 2
			continue
		}
		if i+2 < len(raw) && raw[i+1] == '(' && raw[i+2] == '(' {
			end := strings.Index(raw[i+3:], "))")
			if end < 0 {
				return "", errArithmetic
			}
			result, err := evalArithmetic(raw[i+3 : i+3+end])
			if err != nil {
				return "", err
			}
			if !appendText(strconv.FormatInt(result, 10)) {
				return "", errExpansionLimit
			}
			i += end + 5
			continue
		}
		i++
		if i >= len(raw) {
			if !appendText("$") {
				return "", errExpansionLimit
			}
			break
		}
		if raw[i] == '?' {
			if !appendText(strconv.Itoa(value.Status)) {
				return "", errExpansionLimit
			}
			i++
			continue
		}
		start := i
		if raw[i] >= 'A' && raw[i] <= 'Z' || raw[i] >= 'a' && raw[i] <= 'z' || raw[i] == '_' {
			i++
			for i < len(raw) && (raw[i] >= 'A' && raw[i] <= 'Z' || raw[i] >= 'a' && raw[i] <= 'z' || raw[i] >= '0' && raw[i] <= '9' || raw[i] == '_') {
				i++
			}
			if !appendText(value.Env[raw[start:i]]) {
				return "", errExpansionLimit
			}
			continue
		}
		if !appendText("$") {
			return "", errExpansionLimit
		}
	}
	*remaining -= expanded.Len()
	return expanded.String(), nil
}

func evalArithmetic(expr string) (int64, error) {
	expr = strings.ReplaceAll(expr, " ", "")
	expr = strings.ReplaceAll(expr, "\t", "")
	if expr == "" || len(expr) > 64 {
		return 0, errArithmetic
	}
	value, rest, err := parseAdd(expr)
	if err != nil || rest != "" {
		return 0, errArithmetic
	}
	return value, nil
}

func parseAdd(expr string) (int64, string, error) {
	left, rest, err := parseMul(expr)
	if err != nil {
		return 0, "", err
	}
	for len(rest) > 0 && (rest[0] == '+' || rest[0] == '-') {
		op := rest[0]
		right, next, err := parseMul(rest[1:])
		if err != nil {
			return 0, "", err
		}
		if op == '+' {
			if right > 0 && left > math.MaxInt64-right || right < 0 && left < math.MinInt64-right {
				return 0, "", errArithmetic
			}
			left += right
		} else {
			if right < 0 && left > math.MaxInt64+right || right > 0 && left < math.MinInt64+right {
				return 0, "", errArithmetic
			}
			left -= right
		}
		rest = next
	}
	return left, rest, nil
}

func parseMul(expr string) (int64, string, error) {
	left, rest, err := parsePrimary(expr)
	if err != nil {
		return 0, "", err
	}
	for len(rest) > 0 && (rest[0] == '*' || rest[0] == '/' || rest[0] == '%') {
		op := rest[0]
		right, next, err := parsePrimary(rest[1:])
		if err != nil {
			return 0, "", err
		}
		switch op {
		case '*':
			if right != 0 && (left > math.MaxInt64/abs64(right) || left < math.MinInt64/abs64(right)) {
				return 0, "", errArithmetic
			}
			left *= right
		case '/', '%':
			if right == 0 {
				return 0, "", errArithmetic
			}
			if op == '/' {
				left /= right
			} else {
				left %= right
			}
		}
		rest = next
	}
	return left, rest, nil
}

func parsePrimary(expr string) (int64, string, error) {
	if expr == "" {
		return 0, "", errArithmetic
	}
	if expr[0] == '(' {
		value, rest, err := parseAdd(expr[1:])
		if err != nil || rest == "" || rest[0] != ')' {
			return 0, "", errArithmetic
		}
		return value, rest[1:], nil
	}
	if expr[0] == '+' || expr[0] == '-' {
		value, rest, err := parsePrimary(expr[1:])
		if err != nil {
			return 0, "", err
		}
		if expr[0] == '-' {
			value = -value
		}
		return value, rest, nil
	}
	i := 0
	for i < len(expr) && expr[i] >= '0' && expr[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, "", errArithmetic
	}
	value, err := strconv.ParseInt(expr[:i], 10, 64)
	if err != nil {
		return 0, "", errArithmetic
	}
	return value, expr[i:], nil
}

func abs64(value int64) int64 {
	if value < 0 {
		return -value
	}
	return value
}

func (value *Shell) setEnv(key, text string) error {
	if _, exists := value.Env[key]; !exists && len(value.Env) >= 32 {
		return errors.New("variable limit reached")
	}
	if len(text) > EnvValueBytes {
		return errors.New("environment byte limit reached")
	}
	total := len(key) + len(text)
	for name, current := range value.Env {
		if name != key {
			total += len(name) + len(current)
		}
	}
	if total > EnvBytes {
		return errors.New("environment byte limit reached")
	}
	value.Env[key] = text
	return nil
}
func (value *Shell) Execute(ctx context.Context, command string) CommandResult {
	if ctx.Err() != nil {
		value.Status = 130
		return CommandResult{Status: 130}
	}
	startStatus := value.Status
	if len(command) > InputBytes || !utf8.ValidString(command) {
		value.Status = 2
		return CommandResult{Stderr: "bash: input limit or encoding rejected\n", Status: 2}
	}
	for _, r := range command {
		if !unicode.IsPrint(r) && r != '\t' && r != '\n' && r != '\r' {
			value.Status = 2
			return CommandResult{Stderr: "bash: input limit or encoding rejected\n", Status: 2}
		}
	}
	if unsupportedShellExpression(command) {
		value.Status = 2
		return CommandResult{Stderr: "bash: unsupported shell expression\n", Status: 2}
	}
	tokens, err := tokenize(command)
	if err != nil || len(tokens) > 128 {
		value.Status = 2
		return CommandResult{Stderr: "bash: syntax error\n", Status: 2}
	}
	groups := [][]token{}
	separators := []string{}
	current := []token{}
	for _, item := range tokens {
		if item.op && (item.text == ";" || item.text == "&&" || item.text == "||") {
			if len(current) == 0 {
				value.Status = 2
				return CommandResult{Stderr: "bash: syntax error\n", Status: 2}
			}
			groups = append(groups, current)
			separators = append(separators, item.text)
			current = []token{}
		} else {
			current = append(current, item)
		}
	}
	if len(current) > 0 {
		groups = append(groups, current)
		separators = append(separators, "")
	} else if len(separators) == 0 || separators[len(separators)-1] != ";" {
		value.Status = 2
		return CommandResult{Stderr: "bash: syntax error\n", Status: 2}
	}
	if len(groups) > 16 {
		value.Status = 2
		return CommandResult{Stderr: "bash: syntax error\n", Status: 2}
	}
	total := CommandResult{Status: startStatus}
	previous := ";"
	remaining := ExpandedCommandBytes
	for i, group := range groups {
		if ctx.Err() != nil {
			total.Status, value.Status = 130, 130
			return total.Bounded()
		}
		if (previous == "&&" && total.Status != 0) || (previous == "||" && total.Status == 0) {
			previous = separators[i]
			continue
		}
		result, runErr := value.pipeline(ctx, group, &remaining)
		if runErr != nil {
			if ctx.Err() != nil {
				total.Status, value.Status = 130, 130
				return total.Bounded()
			}
			value.Status = 2
			if errors.Is(runErr, errExpansionLimit) {
				return CommandResult{Stderr: "bash: expansion limit reached\n", Status: 2}
			}
			if errors.Is(runErr, errArithmetic) {
				return CommandResult{Stderr: "bash: arithmetic error\n", Status: 1}
			}
			return CommandResult{Stderr: "bash: syntax error\n", Status: 2}
		}
		total.Stdout += result.Stdout
		total.Stderr += result.Stderr
		total.Status = result.Status
		total.Close = result.Close
		total.Truncated = total.Truncated || result.Truncated
		value.Status = result.Status
		previous = separators[i]
		if total.Close {
			break
		}
	}
	return total.Bounded()
}

func (value *Shell) pipeline(ctx context.Context, items []token, remaining *int) (CommandResult, error) {
	parts := [][]token{{}}
	for _, item := range items {
		if item.op && item.text == "|" {
			parts = append(parts, []token{})
			continue
		}
		parts[len(parts)-1] = append(parts[len(parts)-1], item)
	}
	if len(parts) > 8 {
		return CommandResult{}, errors.New("too many pipelines")
	}
	incoming, errorsText := "", ""
	final := CommandResult{}
	truncated := false
	for _, part := range parts {
		if ctx.Err() != nil {
			final.Status, final.Stdout, final.Stderr = 130, incoming, errorsText
			return final.Bounded(), nil
		}
		if len(part) == 0 {
			return CommandResult{}, errors.New("empty pipeline")
		}
		result, err := value.simpleCommand(ctx, part, incoming, remaining)
		if err != nil {
			return CommandResult{}, err
		}
		incoming = result.Stdout
		errorsText += result.Stderr
		final.Status = result.Status
		final.Close = result.Close
		truncated = truncated || result.Truncated
	}
	final.Stdout, final.Stderr, final.Truncated = incoming, errorsText, truncated
	return final.Bounded(), nil
}

func (value *Shell) simpleCommand(ctx context.Context, items []token, incoming string, remaining *int) (CommandResult, error) {
	args := []string{}
	output := ""
	appendMode := false
	for i := 0; i < len(items); i++ {
		item := items[i]
		if item.op {
			if item.text == "<" {
				i++
				if i >= len(items) || items[i].op {
					return CommandResult{}, errors.New("missing input path")
				}
				expanded, err := value.expand(items[i], remaining)
				if err != nil {
					return CommandResult{}, err
				}
				text, err := value.Tree.Read(value.Resolve(expanded))
				if err != nil {
					return value.fileError("bash", err), nil
				}
				incoming = text
				continue
			}
			if item.text == ">" || item.text == ">>" {
				i++
				if i >= len(items) || items[i].op || output != "" {
					return CommandResult{}, errors.New("invalid redirection")
				}
				expanded, err := value.expand(items[i], remaining)
				if err != nil {
					return CommandResult{}, err
				}
				output, appendMode = value.Resolve(expanded), item.text == ">>"
				continue
			}
			return CommandResult{}, errors.New("unexpected operator")
		}
		expanded, err := value.expand(item, remaining)
		if err != nil {
			return CommandResult{}, err
		}
		args = append(args, expanded)
	}
	if len(args) == 0 {
		return CommandResult{}, nil
	}
	for len(args) > 0 && strings.Contains(args[0], "=") {
		key, text, found := strings.Cut(args[0], "=")
		if !found || !environmentKeyPattern.MatchString(key) {
			break
		}
		if err := value.setEnv(key, text); err != nil {
			return CommandResult{Stderr: "export: " + err.Error() + "\n", Status: 1}, nil
		}
		args = args[1:]
	}
	if len(args) == 0 {
		return CommandResult{}, nil
	}
	result, err := value.run(ctx, args, incoming)
	if err != nil {
		return value.fileError(args[0], err), nil
	}
	if output != "" && result.Status == 0 {
		if err := value.Tree.Write(output, result.Stdout, value.Username, appendMode); err != nil {
			return value.fileError(args[0], err), nil
		}
		result.Stdout = ""
	}
	return result.Bounded(), nil
}

func (value *Shell) fileError(name string, err error) CommandResult {
	reason := errNotExist.Error()
	switch {
	case errors.Is(err, errPermission):
		reason = errPermission.Error()
	case errors.Is(err, errIsDirectory):
		reason = errIsDirectory.Error()
	case errors.Is(err, errNotDirectory):
		reason = errNotDirectory.Error()
	case errors.Is(err, errQuota):
		reason = errQuota.Error()
	}
	return CommandResult{Stderr: name + ": " + reason + "\n", Status: 1}
}
func (value *Shell) run(ctx context.Context, args []string, incoming string) (CommandResult, error) {
	name := path.Base(args[0])
	rest := args[1:]
	if strings.HasPrefix(args[0], "/") {
		parent := path.Dir(args[0])
		if parent != "/bin" && parent != "/usr/bin" && parent != "/sbin" && parent != "/usr/sbin" && parent != "/usr/local/bin" {
			return CommandResult{Stderr: "bash: " + args[0] + ": No such file or directory\n", Status: 127}, nil
		}
	}
	if name == "curl" || name == "wget" {
		if value.Retrieve == nil {
			return CommandResult{Stderr: name + ": Network is unreachable\n", Status: 1}, nil
		}
		return value.Retrieve(ctx, args)
	}
	switch name {
	case "ssh", "scp", "nc", "ncat", "ping", "dig", "ftp", "tftp":
		return CommandResult{Stderr: name + ": Network is unreachable\n", Status: 1}, nil
	case "sh", "bash":
		return CommandResult{Stderr: "bash: nested shell unavailable\n", Status: 2}, nil
	case "true", ":":
		return CommandResult{}, nil
	case "false":
		return CommandResult{Status: 1}, nil
	case "exit":
		status := value.Status
		if len(rest) > 0 {
			if parsed, err := strconv.Atoi(rest[0]); err == nil {
				status = parsed % 256
				if status < 0 {
					status += 256
				}
			}
		}
		return CommandResult{Status: status, Close: true}, nil
	case "pwd":
		return CommandResult{Stdout: value.CWD + "\n"}, nil
	case "cd":
		target := value.Home
		if len(rest) > 0 {
			target = value.Resolve(rest[0])
		}
		if !value.Tree.Dirs[target] {
			if _, ok := value.Tree.Files[target]; ok {
				return CommandResult{}, errNotDirectory
			}
			return CommandResult{}, errNotExist
		}
		if len(target) > CWDBytes {
			return CommandResult{Stderr: "cd: directory byte limit reached\n", Status: 1}, nil
		}
		if err := value.setEnv("PWD", target); err != nil {
			return CommandResult{Stderr: "cd: " + err.Error() + "\n", Status: 1}, nil
		}
		value.CWD = target
		return CommandResult{}, nil
	case "hostname":
		return CommandResult{Stdout: value.Persona.Hostname + "\n"}, nil
	case "whoami":
		return CommandResult{Stdout: value.Username + "\n"}, nil
	case "id":
		uid := "1000"
		if value.Username == "root" {
			uid = "0"
		}
		if len(rest) == 1 && rest[0] == "-u" {
			return CommandResult{Stdout: uid + "\n"}, nil
		}
		return CommandResult{Stdout: "uid=" + uid + "(" + value.Username + ") gid=" + uid + "(" + value.Username + ") groups=" + uid + "(" + value.Username + ")\n"}, nil
	case "uname":
		fields := []struct {
			short byte
			long  string
			text  string
		}{
			{'s', "--kernel-name", "Linux"},
			{'n', "--nodename", value.Persona.Hostname},
			{'r', "--kernel-release", "6.1.0-28-amd64"},
			{'v', "--kernel-version", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22)"},
			{'m', "--machine", "x86_64"},
			{'p', "--processor", "unknown"},
			{'i', "--hardware-platform", "unknown"},
			{'o', "--operating-system", "GNU/Linux"},
		}
		selected := map[byte]bool{}
		all, endOptions := false, false
		for _, argument := range rest {
			if !endOptions && argument == "--" {
				endOptions = true
				continue
			}
			if endOptions || argument == "-" || !strings.HasPrefix(argument, "-") {
				return CommandResult{Stderr: "uname: extra operand '" + argument + "'\n", Status: 1}, nil
			}
			options := argument[1:]
			if strings.HasPrefix(argument, "--") {
				options = ""
				if argument == "--all" {
					options = "a"
				}
				for _, field := range fields {
					if argument == field.long {
						options = string(field.short)
						break
					}
				}
				if options == "" {
					return CommandResult{Stderr: "uname: unrecognized option '" + argument + "'\n", Status: 1}, nil
				}
			}
			for index := 0; index < len(options); index++ {
				option := options[index]
				if option == 'a' {
					all = true
					continue
				}
				if !strings.ContainsRune("snrvmpio", rune(option)) {
					return CommandResult{Stderr: "uname: invalid option '" + string(option) + "'\n", Status: 1}, nil
				}
				selected[option] = true
			}
		}
		if !all && len(selected) == 0 {
			selected['s'] = true
		}
		output := []string{}
		for _, field := range fields {
			if all {
				if field.short == 'p' || field.short == 'i' {
					continue
				}
			} else if !selected[field.short] {
				continue
			}
			output = append(output, field.text)
		}
		return CommandResult{Stdout: strings.Join(output, " ") + "\n"}, nil
	case "echo":
		noNewline := len(rest) > 0 && rest[0] == "-n"
		if noNewline {
			rest = rest[1:]
		}
		suffix := "\n"
		if noNewline {
			suffix = ""
		}
		return CommandResult{Stdout: strings.Join(rest, " ") + suffix}, nil
	case "printf":
		if len(rest) == 0 {
			return CommandResult{Stderr: "printf: missing format\n", Status: 2}, nil
		}
		text, err := renderPrintf(rest[0], rest[1:])
		if err != nil {
			return CommandResult{Stderr: "printf: invalid format\n", Status: 1}, nil
		}
		return CommandResult{Stdout: text}, nil
	case "env":
		keys := make([]string, 0, len(value.Env))
		for key := range value.Env {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		var output strings.Builder
		for _, key := range keys {
			output.WriteString(key + "=" + value.Env[key] + "\n")
		}
		return CommandResult{Stdout: output.String()}, nil
	case "export":
		for _, item := range rest {
			key, text, found := strings.Cut(item, "=")
			if !found || !environmentKeyPattern.MatchString(key) {
				return CommandResult{Stderr: "export: invalid identifier\n", Status: 1}, nil
			}
			if err := value.setEnv(key, text); err != nil {
				return CommandResult{Stderr: "export: " + err.Error() + "\n", Status: 1}, nil
			}
		}
		return CommandResult{}, nil
	case "ls":
		return value.ls(rest), nil
	case "cat":
		var output strings.Builder
		if len(rest) == 0 {
			output.WriteString(incoming)
		}
		for _, item := range rest {
			if strings.HasPrefix(item, "-") {
				continue
			}
			text, err := value.Tree.Read(value.Resolve(item))
			if err != nil {
				return value.fileError("cat", err), nil
			}
			output.WriteString(text)
		}
		return CommandResult{Stdout: output.String()}, nil
	case "head", "tail":
		count := 10
		files := []string{}
		for i := 0; i < len(rest); i++ {
			if rest[i] == "-n" && i+1 < len(rest) {
				count, _ = strconv.Atoi(rest[i+1])
				i++
			} else if !strings.HasPrefix(rest[i], "-") {
				files = append(files, rest[i])
			}
		}
		text := incoming
		if len(files) > 0 {
			var err error
			text, err = value.Tree.Read(value.Resolve(files[0]))
			if err != nil {
				return value.fileError(name, err), nil
			}
		}
		lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
		if count < 0 {
			count = 0
		}
		if name == "tail" && count < len(lines) {
			lines = lines[len(lines)-count:]
		} else if name == "head" && count < len(lines) {
			lines = lines[:count]
		}
		return CommandResult{Stdout: strings.Join(lines, "\n") + "\n"}, nil
	case "grep":
		return value.grep(rest, incoming), nil
	case "awk":
		return value.awk(rest, incoming), nil
	case "sed":
		return value.sed(rest, incoming), nil
	case "uptime":
		return value.uptime(rest), nil
	case "wc":
		count := len(incoming)
		if contains(rest, "-l") {
			count = strings.Count(incoming, "\n")
		} else if contains(rest, "-w") {
			count = len(strings.Fields(incoming))
		} else if !contains(rest, "-c") {
			return CommandResult{Stdout: fmt.Sprintf("%d %d %d\n", strings.Count(incoming, "\n"), len(strings.Fields(incoming)), len(incoming))}, nil
		}
		return CommandResult{Stdout: strconv.Itoa(count) + "\n"}, nil
	case "touch", "mkdir", "rm":
		return value.filesystem(name, rest), nil
	case "find":
		return value.find(rest), nil
	case "ps":
		return CommandResult{Stdout: fmt.Sprintf("  PID TTY          TIME CMD\n    1 ?        00:00:01 systemd\n  412 ?        00:00:00 nginx\n%5s pts/0    00:00:00 bash\n", value.pidValue)}, nil
	case "ss":
		return CommandResult{Stdout: fmt.Sprintf("State  Recv-Q Send-Q Local Address:Port Peer Address:Port\nLISTEN 0      128    0.0.0.0:%d         0.0.0.0:*\nLISTEN 0      511    127.0.0.1:%d     0.0.0.0:*\n", value.Persona.SSHPort, value.Persona.HTTPPort)}, nil
	case "date":
		now := time.Now()
		if contains(rest, "-u") || contains(rest, "--utc") {
			now = now.UTC()
		}
		return CommandResult{Stdout: now.Format("Mon Jan  2 15:04:05 MST 2006") + "\n"}, nil
	case "which":
		if len(rest) == 0 {
			return CommandResult{Status: 1}, nil
		}
		found := value.which(rest[0])
		if found == "" {
			return CommandResult{Status: 1}, nil
		}
		return CommandResult{Stdout: found + "\n"}, nil
	case "help":
		return CommandResult{Stdout: "GNU bash, version 5.2.15(1)-release (x86_64-pc-linux-gnu)\ncd  date  echo  exit  export  false  printf  pwd  true  which\n"}, nil
	default:
		return CommandResult{Stderr: "bash: " + name + ": command not found\n", Status: 127}, nil
	}
}
func (value *Shell) ls(args []string) CommandResult {
	targets := []string{}
	showAll, long := false, false
	for _, item := range args {
		if strings.HasPrefix(item, "-") {
			showAll = showAll || strings.Contains(item, "a")
			long = long || strings.Contains(item, "l")
		} else {
			targets = append(targets, item)
		}
	}
	if len(targets) == 0 {
		targets = []string{"."}
	}
	var output strings.Builder
	writeLong := func(file, name string) {
		mode := "-rw-r--r--"
		size := len(value.Tree.Files[file])
		if value.Tree.Dirs[file] {
			mode, size = "drwxr-xr-x", 0
		}
		output.WriteString(mode + " 1 " + value.Username + " " + value.Username + " " + strconv.Itoa(size) + " Nov 24 00:00 " + name + "\n")
	}
	for index, target := range targets {
		resolved := value.Resolve(target)
		if _, ok := value.Tree.Files[resolved]; ok {
			if long {
				writeLong(resolved, path.Base(resolved))
			} else {
				output.WriteString(path.Base(resolved) + "\n")
			}
			continue
		}
		if !value.Tree.Dirs[resolved] {
			return value.fileError("ls", errNotExist)
		}
		names := []string{}
		for file := range value.Tree.Files {
			if path.Dir(file) == resolved {
				names = append(names, path.Base(file))
			}
		}
		for directory := range value.Tree.Dirs {
			if directory != resolved && path.Dir(directory) == resolved {
				names = append(names, path.Base(directory)+"/")
			}
		}
		sort.Strings(names)
		if len(targets) > 1 {
			if index > 0 {
				output.WriteString("\n")
			}
			output.WriteString(resolved + ":\n")
		}
		for _, item := range names {
			if !showAll && strings.HasPrefix(item, ".") {
				continue
			}
			if long {
				writeLong(path.Join(resolved, item), item)
			} else {
				output.WriteString(item + "  ")
			}
		}
		if !long && len(names) > 0 {
			output.WriteString("\n")
		}
	}
	return CommandResult{Stdout: output.String()}
}

func (value *Shell) filesystem(name string, args []string) CommandResult {
	paths := []string{}
	for _, item := range args {
		if !strings.HasPrefix(item, "-") {
			paths = append(paths, value.Resolve(item))
		}
	}
	if len(paths) == 0 {
		return CommandResult{Stderr: name + ": missing operand\n", Status: 1}
	}
	switch name {
	case "touch":
		for _, file := range paths {
			if err := value.Tree.Write(file, "", value.Username, true); err != nil {
				return value.fileError(name, err)
			}
		}
	case "mkdir":
		parents := contains(args, "-p") || contains(args, "--parents")
		missing := map[string]bool{}
		for _, directory := range paths {
			if !value.Tree.Writable(directory+"/x", value.Username) {
				return value.fileError(name, errPermission)
			}
			current := directory
			for {
				if _, exists := value.Tree.Files[current]; exists {
					return value.fileError(name, errNotDirectory)
				}
				if value.Tree.Dirs[current] {
					break
				}
				missing[current] = true
				parent := path.Dir(current)
				if parent == current {
					break
				}
				if !parents {
					if !value.Tree.Dirs[parent] {
						return value.fileError(name, errNotExist)
					}
					break
				}
				current = parent
			}
		}
		if len(value.Tree.Dirs)+len(value.Tree.Files)+len(missing) > MaxEntries {
			return value.fileError(name, errQuota)
		}
		for directory := range missing {
			value.Tree.Dirs[directory] = true
		}
	case "rm":
		recursive := contains(args, "-r") || contains(args, "-rf")
		force := contains(args, "-f") || contains(args, "-rf")
		for _, file := range paths {
			if value.Tree.BaseFiles[file] {
				return value.fileError(name, errPermission)
			}
			if _, exists := value.Tree.Files[file]; exists {
				delete(value.Tree.Files, file)
				continue
			}
			if value.Tree.Dirs[file] {
				if !recursive {
					return value.fileError(name, errIsDirectory)
				}
				for item := range value.Tree.Files {
					if strings.HasPrefix(item, file+"/") {
						delete(value.Tree.Files, item)
					}
				}
				for item := range value.Tree.Dirs {
					if strings.HasPrefix(item, file+"/") {
						delete(value.Tree.Dirs, item)
					}
				}
				delete(value.Tree.Dirs, file)
				continue
			}
			if !force {
				return value.fileError(name, errNotExist)
			}
		}
	}
	return CommandResult{}
}

func (value *Shell) find(args []string) CommandResult {
	if len(args) == 0 {
		args = []string{"."}
	}
	root := value.Resolve(args[0])
	if !value.Tree.Dirs[root] {
		if _, ok := value.Tree.Files[root]; !ok {
			return value.fileError("find", errNotExist)
		}
	}
	pattern := "*"
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-name" {
			pattern = args[i+1]
		}
	}
	names := []string{}
	for file := range value.Tree.Files {
		if (file == root || strings.HasPrefix(file, strings.TrimSuffix(root, "/")+"/")) && globMatch(pattern, path.Base(file)) {
			names = append(names, file)
		}
	}
	for directory := range value.Tree.Dirs {
		if (directory == root || strings.HasPrefix(directory, strings.TrimSuffix(root, "/")+"/")) && globMatch(pattern, path.Base(directory)) {
			names = append(names, directory)
		}
	}
	sort.Strings(names)
	return CommandResult{Stdout: strings.Join(names, "\n") + suffixIf(names)}
}

func globMatch(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	expression := "^" + regexp.QuoteMeta(pattern)
	expression = strings.ReplaceAll(expression, "\\*", ".*")
	expression = strings.ReplaceAll(expression, "\\?", ".") + "$"
	matched, _ := regexp.MatchString(expression, value)
	return matched
}

func contains(values []string, needle string) bool {
	for _, value := range values {
		if value == needle {
			return true
		}
	}
	return false
}

func suffixIf(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return "\n"
}

func (value *Shell) which(name string) string {
	name = path.Base(name)
	if name == "" || name == "." || name == "/" {
		return ""
	}
	for _, dir := range strings.Split(value.Env["PATH"], ":") {
		candidate := path.Join(dir, name)
		if _, ok := value.Tree.Files[candidate]; ok {
			return candidate
		}
	}
	return ""
}

func renderPrintf(format string, args []string) (string, error) {
	var unescaped strings.Builder
	for i := 0; i < len(format); i++ {
		if format[i] != 92 || i+1 >= len(format) {
			unescaped.WriteByte(format[i])
			continue
		}
		switch format[i+1] {
		case 'n':
			unescaped.WriteByte(10)
			i++
		case 't':
			unescaped.WriteByte(9)
			i++
		case 92:
			unescaped.WriteByte(92)
			i++
		default:
			unescaped.WriteByte(format[i])
		}
	}
	format = unescaped.String()
	var out strings.Builder
	arg := 0
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			out.WriteByte(format[i])
			continue
		}
		if i+1 >= len(format) {
			return "", errors.New("invalid format")
		}
		switch format[i+1] {
		case '%':
			out.WriteByte('%')
			i++
		case 's':
			text := ""
			if arg < len(args) {
				text = args[arg]
				arg++
			}
			out.WriteString(text)
			i++
		case 'd':
			n := int64(0)
			if arg < len(args) {
				parsed, err := strconv.ParseInt(strings.TrimSpace(args[arg]), 10, 64)
				if err == nil {
					n = parsed
				}
				arg++
			}
			out.WriteString(strconv.FormatInt(n, 10))
			i++
		default:
			return "", errors.New("invalid format")
		}
	}
	return out.String(), nil
}
