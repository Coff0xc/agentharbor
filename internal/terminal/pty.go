package terminal

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

var errTerminalInterrupt = errors.New("terminal input interrupted")

// virtualPTY provides bounded line discipline for the virtual shell. It never
// allocates a host PTY, starts a process, or changes the host terminal settings.
// Modes are immutable once the channel starts; dimensions are updated by the
// request reader while the shell reads input on another goroutine.
type virtualPTY struct {
	term          string
	columns, rows atomic.Uint32
	modes         terminalModes
	skipLF        bool
}

type terminalModes struct {
	echo, canonical, echoErase, echoKill, echoNL, signals bool
	ignoreCR, crToNL, nlToCR, outputPost, outputNLCR      bool
	erase, kill, eof, interrupt                           byte
}

func parseTerminalModes(encoded string) (terminalModes, error) {
	m := terminalModes{echo: true, canonical: true, echoErase: true, echoKill: true,
		signals: true, crToNL: true, outputPost: true, outputNLCR: true,
		erase: 127, kill: 21, eof: 4, interrupt: 3}
	if len(encoded) > 256 {
		return m, errors.New("terminal modes too long")
	}
	data := []byte(encoded)
	for len(data) > 0 {
		op := data[0]
		data = data[1:]
		if op == 0 {
			if len(data) != 0 {
				return m, errors.New("trailing terminal modes")
			}
			return m, nil
		}
		// RFC 4254: future opcodes 160..255 stop parsing; their arguments
		// need not use the uint32 representation of known opcodes.
		if op >= 160 {
			return m, nil
		}
		if len(data) < 4 {
			return m, errors.New("truncated terminal mode")
		}
		value := binary.BigEndian.Uint32(data[:4])
		data = data[4:]
		var flag *bool
		var character *byte
		switch op {
		case ssh.ECHO:
			flag = &m.echo
		case ssh.ICANON:
			flag = &m.canonical
		case ssh.ECHOE:
			flag = &m.echoErase
		case ssh.ECHOK:
			flag = &m.echoKill
		case ssh.ECHONL:
			flag = &m.echoNL
		case ssh.ISIG:
			flag = &m.signals
		case ssh.IGNCR:
			flag = &m.ignoreCR
		case ssh.ICRNL:
			flag = &m.crToNL
		case ssh.INLCR:
			flag = &m.nlToCR
		case ssh.OPOST:
			flag = &m.outputPost
		case ssh.ONLCR:
			flag = &m.outputNLCR
		case ssh.VERASE:
			character = &m.erase
		case ssh.VKILL:
			character = &m.kill
		case ssh.VEOF:
			character = &m.eof
		case ssh.VINTR:
			character = &m.interrupt
		}
		if flag != nil {
			if value > 1 {
				return m, errors.New("invalid terminal flag")
			}
			*flag = value == 1
		}
		if character != nil {
			if value > 255 {
				return m, errors.New("invalid terminal character")
			}
			*character = byte(value)
		}
	}
	// Empty modes mean defaults. A nonempty stream must terminate.
	if len(encoded) > 0 {
		return m, errors.New("unterminated terminal modes")
	}
	return m, nil
}

func parsePTY(payload []byte) (*virtualPTY, error) {
	if len(payload) > 1024 {
		return nil, errors.New("pty request too long")
	}
	var request struct {
		Term                         string
		Columns, Rows, Width, Height uint32
		Modes                        string
	}
	if err := ssh.Unmarshal(payload, &request); err != nil {
		return nil, err
	}
	if len(request.Term) > 64 || !utf8.ValidString(request.Term) ||
		strings.IndexFunc(request.Term, unicode.IsControl) >= 0 || request.Columns > 1000 || request.Rows > 1000 {
		return nil, errors.New("invalid terminal parameters")
	}
	modes, err := parseTerminalModes(request.Modes)
	if err != nil {
		return nil, err
	}
	p := &virtualPTY{term: request.Term, modes: modes}
	if p.term == "" {
		p.term = "dumb"
	}
	p.columns.Store(80)
	p.rows.Store(24)
	// Zero dimensions are informational and MUST be ignored (RFC 4254).
	if request.Columns != 0 {
		p.columns.Store(request.Columns)
	}
	if request.Rows != 0 {
		p.rows.Store(request.Rows)
	}
	return p, nil
}

func (p *virtualPTY) resize(payload []byte) bool {
	var request struct{ Columns, Rows, Width, Height uint32 }
	if err := ssh.Unmarshal(payload, &request); err != nil || request.Columns > 1000 || request.Rows > 1000 {
		return false
	}
	if request.Columns != 0 {
		p.columns.Store(request.Columns)
	}
	if request.Rows != 0 {
		p.rows.Store(request.Rows)
	}
	return true
}

func (p *virtualPTY) applyEnvironment(shell *Shell) {
	// These bounded values belong only to this channel's virtual shell.
	_ = shell.setEnv("TERM", p.term)
	_ = shell.setEnv("COLUMNS", strconv.FormatUint(uint64(p.columns.Load()), 10))
	_ = shell.setEnv("LINES", strconv.FormatUint(uint64(p.rows.Load()), 10))
}

func (p *virtualPTY) write(w io.Writer, text string) error {
	if p.modes.outputPost && p.modes.outputNLCR {
		text = strings.ReplaceAll(text, "\n", "\r\n")
	}
	_, err := io.WriteString(w, text)
	return err
}

func (p *virtualPTY) echoByte(w io.Writer, b byte) error {
	if b < 32 && b != '\t' {
		return p.write(w, string([]byte{'^', b + 64}))
	}
	if b == 127 {
		return p.write(w, "^?")
	}
	return p.write(w, string([]byte{b}))
}

func terminalCharacter(b, want byte) bool { return want != 255 && b == want }

func (p *virtualPTY) readLine(reader *bufio.Reader, w io.Writer, touch func()) (string, bool, error) {
	line := make([]byte, 0, 128)
	inputEOF := false
	// Bound work even if input repeatedly erases or ignores characters.
	for consumed := 0; consumed < InputBytes*8; consumed++ {
		b, err := reader.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && len(line) > 0 {
				inputEOF = true
				break
			}
			return "", false, err
		}
		if touch != nil {
			touch()
		}
		if p.skipLF {
			p.skipLF = false
			if b == '\n' {
				continue
			}
		}
		if b == '\r' {
			if p.modes.ignoreCR {
				continue
			}
			if p.modes.crToNL {
				b = '\n'
				p.skipLF = true
			}
		} else if b == '\n' && p.modes.nlToCR {
			b = '\r'
		}
		if b == '\n' {
			if p.modes.echo || p.modes.echoNL {
				if err := p.write(w, "\n"); err != nil {
					return "", false, err
				}
			}
			if !utf8.Valid(line) {
				return "", true, nil
			}
			return string(line), false, nil
		}
		if p.modes.signals && terminalCharacter(b, p.modes.interrupt) {
			if p.modes.echo {
				if err := p.write(w, "^C\n"); err != nil {
					return "", false, err
				}
			}
			return "", false, errTerminalInterrupt
		}
		if p.modes.canonical {
			if terminalCharacter(b, p.modes.eof) {
				if len(line) == 0 {
					return "", false, io.EOF
				}
				if !utf8.Valid(line) {
					return "", true, nil
				}
				return string(line), false, nil
			}
			if terminalCharacter(b, p.modes.erase) || (p.modes.erase == 127 && b == 8) {
				if len(line) > 0 {
					_, size := utf8.DecodeLastRune(line)
					line = line[:len(line)-size]
					if p.modes.echo {
						if p.modes.echoErase {
							err = p.write(w, "\b \b")
						} else {
							err = p.echoByte(w, b)
						}
						if err != nil {
							return "", false, err
						}
					}
				}
				continue
			}
			if terminalCharacter(b, p.modes.kill) {
				line = line[:0]
				if p.modes.echo {
					if err = p.echoByte(w, b); err != nil {
						return "", false, err
					}
					if p.modes.echoKill {
						if err = p.write(w, "\n"); err != nil {
							return "", false, err
						}
					}
				}
				continue
			}
		}
		if len(line) >= InputBytes {
			return "", true, nil
		}
		line = append(line, b)
		if p.modes.echo {
			if err = p.echoByte(w, b); err != nil {
				return "", false, err
			}
		}
	}
	if !inputEOF || !utf8.Valid(line) {
		return "", true, nil
	}
	return string(line), false, nil
}
