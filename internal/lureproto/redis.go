package lureproto

import (
	"bufio"
	"context"
	"io"
	"net"
	"strconv"
	"strings"
)

func serveRedis(ctx context.Context, server *Server, conn net.Conn, peer string) {
	reader := bufio.NewReaderSize(conn, maxCommand)
	authed := false
	for {
		argv, err := readRESP(reader)
		if err != nil {
			return
		}
		if len(argv) == 0 {
			continue
		}
		switch strings.ToUpper(argv[0]) {
		case "PING":
			writeString(conn, "+PONG\r\n")
		case "QUIT":
			writeString(conn, "+OK\r\n")
			return
		case "AUTH":
			password := ""
			user := "default"
			if len(argv) == 2 {
				password = argv[1]
			} else if len(argv) >= 3 {
				user, password = argv[1], argv[2]
			}
			match, ok := matchPresented(server, password)
			server.record(ctx, peer, "redis", user, match, ok)
			if ok {
				authed = true
				writeString(conn, "+OK\r\n")
			} else {
				writeString(conn, "-ERR invalid password\r\n")
			}
		case "INFO", "COMMAND", "HELLO", "SELECT":
			if !authed {
				writeString(conn, "-NOAUTH Authentication required.\r\n")
				continue
			}
			writeString(conn, "+OK\r\n")
		default:
			if !authed {
				writeString(conn, "-NOAUTH Authentication required.\r\n")
				continue
			}
			writeString(conn, "-ERR unknown command\r\n")
		}
	}
}

func readRESP(reader *bufio.Reader) ([]string, error) {
	prefix, err := reader.ReadByte()
	if err != nil {
		return nil, err
	}
	switch prefix {
	case '*':
		countLine, err := readLine(reader)
		if err != nil {
			return nil, err
		}
		count, err := strconv.Atoi(countLine)
		if err != nil || count < 0 || count > 16 {
			return nil, io.ErrUnexpectedEOF
		}
		args := make([]string, 0, count)
		for i := 0; i < count; i++ {
			marker, err := reader.ReadByte()
			if err != nil {
				return nil, err
			}
			if marker != '$' {
				return nil, io.ErrUnexpectedEOF
			}
			sizeLine, err := readLine(reader)
			if err != nil {
				return nil, err
			}
			size, err := strconv.Atoi(sizeLine)
			if err != nil || size < 0 || size > maxLine {
				return nil, io.ErrUnexpectedEOF
			}
			buf := make([]byte, size+2)
			if _, err := io.ReadFull(reader, buf); err != nil {
				return nil, err
			}
			args = append(args, string(buf[:size]))
		}
		return args, nil
	case '+', '-', ':':
		_, err := readLine(reader)
		return nil, err
	default:
		rest, err := readLine(reader)
		if err != nil {
			return nil, err
		}
		line := strings.TrimSpace(string(prefix) + rest)
		if line == "" {
			return nil, nil
		}
		return strings.Fields(line), nil
	}
}
