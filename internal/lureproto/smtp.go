package lureproto

import (
	"bufio"
	"context"
	"encoding/base64"
	"net"
	"strings"
)

func serveSMTP(ctx context.Context, server *Server, conn net.Conn, peer string) {
	host := hostname(server.Runtime)
	reader := bufio.NewReaderSize(conn, maxLine)
	for {
		line, err := readLine(reader)
		if err != nil {
			return
		}
		command, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(strings.TrimSpace(command)) {
		case "EHLO", "HELO":
			writeString(conn, fmtBanner("250-%s\r\n250 AUTH LOGIN PLAIN\r\n", host))
		case "AUTH":
			mechanism, rest, _ := strings.Cut(strings.TrimSpace(arg), " ")
			switch strings.ToUpper(mechanism) {
			case "PLAIN":
				user, password := decodePLAIN(rest)
				if password == "" {
					writeString(conn, "334 \r\n")
					payload, err := readLine(reader)
					if err != nil {
						return
					}
					user, password = decodePLAIN(payload)
				}
				match, ok := matchPresented(server, password)
				server.record(ctx, peer, "smtp", user, match, ok)
				writeAuthReply(conn, ok)
				return
			case "LOGIN":
				writeString(conn, "334 VXNlcm5hbWU6\r\n")
				userLine, err := readLine(reader)
				if err != nil {
					return
				}
				writeString(conn, "334 UGFzc3dvcmQ6\r\n")
				passLine, err := readLine(reader)
				if err != nil {
					return
				}
				user := decodeB64(userLine)
				password := decodeB64(passLine)
				match, ok := matchPresented(server, password)
				server.record(ctx, peer, "smtp", user, match, ok)
				writeAuthReply(conn, ok)
				return
			default:
				writeString(conn, "504 Unrecognized authentication type.\r\n")
			}
		case "MAIL", "RCPT", "DATA", "RSET", "NOOP":
			writeString(conn, "530 Authentication required.\r\n")
		case "QUIT":
			writeString(conn, "221 Bye\r\n")
			return
		default:
			writeString(conn, "500 Unrecognized command.\r\n")
		}
	}
}

func writeAuthReply(conn net.Conn, ok bool) {
	if ok {
		writeString(conn, "235 Authentication successful.\r\n")
		return
	}
	writeString(conn, "535 Authentication failed.\r\n")
}

func decodeB64(value string) string {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return ""
	}
	return string(raw)
}

func decodePLAIN(value string) (string, string) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return "", ""
	}
	parts := strings.Split(string(raw), "\x00")
	switch len(parts) {
	case 3:
		return parts[1], parts[2]
	case 2:
		return parts[0], parts[1]
	default:
		return "", ""
	}
}
