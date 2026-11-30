package lureproto

import (
	"bufio"
	"context"
	"net"
	"strings"
)

func serveFTP(ctx context.Context, server *Server, conn net.Conn, peer string) {
	reader := bufio.NewReaderSize(conn, maxLine)
	user := ""
	for {
		line, err := readLine(reader)
		if err != nil {
			return
		}
		command, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(strings.TrimSpace(command)) {
		case "USER":
			user = strings.TrimSpace(arg)
			writeString(conn, "331 Please specify the password.\r\n")
		case "PASS":
			match, ok := matchPresented(server, strings.TrimSpace(arg))
			server.record(ctx, peer, "ftp", user, match, ok)
			if ok {
				writeString(conn, "230 Login successful.\r\n")
			} else {
				writeString(conn, "530 Login incorrect.\r\n")
			}
			return
		case "QUIT":
			writeString(conn, "221 Goodbye.\r\n")
			return
		case "SYST":
			writeString(conn, "215 UNIX Type: L8\r\n")
		case "FEAT", "PWD", "TYPE", "PASV", "EPSV", "AUTH":
			writeString(conn, "530 Please login with USER and PASS.\r\n")
		default:
			writeString(conn, "500 Unknown command.\r\n")
		}
	}
}
