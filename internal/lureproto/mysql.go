package lureproto

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"

	"github.com/Coff0xc/agentharbor/internal/scenario"
)

func serveMySQL(ctx context.Context, server *Server, conn net.Conn, peer string) {
	packet, err := readMySQLPacket(conn)
	if err != nil || len(packet) < 32 {
		return
	}
	user := mysqlUsername(packet)
	// Native MySQL authentication is scrambled; this listener records the
	// username and never claims a planted-password match from the scramble.
	server.record(ctx, peer, "mysql", user, scenario.Match{}, false)
	_, _ = conn.Write(mysqlError("Access denied"))
}

func mysqlHandshake(host string) []byte {
	payload := bytes.NewBuffer(nil)
	payload.WriteByte(10)
	payload.WriteString("8.0.36-" + host)
	payload.WriteByte(0)
	_ = binary.Write(payload, binary.LittleEndian, uint32(1))
	payload.Write([]byte("12345678"))
	payload.WriteByte(0)
	_ = binary.Write(payload, binary.LittleEndian, uint16(0x0008|0x8000|0x0200)) // LONG_PASSWORD | PROTOCOL_41 | SECURE_CONNECTION
	payload.WriteByte(33)
	_ = binary.Write(payload, binary.LittleEndian, uint16(2))
	_ = binary.Write(payload, binary.LittleEndian, uint16(0x0008))
	payload.WriteByte(21)
	payload.Write(make([]byte, 10))
	payload.WriteString("123456789012")
	payload.WriteByte(0)
	payload.WriteString("mysql_native_password")
	payload.WriteByte(0)
	return mysqlPacket(0, payload.Bytes())
}

func mysqlPacket(seq byte, payload []byte) []byte {
	header := make([]byte, 4+len(payload))
	header[0] = byte(len(payload))
	header[1] = byte(len(payload) >> 8)
	header[2] = byte(len(payload) >> 16)
	header[3] = seq
	copy(header[4:], payload)
	return header
}

func mysqlError(message string) []byte {
	payload := append([]byte{0xff, 0x15, 0x04}, []byte("#28000"+message)...)
	return mysqlPacket(2, payload)
}

func readMySQLPacket(conn net.Conn) ([]byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	length := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	if length <= 0 || length > maxCommand {
		return nil, io.ErrUnexpectedEOF
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func mysqlUsername(packet []byte) string {
	if len(packet) < 32 {
		return ""
	}
	rest := packet[32:]
	end := bytes.IndexByte(rest, 0)
	if end < 0 {
		return ""
	}
	return string(rest[:end])
}
