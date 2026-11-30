package control

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"

	"github.com/Coff0xc/agentharbor/internal/api"
)

//go:embed web/*
var assets embed.FS

func isStatic(path string) bool {
	return path == "/" || strings.HasPrefix(path, "/assets/")
}

func uiHandler() http.Handler {
	content, err := fs.Sub(assets, "web")
	if err != nil {
		panic(err)
	}
	return http.FileServer(http.FS(content))
}

func (value *Server) index(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path != "/" {
		api.NoRoute(writer, request)
		return
	}
	content, err := fs.Sub(assets, "web")
	if err != nil {
		api.NoRoute(writer, request)
		return
	}
	http.ServeFileFS(writer, request, content, "index.html")
}
