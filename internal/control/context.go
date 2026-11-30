package control

import (
	"context"

	"github.com/Coff0xc/agentharbor/internal/nodes"
)

type identityContextKey struct{}

func withIdentity(ctx context.Context, identity nodes.Identity) context.Context {
	return context.WithValue(ctx, identityContextKey{}, identity)
}

func identityFrom(ctx context.Context) (nodes.Identity, bool) {
	value, ok := ctx.Value(identityContextKey{}).(nodes.Identity)
	return value, ok
}
