package gateway

import (
	"fmt"
	"strings"
	"text/template"
)

// Config is the input to the Envoy bootstrap generator.
type Config struct {
	// Listen is the public listener, e.g. "0.0.0.0:443".
	Listen string
	// AdminListen is the Envoy admin endpoint; bind to loopback only.
	AdminListen string
	// ExtProcListen is the decision gRPC server, e.g. "127.0.0.1:9099".
	ExtProcListen string
	// RealClusters maps a route name to "host:port" for the genuine business.
	RealClusters map[string]string
	// HoneypotClusters maps a honeypot name to "host:port".
	HoneypotClusters map[string]string
	// DefaultCluster is used when the decision service cannot be reached.
	// It must be a honeypot, never the real business (fail closed).
	DefaultCluster string
	// StatsdListen is optional.
	StatsdListen string
	// TLSCert/TLSKey enable the TLS listener; empty means cleartext (internal use only).
	TLSCert, TLSKey string
	// RequestTimeout applies to upstream requests.
	RequestTimeout string
}

var bootstrap = template.Must(template.New("envoy").Parse(`static_resources:
  listeners:
  - name: public
    address:
      socket_address:
        address: {{ .ListenIP }}
        port_value: {{ .ListenPort }}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: public
          stream_idle_timeout: 300s
          request_timeout: {{ .RequestTimeout }}
          use_remote_address: true
          xff_num_trusted_hops: 0
          skip_xff_append: true
{{ .RoutesInline }}
          http_filters:
          - name: envoy.filters.http.lua
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua
              inline_code: |
                function envoy_on_request(request_handle)
                  local headers = request_handle:headers()
                  -- Strip any client-supplied decision headers first.
                  headers:remove("x-sahara-source")
                  headers:remove("x-sahara-action")
                  headers:remove("x-sahara-cluster")
                  headers:remove("x-sahara-reason")
                  headers:remove("x-sahara-sticky")
                  headers:remove("x-sahara-real")
                  local ok, err = pcall(function()
                    local src = request_handle:streamInfo():downstreamDirectRemoteAddress()
                    if src then headers:add("x-sahara-source", string.gsub(tostring(src), ":[0-9]+$", "")) end
                  end)
                  if not ok then request_handle:logErr("gateway lua: " .. tostring(err)) end
                  headers:add("x-sahara-real", "{{ .RealName }}")
                end
          - name: envoy.filters.http.ext_proc
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
              grpc_service:
                envoy_grpc:
                  cluster_name: decision
                timeout: 0.2s
              failure_mode_allow: false
              processing_mode:
                request_header_mode: SEND
                response_header_mode: SKIP
                request_body_mode: NONE
                response_body_mode: NONE
                request_trailer_mode: SKIP
                response_trailer_mode: SKIP
              message_timeout: 0.2s
              metadata_options:
                forwarding_namespaces:
                  untyped:
                  - sahara.gateway
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
{{ if .TLSCert }}
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context:
            tls_params:
              tls_minimum_protocol_version: TLSv1_2
            alpn_protocols: ["h2", "http/1.1"]
            tls_certificates:
            - certificate_chain: { filename: "{{ .TLSCert }}" }
              private_key: { filename: "{{ .TLSKey }}" }
{{ end }}
  clusters:
  - name: decision
    connect_timeout: 0.2s
    type: STATIC
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: decision
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address:
                address: {{ .ExtProcIP }}
                port_value: {{ .ExtProcPort }}
    typed_extension_protocol_options:
      envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
        "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
        explicit_http_config:
          http2_protocol_options: {}
{{ range $name, $addr := .RealClusters }}
  - name: real-{{ $name }}
    connect_timeout: 1s
    type: STRICT_DNS
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: real-{{ $name }}
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address:
                address: {{ $addr.IP }}
                port_value: {{ $addr.Port }}
{{ end }}
{{ range $name, $addr := .HoneypotClusters }}
  - name: honeypot-{{ $name }}
    connect_timeout: 1s
    type: STRICT_DNS
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: honeypot-{{ $name }}
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address:
                address: {{ $addr.IP }}
                port_value: {{ $addr.Port }}
{{ end }}
  - name: fail-closed
    connect_timeout: 0.5s
    type: STATIC
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: fail-closed
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address:
                address: 127.0.0.1
                port_value: 9
layered_runtime:
  layers:
  - name: static-layer
    static_layer:
      overload:
        global_downstream_max_connections: 50000
admin:
  access_log_path: /dev/null
  address:
    socket_address:
      address: 127.0.0.1
      port_value: {{ .AdminPort }}
`))

// Render produces the Envoy bootstrap YAML plus the route table document.
// Routing is driven by the decision header, so routes live in a separate
// snippet that the runtime applies via RDS or a file-based route config.
func (cfg Config) Render() (string, error) {
	listenIP, listenPort := splitHostPort(cfg.Listen)
	extIP, extPort := splitHostPort(cfg.ExtProcListen)
	_, adminPort := splitHostPort(cfg.AdminListen)
	if cfg.RequestTimeout == "" {
		cfg.RequestTimeout = "15s"
	}
	if cfg.DefaultCluster == "" {
		return "", fmt.Errorf("default cluster is required and must be a honeypot")
	}
	data := struct {
		ListenIP, ListenPort           string
		ExtProcIP, ExtProcPort         string
		AdminPort, RequestTimeout      string
		TLSCert, TLSKey                string
		RealClusters, HoneypotClusters map[string]addr
		RealName                       string
		RoutesInline                   string
	}{}
	data.ListenIP, data.ListenPort = listenIP, listenPort
	data.ExtProcIP, data.ExtProcPort = extIP, extPort
	data.AdminPort, data.RequestTimeout = adminPort, cfg.RequestTimeout
	data.TLSCert, data.TLSKey = cfg.TLSCert, cfg.TLSKey
	data.RealClusters = map[string]addr{}
	for name, a := range cfg.RealClusters {
		ip, port := splitHostPort(a)
		data.RealClusters[name] = addr{IP: ip, Port: port}
	}
	data.HoneypotClusters = map[string]addr{}
	for name, a := range cfg.HoneypotClusters {
		ip, port := splitHostPort(a)
		data.HoneypotClusters[name] = addr{IP: ip, Port: port}
	}
	// Inline the route table so a single bootstrap is enough for deployment.
	routes, err := cfg.Routes()
	if err != nil {
		return "", err
	}
	// Indent the route table to sit inside http_connection_manager.
	nl := string(rune(10))
	routes = strings.TrimSuffix(routes, "  response_headers_to_add:"+string(nl)+"  - header: { key: server, value: nginx }"+string(nl))
	var indented strings.Builder
	for _, line := range strings.Split(strings.TrimRight(routes, string(nl)), string(nl)) {
		indented.WriteString("          " + line + string(nl))
	}
	data.RoutesInline = strings.TrimRight(indented.String(), string(nl))
	for name := range cfg.RealClusters {
		data.RealName = name
		break
	}
	var out strings.Builder
	if err := bootstrap.Execute(&out, data); err != nil {
		return "", err
	}
	return out.String(), nil
}

// Routes renders the route configuration. Envoy caches the matched route
// before ext_proc returns, so the decision service MUST set
// clear_route_cache; these matches then run against the headers it set.
// Each match uses a single headers: list — a second headers: key in YAML
// overwrites the first, which previously made the mirror route match every
// request the Lua filter tagged with x-sahara-real.
func (cfg Config) Routes() (string, error) {
	if cfg.DefaultCluster == "" {
		return "", fmt.Errorf("default cluster is required")
	}
	if _, ok := cfg.HoneypotClusters[cfg.DefaultCluster]; !ok {
		return "", fmt.Errorf("default cluster %q is not a honeypot; fail-closed requires a honeypot default", cfg.DefaultCluster)
	}
	routes := strings.Builder{}
	routes.WriteString(`route_config:
  name: public_routes
  virtual_hosts:
  - name: public
    domains: [ "*" ]
    routes:
`)
	// Diverted traffic goes to the honeypot named by the decision header.
	routes.WriteString(`    - match:
        prefix: /
        headers:
        - name: x-sahara-action
          string_match: { exact: divert }
      route:
        cluster_header: x-sahara-cluster
        timeout: 15s
`)
	// Mirrored traffic goes to the real cluster and copies to the honeypot.
	for name := range cfg.RealClusters {
		routes.WriteString(fmt.Sprintf(`    - match:
        prefix: /
        headers:
        - name: x-sahara-action
          string_match: { exact: mirror }
        - name: x-sahara-real
          string_match: { exact: %s }
      route:
        cluster: real-%s
        timeout: 15s
        request_mirror_policies:
        - cluster: honeypot-%s
          runtime_fraction:
            default_value:
              numerator: 100
`, name, name, cfg.DefaultCluster))
	}
	// Explicit pass requires the decision header; without it, fail closed.
	for name := range cfg.RealClusters {
		routes.WriteString(fmt.Sprintf(`    - match:
        prefix: /
        headers:
        - name: x-sahara-action
          string_match: { exact: pass }
        - name: x-sahara-real
          string_match: { exact: %s }
      route:
        cluster: real-%s
        timeout: 15s
`, name, name))
	}
	routes.WriteString(fmt.Sprintf(`    - match: { prefix: / }
      route:
        cluster: honeypot-%s
        timeout: 15s
`, cfg.DefaultCluster))
	routes.WriteString("  response_headers_to_add:\n  - header: { key: server, value: nginx }\n")
	return routes.String(), nil
}

type addr struct{ IP, Port string }

func splitHostPort(value string) (string, string) {
	host, port, ok := strings.Cut(value, ":")
	if !ok {
		return value, ""
	}
	return host, port
}
