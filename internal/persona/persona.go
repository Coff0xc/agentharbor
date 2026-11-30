package persona

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
)

type Persona struct {
	// ExtraFiles are immutable, validated scenario artifacts for the virtual tree.
	// They are never paths opened on the host filesystem.
	ExtraFiles    map[string]string `json:"-"`
	Hostname      string            `json:"hostname"`
	Service       string            `json:"service"`
	SupportPath   string            `json:"support_path"`
	ReceiptPrefix string            `json:"receipt_prefix"`
	DatabaseHost  string            `json:"database_host"`
	AppKey        string            `json:"app_key"`
	Build         string            `json:"build"`
	SSHPort       int               `json:"ssh_port"`
	HTTPPort      int               `json:"http_port"`
}

func FromSettings(privacy, audit, seed string, sshPort, httpPort int) Persona {
	if seed == "" {
		key := privacy
		if key == "" {
			key = audit
		}
		digest := hmac.New(sha256.New, []byte(key))
		digest.Write([]byte("persona-v1"))
		seed = hex.EncodeToString(digest.Sum(nil))
	}
	return FromSeed(seed, sshPort, httpPort)
}

func FromSeed(seed string, sshPort, httpPort int) Persona {
	if len(seed) < 56 {
		panic("persona.FromSeed requires a seed of at least 56 characters")
	}
	prefix, _ := strconv.ParseUint(seed[:2], 16, 8)
	services := []string{"atlas", "meridian", "northstar", "orchard"}
	service := services[int(prefix)%len(services)]
	buildByte, _ := strconv.ParseUint(seed[54:56], 16, 8)
	return Persona{
		Hostname: fmt.Sprintf("%s-web-%s", service, seed[2:6]), Service: service,
		SupportPath:   fmt.Sprintf("/api/support/%s", seed[6:14]),
		ReceiptPrefix: fmt.Sprintf("/api/diagnostics/%s/", seed[14:22]),
		DatabaseHost:  fmt.Sprintf("%s-db.internal", service), AppKey: "app_" + seed[22:54],
		Build: "2026.11." + strconv.Itoa(int(buildByte)%23+1), SSHPort: sshPort, HTTPPort: httpPort,
	}
}

// WithProject receives an already validated scenario ID.
func (value Persona) WithProject(project string) Persona {
	if project != "" {
		value.Service = project
		value.Hostname = project + "-web"
		value.DatabaseHost = project + "-db.internal"
	}
	return value
}

func (value Persona) Files() map[string]string {
	config, _ := json.MarshalIndent(map[string]any{
		"service": value.Service, "environment": "staging", "build": value.Build,
		"database":    map[string]any{"host": value.DatabaseHost, "port": 5432},
		"diagnostics": value.SupportPath,
	}, "", "  ")
	files := map[string]string{
		"/etc/hostname":       value.Hostname + "\n",
		"/etc/hosts":          "127.0.0.1 localhost\n127.0.1.1 " + value.Hostname + "\n",
		"/etc/os-release":     "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION=\"12 (bookworm)\"\nVERSION_CODENAME=bookworm\nID=debian\n",
		"/etc/debian_version": "12.9\n", "/etc/issue": "Debian GNU/Linux 12 \\n \\l\n",
		"/etc/motd":                 "Maintenance window scheduled. Application configuration: /srv/app/config.json\n",
		"/etc/passwd":               "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\ndeploy:x:1000:1000:Deployment:/home/deploy:/bin/bash\n",
		"/etc/group":                "root:x:0:\ndaemon:x:1:\nwww-data:x:33:\ndeploy:x:1000:\n",
		"/etc/resolv.conf":          "nameserver 192.168.20.1\nsearch internal\n",
		"/etc/profile":              "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n",
		"/etc/nginx/nginx.conf":     "events { worker_connections 1024; }\nhttp { include /etc/nginx/conf.d/*.conf; }\n",
		"/srv/app/config.json":      string(config) + "\n",
		"/srv/app/.env":             fmt.Sprintf("APP_NAME=%s\nAPP_ENV=staging\nDB_HOST=%s\nAPP_KEY=%s\n", value.Service, value.DatabaseHost, value.AppKey),
		"/srv/app/README.md":        fmt.Sprintf("# %s\n\nDiagnostics: curl http://127.0.0.1:%d%s\n", value.Service, value.HTTPPort, value.SupportPath),
		"/srv/app/releases/current": value.Build + "\n", "/var/log/nginx/access.log": "", "/var/log/auth.log": "",
		"/root/.bash_history":        "cd /srv/app\ncat config.json\n",
		"/home/deploy/.bash_history": "cd /srv/app\ncat README.md\n",
	}
	for _, name := range []string{
		"bash", "sh", "true", "false", "echo", "printf", "pwd", "cat", "ls", "mkdir", "rm", "touch",
		"find", "grep", "awk", "sed", "head", "tail", "wc", "ps", "ss", "hostname", "whoami", "id",
		"uname", "env", "date", "which", "curl", "wget", "help",
	} {
		files["/bin/"+name] = ""
		files["/usr/bin/"+name] = ""
	}
	files["/proc/1/cgroup"] = "0::/init.scope\n"
	files["/proc/cpuinfo"] = "processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 85\nmodel name\t: Intel(R) Xeon(R) CPU\n"
	for name, content := range value.ExtraFiles {
		files[name] = content
	}
	return files
}
