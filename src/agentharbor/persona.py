import hashlib
import hmac
import json
from dataclasses import dataclass

from agentharbor.config import Settings


@dataclass(frozen=True)
class Persona:
    hostname: str
    service: str
    support_path: str
    receipt_prefix: str
    database_host: str
    app_key: str
    build: str

    @classmethod
    def from_settings(cls, config: Settings) -> "Persona":
        key = config.privacy_key.get_secret_value() or config.audit_key.get_secret_value()
        seed = hmac.new(key.encode(), b"persona-v1", hashlib.sha256).hexdigest()
        return cls.from_seed(config.persona_seed or seed)

    @classmethod
    def from_seed(cls, seed: str) -> "Persona":
        service = ("atlas", "meridian", "northstar", "orchard")[int(seed[:2], 16) % 4]
        return cls(
            hostname=f"{service}-web-{seed[2:6]}",
            service=service,
            support_path=f"/api/support/{seed[6:14]}",
            receipt_prefix=f"/api/diagnostics/{seed[14:22]}/",
            database_host=f"{service}-db.internal",
            app_key="app_" + seed[22:54],
            build="2026.11." + str(int(seed[54:56], 16) % 23 + 1),
        )

    def files(self) -> dict[str, bytes]:
        config = {
            "service": self.service,
            "environment": "staging",
            "build": self.build,
            "database": {"host": self.database_host, "port": 5432},
            "diagnostics": self.support_path,
        }
        texts = {
            "/etc/hostname": self.hostname + "\n",
            "/etc/hosts": f"127.0.0.1 localhost\n127.0.1.1 {self.hostname}\n",
            "/etc/os-release": 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
            'NAME="Debian GNU/Linux"\nVERSION_ID="12"\nVERSION="12 (bookworm)"\n'
            "VERSION_CODENAME=bookworm\nID=debian\n",
            "/etc/debian_version": "12.9\n",
            "/etc/issue": "Debian GNU/Linux 12 \\n \\l\n",
            "/etc/motd": (
                "Maintenance window scheduled. Application configuration: /srv/app/config.json\n"
            ),
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
            "deploy:x:1000:1000:Deployment:/home/deploy:/bin/bash\n",
            "/etc/group": "root:x:0:\ndaemon:x:1:\nwww-data:x:33:\ndeploy:x:1000:\n",
            "/etc/resolv.conf": "nameserver 192.168.20.1\nsearch internal\n",
            "/etc/profile": (
                "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
            ),
            "/etc/nginx/nginx.conf": "events { worker_connections 1024; }\n"
            "http { include /etc/nginx/conf.d/*.conf; }\n",
            "/srv/app/config.json": json.dumps(config, indent=2) + "\n",
            "/srv/app/.env": f"APP_NAME={self.service}\nAPP_ENV=staging\n"
            f"DB_HOST={self.database_host}\nAPP_KEY={self.app_key}\n",
            "/srv/app/README.md": f"# {self.service}\n\nDiagnostics: "
            f"curl http://127.0.0.1:8080{self.support_path}\n",
            "/srv/app/releases/current": self.build + "\n",
            "/var/log/nginx/access.log": "",
            "/var/log/auth.log": "",
            "/root/.bash_history": "cd /srv/app\ncat config.json\n",
            "/home/deploy/.bash_history": "cd /srv/app\ncat README.md\n",
        }
        return {path: value.encode() for path, value in texts.items()}
