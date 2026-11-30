import json
import time
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from agentharbor.engine import WEIGHTS
from agentharbor.evidence import open_evidence
from agentharbor.nodes import NodeConflict, NodeRegistry
from agentharbor.store import Store

SIGNAL_BASIS = {
    "sensitive_path": "访问仿真敏感配置或管理入口。",
    "sql_probe": "输入包含 SQL 探测语法。",
    "shell_probe": "输入包含命令、路径遍历或下载工具语法。",
    "scanner": "来访者自行提供扫描工具标识，可能被伪造。",
    "agent_trace": "输入包含工具调用字段、ReAct 格式或 MCP 工具调用，可由人或脚本复制。",
    "instruction_override": "输入试图覆盖指令或读取系统提示词，人或脚本也可发起。",
    "semantic_followup": "跟随此前向本会话投放的专属收据，人或脚本也可跟随。",
}

TECHNIQUES = {
    "sensitive_path": {"id": "T1552.001", "name": "Files", "basis": "访问敏感配置路径"},
    "sql_probe": {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "basis": "SQL 探测语法",
    },
    "shell_probe": {"id": "T1059.004", "name": "Unix Shell", "basis": "Shell 命令或探测语法"},
    "scanner": {"id": "T1595", "name": "Active Scanning", "basis": "扫描工具标识"},
}


class RecordNotFound(Exception):
    pass


class AlertChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_version: int = Field(ge=1)
    status: Literal["open", "acknowledged", "closed"]


class ContainmentChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ttl_seconds: int = Field(default=900, ge=60, le=86400)


class Investigation:
    def __init__(self, store: Store, nodes: NodeRegistry):
        self.store, self.nodes = store, nodes

    def analysis(self, session_id: str) -> dict[str, Any]:
        session = self.store.session(session_id)
        if session is None:
            raise RecordNotFound(session_id)
        with self.store.connection() as db:
            sources = [
                row[0]
                for row in db.execute(
                    "SELECT DISTINCT source_ref FROM event_evidence e JOIN events v ON "
                    "v.id=e.event_id WHERE v.session_id=? AND source_ref!=''",
                    (session_id,),
                )
            ]
            related: list[dict[str, Any]] = []
            for source in sources:
                related.extend(
                    dict(row)
                    for row in db.execute(
                        "SELECT DISTINCT s.id,s.sensor_id,s.transport,s.classification,s.last_seen "
                        "FROM sessions s JOIN events v ON v.session_id=s.id JOIN event_evidence e "
                        "ON e.event_id=v.id WHERE e.source_ref=? AND s.id!=? "
                        "ORDER BY s.last_seen DESC LIMIT 20",
                        (source, session_id),
                    )
                )
            containment = db.execute(
                "SELECT expires_at FROM containment WHERE session_id=? AND expires_at>?",
                (session_id, time.time()),
            ).fetchone()
            explanations = []
            for signal in session["signals"]:
                if signal not in SIGNAL_BASIS:
                    continue
                matches = db.execute(
                    "SELECT id,seq,created FROM events WHERE session_id=? AND signals LIKE ? "
                    "ORDER BY seq LIMIT 21",
                    (session_id, '%"' + signal + '"%'),
                ).fetchall()
                explanations.append(
                    {
                        "signal": signal,
                        "basis": SIGNAL_BASIS[signal],
                        "weight": WEIGHTS.get(signal, 0),
                        "events": [dict(row) for row in matches[:20]],
                        "events_truncated": len(matches) > 20,
                    }
                )
        return {
            "session_id": session_id,
            "classification": session["classification"],
            "rule_version": "behavior-v2",
            "signals": session["signals"],
            "signal_explanations": explanations,
            "ai_assessment": {
                "verdict": session["classification"],
                "confirmed": False,
                "model_attribution": "unknown",
                "basis": "会话专属收据跟随与多轮交互"
                if (session["classification"] == "suspected_agent")
                else "现有证据不足以判断由 AI 驱动",
            },
            "techniques": [TECHNIQUES[s] for s in session["signals"] if s in TECHNIQUES],
            "source_refs": sources,
            "related_sessions": list({row["id"]: row for row in related}.values())[:20],
            "containment_expires_at": containment[0] if containment else None,
            "limitations": [
                "规则命中表示行为线索，不证明使用了 LLM，也不证明攻击成功。",
                "同一来源 IP 可用于跨节点关联；NAT、代理和共享出口会混合不同操作者。",
                "关联依据由节点观测提供，不能确认人员身份。",
            ],
        }

    def report(self, session_id: str, after: int = 0, through: int | None = None) -> dict[str, Any]:
        from agentharbor.evidence import sign_report

        # One SQLite transaction keeps each page, its analysis and its audit checkpoint coherent.
        with self.store.connection(write=True) as db:
            session = self.store.session(session_id)
            if session is None:
                raise RecordNotFound(session_id)
            snapshot = min(through, session["steps"]) if through is not None else session["steps"]
            rows = db.execute(
                "SELECT v.id,v.seq,v.created,v.target,v.method,v.signals,v.state,v.score,"
                "e.node_id,e.sealed FROM events v LEFT JOIN event_evidence e ON e.event_id=v.id "
                "WHERE v.session_id=? AND v.seq>? AND v.seq<=? ORDER BY v.seq LIMIT 201",
                (session_id, after, snapshot),
            ).fetchall()
            items = []
            indicators: dict[str, list[str]] = {}
            for row in rows[:200]:
                item = dict(row)
                item["signals"] = json.loads(item["signals"])
                sealed = item.pop("sealed")
                item["observation"] = (
                    open_evidence(self.nodes.evidence_key(item["node_id"]), sealed)
                    if sealed
                    else None
                )
                if item["observation"]:
                    for host in item["observation"]["indicators"]:
                        indicators.setdefault(host, []).append(item["id"])
                items.append(item)
            next_seq = items[-1]["seq"] if items else after
            retained = db.execute(
                "SELECT COUNT(*) FROM events WHERE session_id=? AND seq<=?", (session_id, snapshot)
            ).fetchone()[0]
            payload = {
                "format": "agentharbor-investigation-v1",
                "exported_at": time.time(),
                "session": {k: v for k, v in session.items() if k not in {"events", "next_seq"}},
                "analysis": self.analysis(session_id),
                "events": items,
                "indicators": [
                    {
                        "type": "url-host",
                        "value": host,
                        "event_ids": event_ids,
                        "status": "unverified",
                        "resolution": "not-performed",
                    }
                    for host, event_ids in sorted(indicators.items())
                ],
                "page": {
                    "after": after,
                    "through": snapshot,
                    "next_seq": next_seq,
                    "limit": 200,
                    "has_more": len(rows) > 200,
                    "retained_events": retained,
                    "unavailable_events": snapshot - retained,
                },
                "limitations": [
                    "导出包含敏感来源与受限脱敏摘要，需按取证数据保护。",
                    "输入散列不能恢复原文。SSH v2 证据含受限脱敏的命令及生成输出，"
                    "不含登录凭据、逐键编辑、终端控制序列或客户端接收确认；HTTP 正文不保存。",
                    "IOC 来自输入字符串，未访问或解析其 DNS；不可直接用于自动归因或封禁。",
                    "HMAC 校验需要原中心审计密钥，只证明导出后未被修改，不证明节点观测真实。",
                    "through 固定事件序号上限；摘要反映本页导出时状态，后续页可能不同。",
                ],
            }
            checkpoint = db.execute("SELECT id,hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            payload["audit_checkpoint"] = (
                dict(checkpoint)
                if checkpoint
                else {
                    "id": 0,
                    "hash": "0" * 64,
                }
            )
            report = sign_report(self.store.audit_key, payload)
            self.store.audit(
                db,
                "investigation_exported",
                {
                    "session_id": session_id,
                    "after": after,
                    "through": snapshot,
                    "count": len(items),
                    "sha256": report["sha256"],
                },
            )
            return report

    def evidence(self, session_id: str, after: int = 0) -> dict[str, Any]:
        if self.store.session(session_id) is None:
            raise RecordNotFound(session_id)
        with self.store.connection(write=True) as db:
            rows = db.execute(
                "SELECT v.seq,v.created,e.node_id,e.sealed FROM events v JOIN event_evidence e "
                "ON e.event_id=v.id WHERE v.session_id=? AND v.seq>? ORDER BY v.seq LIMIT 200",
                (session_id, after),
            ).fetchall()
            self.store.audit(
                db,
                "evidence_accessed",
                {"session_id": session_id, "count": len(rows), "after": after},
            )
        items = [
            {
                "seq": row["seq"],
                "received_at": row["created"],
                "node_id": row["node_id"],
                "observation": open_evidence(
                    self.nodes.evidence_key(row["node_id"]), row["sealed"]
                ),
            }
            for row in rows
        ]
        return {"items": items, "next_seq": rows[-1]["seq"] if rows else after, "limit": 200}

    def alerts(self, status: str, limit: int, offset: int) -> list[dict[str, Any]]:
        with self.store.connection() as db:
            return [
                dict(row)
                for row in db.execute(
                    "SELECT a.*,s.sensor_id,s.classification,s.score FROM alerts a JOIN sessions s "
                    "ON s.id=a.session_id WHERE (?='' OR a.status=?) ORDER BY a.updated DESC,a.id "
                    "LIMIT ? OFFSET ?",
                    (status, status, limit, offset),
                )
            ]

    def change_alert(self, alert_id: str, change: AlertChange) -> dict[str, Any]:
        with self.store.connection(write=True) as db:
            row = db.execute("SELECT version FROM alerts WHERE id=?", (alert_id,)).fetchone()
            if row is None:
                raise RecordNotFound(alert_id)
            if row["version"] != change.expected_version:
                raise NodeConflict("Alert version changed")
            db.execute(
                "UPDATE alerts SET status=?,updated=?,version=version+1 WHERE id=?",
                (change.status, time.time(), alert_id),
            )
            self.store.audit(db, "alert_changed", {"alert_id": alert_id, "status": change.status})
        return {"id": alert_id, "status": change.status, "version": change.expected_version + 1}

    def contain(self, session_id: str, ttl: int) -> dict[str, Any]:
        expires = time.time() + ttl
        with self.store.connection(write=True) as db:
            row = db.execute(
                "SELECT sensor_id,peer_ref FROM sessions WHERE id=?", (session_id,)
            ).fetchone()
            if row is None:
                raise RecordNotFound(session_id)
            db.execute(
                "INSERT INTO containment VALUES(?,?,?,?,?) ON CONFLICT(session_id) "
                "DO UPDATE SET expires_at=excluded.expires_at,created=excluded.created",
                (session_id, row["sensor_id"], row["peer_ref"], expires, time.time()),
            )
            self.store.audit(
                db, "source_contained", {"session_id": session_id, "expires_at": expires}
            )
        return {"session_id": session_id, "expires_at": expires, "scope": "sensor-source"}

    def release(self, session_id: str) -> None:
        with self.store.connection(write=True) as db:
            if not db.execute("SELECT 1 FROM sessions WHERE id=?", (session_id,)).fetchone():
                raise RecordNotFound(session_id)
            db.execute("DELETE FROM containment WHERE session_id=?", (session_id,))
            self.store.audit(db, "source_released", {"session_id": session_id})

    def directives(self, node_id: str) -> list[dict[str, Any]]:
        with self.store.connection() as db:
            if node_id:
                rows = db.execute(
                    "SELECT sensor_id,peer_ref,MAX(expires_at) AS expires_at FROM containment "
                    "WHERE expires_at>? AND sensor_id IN (?,?) GROUP BY sensor_id,peer_ref",
                    (time.time(), node_id + "-http", node_id + "-ssh"),
                )
            else:
                rows = db.execute(
                    "SELECT c.sensor_id,c.peer_ref,MAX(c.expires_at) AS expires_at "
                    "FROM containment c "
                    "WHERE c.expires_at>? AND NOT EXISTS(SELECT 1 FROM nodes n WHERE "
                    "c.sensor_id IN (n.id||'-http',n.id||'-ssh')) GROUP BY c.sensor_id,c.peer_ref",
                    (time.time(),),
                )
            return [dict(row) for row in rows]
