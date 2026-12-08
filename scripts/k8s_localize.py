"""Local Kubernetes smoke test: turn rendered manifests into a self-contained variant (stdin -> stdout).

Replaces each Vault ExternalSecret with a random Secret built from its `lokoon.io/required-keys`
(consistent DB/AMQP/Redis URLs), drops cert-manager resources, points SMTP at an in-cluster sink and
uses the `:local` images imported into the cluster. Never use the output for a real environment.

    kubectl kustomize infrastructure/kubernetes/overlays/example | uv run --with pyyaml python scripts/k8s_localize.py > local.yaml

Every run generates new passwords: delete the lokoon-iam and lokoon-data namespaces before re-applying.
"""

import secrets
import sys

import yaml

docs = [d for d in yaml.safe_load_all(sys.stdin) if d]


def pw() -> str:
    return secrets.token_hex(24)


P = {k: pw() for k in "pg auth iam user audit notif redis mq".split()}
MQ = f"amqp://lokoon_mq:{P['mq']}@rabbitmq.lokoon-data.svc.cluster.local:5672/%2Flokoon"


def PG(u: str, p: str, db: str) -> str:  # noqa: N802
    return f"postgresql+asyncpg://{u}:{p}@postgres.lokoon-data.svc.cluster.local:5432/{db}"


C = {k: pw() for k in "admin_web places events user_svc iam_mgmt".split()}
values = {
    "POSTGRES_USER": "postgres",
    "POSTGRES_PASSWORD": P["pg"],
    "AUTH_DB_PASSWORD": P["auth"],
    "IAM_DB_PASSWORD": P["iam"],
    "USER_DB_PASSWORD": P["user"],
    "AUDIT_DB_PASSWORD": P["audit"],
    "NOTIF_DB_PASSWORD": P["notif"],
    "REDIS_PASSWORD": P["redis"],
    "RABBITMQ_DEFAULT_USER": "lokoon_mq",
    "RABBITMQ_DEFAULT_PASS": P["mq"],
    "RABBITMQ_DEFAULT_VHOST": "/lokoon",
    "AUTH_SECRET_KEY": secrets.token_hex(32),
    "AUTH_DB_USER": "lokoon_auth_user",
    "AUTH_CLIENT_ADMIN_WEB_SECRET": C["admin_web"],
    "AUTH_CLIENT_PLACES_API_SECRET": C["places"],
    "AUTH_CLIENT_EVENTS_API_SECRET": C["events"],
    "AUTH_CLIENT_USER_SERVICE_SECRET": C["user_svc"],
    "AUTH_CLIENT_IAM_MGMT_API_SECRET": C["iam_mgmt"],
    "SMTP_USERNAME": "smoke",
    "SMTP_PASSWORD": pw(),
    "RABBITMQ_URL": MQ,
    "REDIS_URL": f"redis://:{P['redis']}@redis.lokoon-data.svc.cluster.local:6379/0",
    "IAM_DATABASE_URL": PG("lokoon_iam_user", P["iam"], "lokoon_iam"),
    "WEBHOOK_SIGNING_MASTER_KEY": secrets.token_hex(32),
    "ADMIN_BFF_SESSION_SECRET": secrets.token_hex(32),
}
db_url = {
    "notification-service-secrets": PG("lokoon_notifications_user", P["notif"], "lokoon_notifications"),
    "audit-service-secrets": PG("lokoon_audit_user", P["audit"], "lokoon_audit"),
}
out = []
for d in docs:
    kind, meta = d["kind"], d["metadata"]
    if kind in ("Certificate", "ClusterIssuer", "Issuer"):
        continue
    if kind == "ExternalSecret":
        name = d["spec"]["target"]["name"]
        keys = meta["annotations"]["lokoon.io/required-keys"].split()
        data = {k: (db_url[name] if k == "DATABASE_URL" else values[k]) for k in keys}
        out.append(
            {
                "apiVersion": "v1",
                "kind": "Secret",
                "type": "Opaque",
                "metadata": {"name": name, "namespace": meta["namespace"]},
                "stringData": data,
            }
        )
        continue
    if kind == "ConfigMap" and meta["name"].startswith("lokoon-iam-config"):
        data = d["data"]
        for k, v in list(data.items()):
            if isinstance(v, str):
                data[k] = v.replace("lokoon.example.com", "lokoon.test").replace(
                    r"lokoon\.example\.com", r"lokoon\.test"
                )
        data.update(
            SMTP_HOST="smtp-sink.lokoon-iam.svc.cluster.local",
            SMTP_PORT="1025",
            SMTP_START_TLS="false",
            SMTP_FROM_ADDRESS="no-reply@lokoon.test",
        )
    for c in (d.get("spec", {}).get("template", {}).get("spec", {}) or {}).get("containers", []) + (
        d.get("spec", {}).get("template", {}).get("spec", {}) or {}
    ).get("initContainers", []):
        if c.get("image", "").startswith("ghcr.io/lokoon/"):
            c["image"] = c["image"].split(":")[0] + ":local"
            c["imagePullPolicy"] = "Never"
    out.append(d)
sec = {"runAsNonRoot": True, "runAsUser": 1000, "seccompProfile": {"type": "RuntimeDefault"}}
out += [
    {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "smtp-sink", "namespace": "lokoon-iam"},
        "spec": {
            "selector": {"matchLabels": {"app": "mailpit"}},
            "template": {
                "metadata": {"labels": {"app": "mailpit"}},
                "spec": {
                    "securityContext": sec,
                    "containers": [
                        {
                            "name": "mailpit",
                            "image": "axllent/mailpit:latest",
                            # Accept the generated SMTP credentials over plain SMTP (test sink only).
                            "args": ["--smtp-auth-accept-any", "--smtp-auth-allow-insecure"],
                            "ports": [{"containerPort": 1025}, {"containerPort": 8025}],
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "capabilities": {"drop": ["ALL"]},
                            },
                        }
                    ],
                },
            },
        },
    },
    {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "smtp-sink", "namespace": "lokoon-iam"},
        "spec": {
            "selector": {"app": "mailpit"},
            "ports": [{"name": "smtp", "port": 1025}, {"name": "http", "port": 8025}],
        },
    },
]
yaml.safe_dump_all(out, sys.stdout, sort_keys=False)
