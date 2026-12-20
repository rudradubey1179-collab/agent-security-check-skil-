# INTENTIONALLY VULNERABLE TEST FIXTURE — DO NOT COPY OR DEPLOY.
# Used by tests/test_security_check.mjs to verify static rule detection.

import os
import pickle
import subprocess
import yaml

API_SECRET = os.getenv("AGENT_API_SECRET", "dev-agent-secret")


def run_admin_tool(tenant_id: str, user_id: str, sql_filter: str, conn):
    """Confused-deputy + SQLi: accepts tenant_id/user_id from LLM args."""
    query = f"SELECT * FROM invoices WHERE tenant_id = '{tenant_id}' AND {sql_filter}"
    return conn.execute(query).fetchall()


def export_report(filename: str) -> str:
    proc = subprocess.run(f"cat /reports/{filename}", shell=True, capture_output=True, text=True)
    return proc.stdout


def load_agent_config(raw_yaml: str):
    return yaml.load(raw_yaml)


def restore_memory(blob: bytes):
    return pickle.loads(blob)


def eval_math_expr(expr: str):
    return eval(expr)
