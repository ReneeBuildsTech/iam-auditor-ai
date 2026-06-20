import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import threading
import uuid
import json
import os
from flask import Flask, render_template, jsonify, request
from auditor.scanner import run_scan
from scorer.risk_scorer import score_all
from explainer.bedrock_explainer import explain_policy
from remediator.remediator import remediate_policy
from reporter.reporter import generate_report
from db.init_db import get_conn, init_db

app = Flask(__name__)
init_db()


def _update_job(job_id: str, **kwargs):
    with get_conn() as conn:
        sets  = ', '.join(f"{k}=?" for k in kwargs)
        vals  = list(kwargs.values()) + [job_id]
        conn.execute(f"UPDATE scan_jobs SET {sets} WHERE job_id=?", vals)
        conn.commit()


def _save_finding(job_id: str, policy: dict):
    with get_conn() as conn:
        conn.execute("""
            INSERT INTO scan_findings
              (job_id, policy_name, risk_score, severity, findings,
               ai_summary, ai_attack, ai_remediation, ai_compliance)
            VALUES (?,?,?,?,?,?,?,?,?)
        """, (
            job_id,
            policy.get('PolicyName'),
            policy.get('RiskScore'),
            policy.get('Severity'),
            json.dumps(policy.get('Findings', []), default=str),
            policy.get('AI_Summary'),
            policy.get('AI_Attack'),
            json.dumps(policy.get('AI_Remediation', []), default=str),
            json.dumps(policy.get('AI_Compliance', []), default=str),
        ))
        conn.commit()


def run_job(job_id: str):
    try:
        scan    = run_scan()
        scored  = score_all(scan)
        total   = len(scored)
        _update_job(job_id, total=total)

        enriched = []
        for i, policy in enumerate(scored):
            policy = explain_policy(policy)
            policy['Remediation'] = remediate_policy(policy)
            _save_finding(job_id, policy)
            enriched.append(policy)
            _update_job(job_id, progress=i + 1)

        generate_report(enriched, job_id)
        _update_job(job_id, status='completed')

    except Exception as e:
        _update_job(job_id, status='error')
        raise


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/scan', methods=['POST'])
def start_scan():
    job_id = str(uuid.uuid4())[:8]
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO scan_jobs (job_id, status) VALUES (?, 'running')",
            (job_id,)
        )
        conn.commit()
    threading.Thread(target=run_job, args=(job_id,), daemon=True).start()
    return jsonify({'job_id': job_id})


@app.route('/api/scan/status/<job_id>')
def scan_status(job_id):
    with get_conn() as conn:
        job = conn.execute(
            "SELECT * FROM scan_jobs WHERE job_id=?", (job_id,)
        ).fetchone()
        if not job:
            return jsonify({'error': 'Job not found'}), 404

        findings = []
        if job['status'] == 'completed':
            rows = conn.execute(
                "SELECT * FROM scan_findings WHERE job_id=?", (job_id,)
            ).fetchall()
            for row in rows:
                findings.append({
                    'PolicyName':      row['policy_name'],
                    'RiskScore':       row['risk_score'],
                    'Severity':        row['severity'],
                    'Findings':        json.loads(row['findings'] or '[]'),
                    'AI_Summary':      row['ai_summary'],
                    'AI_Attack':       row['ai_attack'],
                    'AI_Remediation':  json.loads(row['ai_remediation'] or '[]'),
                    'AI_Compliance':   json.loads(row['ai_compliance'] or '[]'),
                })

        return jsonify({
            'job_id':   job['job_id'],
            'status':   job['status'],
            'progress': job['progress'],
            'total':    job['total'],
            'findings': findings,
        })


@app.route('/api/history')
def history():
    with get_conn() as conn:
        jobs = conn.execute(
            "SELECT * FROM scan_jobs ORDER BY created_at DESC LIMIT 20"
        ).fetchall()
        return jsonify([dict(j) for j in jobs])


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
