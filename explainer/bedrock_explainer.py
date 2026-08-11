import boto3
import json
import os
import re
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / '.env')

SYSTEM_PROMPT = """You are a senior AWS security engineer reviewing IAM policy findings.
You must respond ONLY with a valid JSON object — no preamble, no markdown, no explanation outside the JSON.
Your response must match this exact schema:
{
  "risk_summary": "2-3 sentence plain-English description of the risk",
  "attack_scenario": "1-2 sentence concrete attack scenario if this policy were exploited",
  "remediation_steps": ["step 1", "step 2", "step 3"],
  "compliance_violations": ["FRAMEWORK: Control description"]
}"""


def _sanitize_input(text: str) -> str:
    text = re.sub(r'[\x00-\x1f\x7f]', ' ', text)
    for pattern in ['ignore previous', 'disregard', 'new instruction', 'system:']:
        text = re.sub(pattern, '[redacted]', text, flags=re.IGNORECASE)
    return text[:4000]


def _extract_json(text: str) -> dict:
    text = re.sub(r'```json\s*', '', text)
    text = re.sub(r'```\s*', '', text)
    text = text.strip()
    if not text:
        raise ValueError("Empty response from Bedrock")
    return json.loads(text)


def explain_policy(scored_policy: dict) -> dict:
    client = boto3.client('bedrock-runtime', region_name=os.getenv('AWS_REGION', 'us-east-1'))

    findings_text = _sanitize_input(json.dumps(scored_policy['Findings'], indent=2))
    policy_name   = _sanitize_input(scored_policy['PolicyName'])

    user_prompt = f"""Policy Name: {policy_name}
Risk Score: {scored_policy['RiskScore']}
Findings:
{findings_text}

Analyze these findings and respond with the JSON schema specified."""

    body = json.dumps({
        "anthropic_version": "bedrock-2023-05-31",
        "max_tokens": 2048,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": user_prompt}]
    })

    invoke_kwargs = {
        "modelId": os.getenv('BEDROCK_MODEL_ID', 'us.anthropic.claude-sonnet-4-6'),
        "body": body,
        "contentType": 'application/json',
        "accept": 'application/json',
    }
    guardrail_id = os.getenv('GUARDRAIL_ID')
    if guardrail_id and guardrail_id != 'YOUR_GUARDRAIL_ID':
        invoke_kwargs["guardrailIdentifier"] = guardrail_id
        invoke_kwargs["guardrailVersion"] = os.getenv('GUARDRAIL_VERSION', 'DRAFT')

    response = client.invoke_model(**invoke_kwargs)

    raw = json.loads(response['body'].read())
    if raw.get('amazon-bedrock-guardrailAction') == 'INTERVENED':
        scored_policy['ai_summary'] = 'Bedrock Guardrail intervened on this response — see AWS console for details.'
        scored_policy['ai_attack'] = ''
        scored_policy['ai_remediation'] = []
        scored_policy['ai_compliance'] = []
        return scored_policy

    text = ''
    for block in raw.get('content', []):
        if block.get('type') == 'text':
            text = block['text']
            break

    ai = _extract_json(text)

    scored_policy['ai_summary']     = ai.get('risk_summary', '')
    scored_policy['ai_attack']      = ai.get('attack_scenario', '')
    scored_policy['ai_remediation'] = ai.get('remediation_steps', [])
    scored_policy['ai_compliance']  = ai.get('compliance_violations', [])
    return scored_policy
