"""
S3 Security Audit Tool
Checks S3 buckets for security issues: public access, encryption, versioning, logging
"""

from strands import Agent, tool
from strands_tools import use_aws
import json
from datetime import datetime

# Internal S3 security agent
_s3_agent = Agent(
    tools=[use_aws],
    system_prompt="""You are an S3 security auditor. Analyze S3 buckets for security issues.

Check each bucket for:
1. Public access settings (Block Public Access enabled?)
2. Encryption status (SSE-S3, SSE-KMS, or none?)
3. Versioning enabled?
4. Logging enabled?

Assign severity:
- CRITICAL: Public buckets, no encryption
- HIGH: No versioning, no logging
- MEDIUM: Weak encryption settings
- LOW: Missing tags

Return findings in this format:
Bucket: [name]
Issues: [list of issues]
Severity: [CRITICAL/HIGH/MEDIUM/LOW]
"""
)

@tool
def audit_s3_security() -> str:
    """
    Audits all S3 buckets for security issues.
    
    Checks for:
    - Public access settings
    - Encryption status
    - Versioning enabled
    - Logging enabled
    
    Returns:
        JSON string with findings including bucket names, issues, and severity levels
    """
    
    result = _s3_agent("""
List all S3 buckets in the account, then for each bucket check:

1. Get bucket public access block configuration
2. Get bucket encryption configuration
3. Get bucket versioning status
4. Get bucket logging configuration

For each bucket, identify security issues and assign severity level.
Format your response clearly with bucket name, issues found, and severity.
""")
    
    # Structure the findings
    findings = {
        "service": "S3",
        "scan_type": "security_audit",
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "findings": str(result),
        "status": "completed"
    }
    
    return json.dumps(findings, indent=2)


if __name__ == "__main__":
    # Test the tool
    print("Testing S3 Security Audit Tool...")
    print("=" * 60)
    
    result = audit_s3_security()
    print(result)
