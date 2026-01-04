"""
IAM Security Audit Tool
Checks IAM users, roles, and policies for security issues
"""

from strands import Agent, tool
from strands_tools import use_aws
import json
from datetime import datetime

# Internal IAM security agent
_iam_agent = Agent(
    tools=[use_aws],
    system_prompt="""You are an IAM security auditor. Analyze IAM configurations for security issues.

Check for:
1. Root account MFA enabled?
2. Unused IAM users (no activity > 90 days)
3. Old access keys (> 90 days)
4. Overly permissive policies (wildcards in actions/resources)
5. Password policy strength
6. Users without MFA

Assign severity:
- CRITICAL: Root without MFA, wildcard policies (Action: *, Resource: *)
- HIGH: Old access keys (>90 days), unused users
- MEDIUM: Weak password policies, users without MFA
- LOW: Missing tags, no description

Return findings in this format:
Resource: [user/role/policy name]
Issues: [list of issues]
Severity: [CRITICAL/HIGH/MEDIUM/LOW]
"""
)

@tool
def audit_iam_security() -> str:
    """
    Audits IAM users, roles, and policies for security issues.
    
    Checks for:
    - Root account MFA status
    - Unused IAM users
    - Old access keys
    - Overly permissive policies
    - Password policy strength
    - MFA enforcement
    
    Returns:
        JSON string with findings including resource names, issues, and severity levels
    """
    
    result = _iam_agent("""
Perform IAM security audit:

1. Check if root account has MFA enabled
2. List all IAM users and check:
   - Last activity date (flag if > 90 days)
   - Access keys age (flag if > 90 days)
   - MFA enabled status
3. List IAM policies and check for:
   - Wildcard permissions (Action: *, Resource: *)
   - Overly permissive policies
4. Get account password policy and check strength

For each issue found, identify the resource, describe the issue, and assign severity level.
Format your response clearly with resource name, issues found, and severity.
""")
    
    # Structure the findings
    findings = {
        "service": "IAM",
        "scan_type": "security_audit",
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "findings": str(result),
        "status": "completed"
    }
    
    return json.dumps(findings, indent=2)


if __name__ == "__main__":
    # Test the tool
    print("Testing IAM Security Audit Tool...")
    print("=" * 60)
    
    result = audit_iam_security()
    print(result)
