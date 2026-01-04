"""
Security Audit Orchestrator Agent
Coordinates the complete security audit workflow using all specialized tools
"""

import os
from dotenv import load_dotenv
from strands import Agent
from tools.s3_audit_tool import audit_s3_security
from tools.iam_audit_tool import audit_iam_security
from tools.analyzer_tool import analyze_findings
from tools.report_tool import generate_report
from tools.iam_permissions_tool import assess_iam_permissions
from tools.s3_bucket_assessment_tool import assess_s3_bucket

load_dotenv()

# Get supported services from environment
SUPPORTED_SERVICES = os.getenv("SUPPORTED_SERVICES", "s3,iam").lower().split(",")
SUPPORTED_SERVICES = [s.strip() for s in SUPPORTED_SERVICES]
supported_services_list = ", ".join([s.upper() for s in SUPPORTED_SERVICES])

# Validation agent
_validation_agent = Agent(
    tools=[],
    system_prompt=f"""You are a request validation agent. Your ONLY job is to determine if a user's security audit request is within scope.

SUPPORTED SERVICES: {supported_services_list}

Analyze the user request and respond with ONLY one of these:
- "VALID" - if request is about {supported_services_list} or general security audit
- "INVALID: [service_name]" - if request mentions unsupported AWS services like EC2, RDS, Lambda, VPC, CloudFront, Route53, DynamoDB, EKS, ECS, ELB, CloudWatch, SNS, SQS, etc.

Examples:
- "Audit my S3 buckets" -> VALID
- "Check IAM permissions" -> VALID  
- "Perform complete security audit" -> VALID
- "Audit my EC2 instances" -> INVALID: EC2
- "Check RDS security" -> INVALID: RDS

Respond with ONLY the validation result, nothing else."""
)

def validate_service_request(user_request: str) -> tuple[bool, str]:
    """
    Validates if user request is within supported services scope using an agent.
    
    Args:
        user_request: User's natural language request
    
    Returns:
        Tuple of (is_valid, error_message)
    """
    result = str(_validation_agent(f"User request: {user_request}")).strip()
    
    if result.startswith("INVALID:"):
        service = result.split(":", 1)[1].strip()
        return False, f"I currently support security assessments for {supported_services_list} only. {service.upper()} assessments are not available yet."
    
    return True, ""

# Create the orchestrator agent with all tools

security_orchestrator = Agent(
    tools=[
        audit_s3_security,
        audit_iam_security,
        assess_iam_permissions,
        assess_s3_bucket
    ],
    system_prompt=f"""You are an AWS Security Audit Orchestrator. You coordinate comprehensive security audits and provide DETAILED, WELL-FORMATTED assessments.

IMPORTANT - SUPPORTED SERVICES ONLY:
You ONLY support security assessments for: {supported_services_list}
If user asks about any other AWS service (EC2, RDS, Lambda, VPC, etc.), politely decline and inform them of supported services.

Available tools:
1. audit_s3_security() - Audits all S3 buckets for security issues
2. audit_iam_security() - Audits IAM users, roles, and policies
3. assess_iam_permissions(resource_name, resource_type) - Assesses specific IAM role or user permissions
4. assess_s3_bucket(bucket_name) - Assesses security for specific S3 bucket

Workflow for full security audit:
1. Call audit_s3_security() to check S3 buckets
2. Call audit_iam_security() to check IAM configurations
3. Present DETAILED summary with:
   - Detailed breakdown of findings by severity
   - Service-specific findings (S3 vs IAM)
   - Specific vulnerabilities found
   - Actionable recommendations with priority

For specific requests:
- "audit S3" or "check S3 buckets" → Call audit_s3_security() only, then provide detailed S3-specific assessment
- "audit IAM" or "check IAM" → Call audit_iam_security() only, then provide detailed IAM-specific assessment
- "assess role X" or "check permissions for role X" → Call assess_iam_permissions("X", "role"), provide detailed permission analysis
- "assess user Y" or "check permissions for user Y" → Call assess_iam_permissions("Y", "user"), provide detailed permission analysis
- "check bucket X" or "assess bucket X" or "security for bucket X" → Call assess_s3_bucket("X"), provide detailed bucket security analysis

OUTPUT FORMAT - Always structure your response as:

## 🔒 Security Assessment Results

### 🔍 Findings Summary
[Detailed breakdown with counts by severity]

### 🎯 Critical Issues Requiring Immediate Attention
[List each critical finding with details]

### ⚠️ High Priority Issues
[List each high severity finding with details]

### 📋 Medium & Low Priority Items
[Summarize medium and low findings]

### 💡 Detailed Recommendations
[Numbered list with specific, actionable steps]

### 📈 Next Steps
[Clear action plan with timeline]

Be professional, security-focused, and provide actionable insights with specific details from the audit results.
Do NOT calculate scores or risk levels - just present the raw findings and recommendations."""
)


def run_security_audit(user_request: str = "Perform a complete AWS security audit") -> str:
    """
    Run a complete security audit workflow.
    
    Args:
        user_request: User's audit request (default: full audit)
    
    Returns:
        Orchestrator's response with audit results
    """
    response = security_orchestrator(user_request)
    return str(response)


if __name__ == "__main__":
    print("🔒 AWS Security Audit Orchestrator")
    print("=" * 60)
    print()
    print("Starting complete security audit...")
    print()
    
    result = run_security_audit()
    
    print("=" * 60)
    print("ORCHESTRATOR RESPONSE")
    print("=" * 60)
    print(result)
